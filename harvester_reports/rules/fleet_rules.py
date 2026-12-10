import re
from collections import defaultdict

from harvester_reports.drivers import driver_family, is_virtio, is_vmdp, version_tuple
from harvester_reports.model import parse_quantity_gib
from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import HV_MIG_NET, KV_HW, KV_MIG, SUSE_WIN, windows_scope as _windows_out_of_scope

NAD_ISSUE = "https://github.com/harvester/harvester/issues/10653"
BW_ISSUE = "https://github.com/harvester/harvester/issues/10482"
VMDP = "https://github.com/SUSE/vmdp/releases"
VMDP_DOWNLOAD = "https://www.suse.com/download/suse-vmdp/"
MS_ATTESTATION = "https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation"
AFFINITY = "https://kubevirt.io/user-guide/compute/node_assignment/"
MS_CG = "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/"
MS_HVCI = "https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity"
MS_VDC = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/virtualized-domain-controllers-hyper-v"
MS_USN = "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/detect-and-recover-from-usn-rollback"
KV_RESTORE = "https://kubevirt.io/user-guide/storage/snapshot_restore_api/"
HV_SETTINGS_GRACE = "https://docs.harvesterhci.io/v1.8/advanced/index#default-vm-termination-grace-period-seconds"
HV_SETTINGS_OVERHEAD = "https://docs.harvesterhci.io/v1.8/advanced/index#additional-guest-memory-overhead-ratio"
KV_WIN_PREF = "https://github.com/kubevirt/common-instancetypes/tree/main/preferences/windows"

VIRT_EXTENSIONS = ("vmx", "svm")
HOST_MODELS = ("host-model", "host-passthrough")
FIRST_VBS_DEFAULT_BUILD = 22000  # Windows 11 and Windows Server 2025 (26100); Server 2022 is 20348
WIN_RESERVED_MIN_GIB = 0.25  # 256 MiB
WIN_RESERVED_ABOVE_GIB = 8
# KubeVirt's own default when neither the VM nor the running VMI carries a value; the Harvester
# default-vm-termination-grace-period-seconds setting is a different thing (see WIN-SHUTDOWN-GRACE).
KUBEVIRT_DEFAULT_GRACE_SECONDS = 180
HIDDEN_POLICIES = ("disable", "forbid")
FORCED_POLICIES = ("require", "force")


def _counts(p=0, f=0, n=0):
    return {"pass": p, "finding": f, "na": n}


def _dc_pairs(vms, cluster, cfg):
    groups = defaultdict(list)
    for vm in vms:
        if vm.is_dc:
            stem = re.sub(r"\d+", "#", vm.name)
            groups[(vm.namespace, stem)].append(vm)
    findings, p, n = [], 0, 0
    for (ns, _), members in groups.items():
        if len(members) < 2:
            n += 1  # no pair to compare: not evaluable
            continue
        if all(m.anti_affinity for m in members):
            p += 1
            continue
        names = ", ".join(sorted(m.name for m in members))
        nodes = {m.node for m in members if m.node}
        detail = names + (" (currently on the same host)" if len(nodes) == 1 and len(members) > 1 else "")
        findings.append(Finding("DC-ANTIAFFINITY", "warning", "%s/%s" % (ns, members[0].name), detail))
    return findings, _counts(p, len(findings), n)


NON_SUSE = "non-SUSE virtio driver"


def _family(d):
    """Family of a driver entry for the driver rules: the VMDP driver name without the Windows
    instance suffix, NON_SUSE for another virtio driver, None for a driver of a non-virtio device
    reported by the guest agent (emulated hardware: out of the VMDP scope). CSV entries carry no
    PCI vendor and keep the 0.5.0 behaviour (every name is a family)."""
    name = d.get("name", "")
    if is_vmdp(d):
        return driver_family(name)
    if "Red Hat" in name or is_virtio(d):
        return NON_SUSE
    if d.get("vendor_id") is not None:
        return None
    return driver_family(name)


def _driver_mix(vms, cluster, cfg):
    with_data = [vm for vm in vms if vm.drivers]
    if not with_data:
        return [], _counts(n=len(vms))
    versions = defaultdict(set)
    findings = []
    vms_with_findings = set()
    vms_with_family = set()  # VMs with at least one VMDP or virtio entry this rule can judge
    for i, vm in enumerate(with_data):
        for d in vm.drivers:
            fam = _family(d)
            if fam == NON_SUSE:
                vms_with_family.add(i)
                findings.append(Finding("DRIVER-MIX", "info", "%s/%s" % vm.key, "%s %s" % (d["name"], d["version"])))
                vms_with_findings.add(i)
            elif fam is not None:
                vms_with_family.add(i)
                versions[fam].add(d["version"])
    for fam, vers in versions.items():
        if len(vers) > 1:
            findings.append(Finding("DRIVER-MIX", "info", "fleet",
                                    "%s: %s" % (fam, ", ".join(sorted(vers, key=version_tuple)))))
            # Mark all VMs using this family as having findings
            for i, vm in enumerate(with_data):
                for d in vm.drivers:
                    if _family(d) == fam:
                        vms_with_findings.add(i)
    evaluable = len(vms_with_family)
    pass_count = evaluable - len(vms_with_findings)
    finding_count = len(vms_with_findings)
    # No data at all, or data with no VMDP/virtio entry to compare: not evaluable, not a pass.
    na_count = len(vms) - evaluable
    return findings, _counts(pass_count, finding_count, na_count)


def _driver_outdated(vms, cluster, cfg):
    findings, p, n = [], 0, 0
    for vm in vms:
        if not vm.drivers:
            n += 1
            continue
        old, matched = [], False
        for d in vm.drivers:
            if not d["version"]:
                continue  # an empty driver-version would otherwise look "older than everything"
            for fam, latest in cfg["vmdp_latest"].items():
                if fam not in d["name"]:
                    continue
                matched = True
                line = "%s %s < %s" % (fam, d["version"], latest)
                if version_tuple(d["version"]) < version_tuple(latest) and line not in old:
                    old.append(line)
        if not matched:
            n += 1  # no entry this rule can judge: not evaluable, not a silent pass
        elif old:
            findings.append(Finding("DRIVER-OUTDATED", "info", "%s/%s" % vm.key, "; ".join(old)))
        else:
            p += 1
    return findings, _counts(p, len(findings), n)


def _driver_not_whql(vms, cluster, cfg):
    """VMDP drivers whose catalog signature is known and is not WHQL. Only the guest-side collector
    reads the signature: agent data and CSV files without the column are not evaluable."""
    findings, p, n = [], 0, 0
    for vm in vms:
        out = _windows_out_of_scope(vm)
        if out:
            n, p = (n + 1, p) if out[0] == "na" else (n, p + 1)
            continue
        if not vm.drivers:
            n += 1
            continue
        known = [d for d in vm.drivers if is_vmdp(d) and d.get("signature")]
        if not any(is_vmdp(d) for d in vm.drivers):
            p += 1  # no VMDP driver: out of this rule's scope (DRIVER-MIX reports other virtio drivers)
        elif not known:
            n += 1
        else:
            bad = sorted({"%s %s: %s" % (driver_family(d["name"]), d["version"], d["signature"])
                          for d in known if d["signature"] != "whql"})
            if bad:
                findings.append(Finding("DRIVER-NOT-WHQL", "info", "%s/%s" % vm.key, "; ".join(bad)))
            else:
                p += 1
    return findings, _counts(p, len(findings), n)


def _nad(vms, cluster, cfg):
    bridges = [n for n in cluster.nads if n["type"] == "bridge"]
    findings = [Finding("NAD-CONTAINER-IF", "warning", "%s/%s" % (n["namespace"], n["name"]),
                        "bridge network without disableContainerInterface")
                for n in bridges if not n["disable_container_interface"]]
    return findings, _counts(len(bridges) - len(findings), len(findings), 0 if cluster.nads else 1)


def _bandwidth(vms, cluster, cfg):
    value = cluster.migration_bandwidth
    if value is None:
        return [], _counts(n=1)
    if value == "" or parse_quantity_gib(value) == 0:
        return [Finding("MIGRATION-BANDWIDTH", "info", "kubevirt",
                        "bandwidthPerMigration=%r: QEMU applies its default cap" % value)], _counts(f=1)
    return [], _counts(p=1)


def _overcommit(vms, cluster, cfg):
    if not cluster.nodes or not cluster.vmi_read:
        return [], _counts(n=1)
    load = defaultdict(lambda: [0, 0.0])
    for vm in vms:
        if vm.running and vm.node:
            load[vm.node][0] += vm.vcpu
            load[vm.node][1] += vm.memory_gib
    findings = []
    for node in cluster.nodes:
        vcpu, mem = load.get(node["name"], [0, 0.0])
        vr = vcpu / node["cpu"] if node["cpu"] else 0
        mr = mem / node["memory_gib"] if node["memory_gib"] else 0
        if vr > cfg["node_vcpu_ratio_warn"] or mr > cfg["node_memory_ratio_warn"]:
            findings.append(Finding("NODE-OVERCOMMIT", "info", node["name"],
                                    "%d vCPU on %g threads (%.1fx), %.0f GiB guest memory on %.0f GiB (%.0f%%)"
                                    % (vcpu, node["cpu"], vr, mem, node["memory_gib"], mr * 100)))
    return findings, _counts(len(cluster.nodes) - len(findings), len(findings))


def _per_vm(rule_id, severity, vms, check):
    """Run a per-VM check that needs cluster facts; check returns (status, detail)."""
    findings, c = [], _counts()
    for vm in vms:
        status, detail = check(vm)
        c[status] += 1
        if status == "finding":
            findings.append(Finding(rule_id, severity, "%s/%s" % vm.key, detail))
    return findings, c


def _vbs_default_windows(vm):
    """True for Windows 11 / Server 2025 and later, False for older, None when the version is unknown.
    The build number wins: the guest agent can report a Windows 11 guest as "Windows 10"."""
    m = re.match(r"\d+", vm.os_kernel_release)
    if m:
        return int(m.group()) >= FIRST_VBS_DEFAULT_BUILD
    if not vm.os_name and not vm.os_version_id:
        return None
    return bool(re.search(r"2025|Windows 11", vm.os_name)) or vm.os_version_id in ("2025", "11")


def _extensions_safe(policies):
    """A VM protects itself against nested VBS only if every virtualization extension relevant to
    the host it could run on is hidden: in a mixed Intel/AMD cluster, disabling only vmx (say,
    because the VM happens to run on an Intel host today) still exposes svm on an AMD host. So one
    of vmx/svm must be explicitly disabled/forbidden, and the other must not be forced on the guest
    (require/force); "optional" on the other extension is fine, it is not guaranteed to be present."""
    vmx, svm = policies.get("vmx"), policies.get("svm")
    return ((vmx in HIDDEN_POLICIES and svm not in FORCED_POLICIES)
            or (svm in HIDDEN_POLICIES and vmx not in FORCED_POLICIES))


def _vbs_nested(vms, cluster, cfg):
    def check(vm):
        out = _windows_out_of_scope(vm)
        if out:
            return out
        modern = _vbs_default_windows(vm)
        if modern is None:
            return ("na", "Windows version unknown")
        if not modern:
            return ("pass", "")
        model = vm.cpu_model
        if not model:
            if cluster.default_cpu_model is None:
                return ("na", "CPU model unknown")
            model = cluster.default_cpu_model or "host-model"
        policies = {f.get("name"): f.get("policy") for f in vm.cpu_features if f.get("name") in VIRT_EXTENSIONS}
        if _extensions_safe(policies):
            return ("pass", "")
        if model in HOST_MODELS or any(p in ("require", "force", "optional") for p in policies.values()):
            return ("finding", "%s, CPU model %s exposes virtualization extensions" % (vm.os_name or "Windows", model))
        return ("pass", "")
    return _per_vm("WIN-VBS-NESTED", "warning", vms, check)


def _dc_restore(vms, cluster, cfg):
    def check(vm):
        if not vm.dc_candidate:
            return ("pass", "")
        detail = "domain controller" if vm.is_dc else "name matches a domain controller pattern, OS unknown"
        return ("finding", detail)
    return _per_vm("DC-RESTORE-ROLLBACK", "info", vms, check)


def _shutdown_grace(vms, cluster, cfg):
    def check(vm):
        out = _windows_out_of_scope(vm)
        if out:
            return out
        # The VMI spec is what is actually in effect for a running VM; the VM spec only takes
        # effect at the next create/update, and the Harvester setting only reaches a VM through
        # that same create/update (it is reported in the detail text, never used to decide).
        if vm.running and vm.vmi_termination_grace_seconds is not None:
            value, origin = vm.vmi_termination_grace_seconds, "VMI spec"
        elif vm.termination_grace_seconds is not None:
            value, origin = vm.termination_grace_seconds, "VM spec"
        else:
            value, origin = KUBEVIRT_DEFAULT_GRACE_SECONDS, "KubeVirt default"
        if value >= cfg["windows_min_grace_seconds"]:
            return ("pass", "")
        setting = cluster.default_grace_seconds
        info = ("; default-vm-termination-grace-period-seconds=%d" % setting) if setting is not None else ""
        return ("finding", "%d s (%s)%s" % (value, origin, info))
    return _per_vm("WIN-SHUTDOWN-GRACE", "warning", vms, check)


def _win_reserved_memory(vms, cluster, cfg):
    def check(vm):
        out = _windows_out_of_scope(vm)
        if out:
            return out
        if vm.memory_gib == 0:
            return ("na", "memory unknown")
        if vm.memory_gib <= WIN_RESERVED_ABOVE_GIB:
            return ("pass", "")
        ratio = cluster.additional_guest_memory_overhead_ratio
        if ratio:
            return ("pass", "covered by additional-guest-memory-overhead-ratio=%g" % ratio)
        if not cluster.settings_read:
            return ("na", "overhead ratio setting not read")
        if vm.reserved_memory_gib is None:
            return ("na", "reserved memory unknown")
        if vm.reserved_memory_gib < WIN_RESERVED_MIN_GIB - 1e-9:
            return ("finding", "%g GiB guest memory, %.0f MiB reserved" % (vm.memory_gib, vm.reserved_memory_gib * 1024))
        return ("pass", "")
    return _per_vm("WIN-RESERVED-MEMORY", "warning", vms, check)


def _migration_network(vms, cluster, cfg):
    if cluster.migration_network is None:
        return [], _counts(n=1)
    if not cluster.migration_network.strip():
        return [Finding("MIGRATION-NETWORK", "info", "settings",
                        "vm-migration-network is empty: migrations share the management network")], _counts(f=1)
    return [], _counts(p=1)


MIB = 1024 ** 2
HV_OVERCOMMIT = "https://docs.harvesterhci.io/v1.8/advanced/index#overcommit-config"
HV_MUTATOR = "https://github.com/harvester/harvester/blob/v1.9.1/pkg/webhook/resources/virtualmachine/mutator.go"


def _bytes_text(n: int) -> str:
    for unit, size in (("Gi", 1024 ** 3), ("Mi", MIB), ("Ki", 1024)):
        if n % size == 0:
            return "%d%s" % (n // size, unit)
    return str(n)


def _milli_text(n: int) -> str:
    return str(n // 1000) if n % 1000 == 0 else "%dm" % n


def _ratio(cluster, key):
    value = (cluster.overcommit or {}).get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _overcommit_drift(vm, cluster):
    """(status, detail, [(resource, implied ratio)]) for one VM, following the webhook
    (pkg/webhook/resources/virtualmachine/mutator.go, patchResourceOvercommit and
    generateMemoryPatch): requests = limits x 100 / ratio (cpu in millicores, memory floored to a
    MiB), except requests = limits with dedicated CPU, and memory request = guest memory with host
    devices or GPUs. Every resource with a limit must be comparable for a pass; a finding on one
    resource wins over another that cannot be compared."""
    if vm.cpu_limit_milli is None and vm.memory_limit_bytes is None:
        return "na", "no CPU or memory limits", []
    if not cluster.overcommit:
        return "na", "overcommit-config not read", []
    checks, unknown = [], []  # checks: (resource, limit, request, expected, tolerance, why, fmt)
    if vm.cpu_limit_milli is not None:
        ratio = _ratio(cluster, "cpu")
        if vm.cpu_request_milli is None:
            unknown.append("cpu limit without a request")
        elif vm.dedicated_cpu:
            checks.append(("cpu", vm.cpu_limit_milli, vm.cpu_request_milli, vm.cpu_limit_milli, 1,
                           "dedicated CPU: requests equal limits", _milli_text))
        elif ratio:
            checks.append(("cpu", vm.cpu_limit_milli, vm.cpu_request_milli, vm.cpu_limit_milli * 100 // ratio, 1,
                           ratio, _milli_text))
        else:
            unknown.append("no cpu ratio in overcommit-config")
    if vm.memory_limit_bytes is not None:
        ratio = _ratio(cluster, "memory")
        if vm.memory_request_bytes is None:
            unknown.append("memory limit without a request")
        elif vm.dedicated_cpu:
            checks.append(("memory", vm.memory_limit_bytes, vm.memory_request_bytes, vm.memory_limit_bytes, MIB,
                           "dedicated CPU: requests equal limits", _bytes_text))
        elif vm.host_devices and vm.memory_hotplug:
            # With CPU and memory hotplug the webhook keeps memory.guest and requests guest minus the
            # reserved memory, which comes from the reservedMemory annotation or (without it) depends on
            # additional-guest-memory-overhead-ratio at the time of the last update, and whether the
            # guest value already had it subtracted depends on how the VM was created. Not derivable
            # from the current objects: not evaluated.
            unknown.append("memory hotplug with host devices (request depends on the VM's history)")
        elif vm.host_devices:
            if vm.memory_guest_bytes is not None:
                checks.append(("memory", vm.memory_limit_bytes, vm.memory_request_bytes, vm.memory_guest_bytes, MIB,
                               "host devices: memory request equals guest memory", _bytes_text))
            else:
                unknown.append("host devices without guest memory")
        elif ratio:
            expected = vm.memory_limit_bytes * 100 // ratio // MIB * MIB
            checks.append(("memory", vm.memory_limit_bytes, vm.memory_request_bytes, expected, MIB, ratio,
                           _bytes_text))
        else:
            unknown.append("no memory ratio in overcommit-config")
    notes, implied = [], []
    for res, limit, request, expected, tolerance, why, fmt in checks:
        if abs(request - expected) <= tolerance:
            continue
        pct = round(limit * 100.0 / request) if request else 0
        if isinstance(why, int):
            implied.append((res, pct))
            notes.append("%s requests match an overcommit ratio of %d %% (request %s, limit %s); the cluster setting "
                         "is now %d %% (expected %s): the VM reserves %s than the cluster now intends"
                         % (res, pct, fmt(request), fmt(limit), why, fmt(expected), "less" if pct > why else "more"))
        else:
            notes.append("%s request %s, expected %s (%s)" % (res, fmt(request), fmt(expected), why))
    if notes:
        return "finding", "; ".join(notes + ["not compared: " + ", ".join(unknown)] if unknown else notes), implied
    if unknown:
        return "na", "; ".join(unknown), []
    return "pass", "", []


def _overcommit_stale(vms, cluster, cfg):
    findings, c = [], _counts()
    by_ratio = defaultdict(int)
    for vm in vms:
        status, detail, implied = _overcommit_drift(vm, cluster)
        c[status] += 1
        if status == "finding":
            findings.append(Finding("VM-OVERCOMMIT-STALE", "info", "%s/%s" % vm.key, detail))
            for item in implied:
                by_ratio[item] += 1
    if c["finding"] > 1 and by_ratio:
        findings.append(Finding("VM-OVERCOMMIT-STALE", "info", "fleet", "%d VMs with stale requests: %s; setting %s" % (
            c["finding"], ", ".join("%s %d %%: %d VM%s" % (res, pct, n, "" if n == 1 else "s")
                                    for (res, pct), n in sorted(by_ratio.items())),
            ", ".join("%s %s %%" % (k, (cluster.overcommit or {}).get(k)) for k in ("cpu", "memory")
                      if k in (cluster.overcommit or {})))))
    return findings, c


FLEET_RULES = [
    Rule("DC-ANTIAFFINITY", "Domain controller pair without anti-affinity", "warning", "domain controller pairs",
         "Both DCs of a domain can land on the same host and fail together.",
         "Add a podAntiAffinity rule on a shared label to the VMs of each DC pair.",
         False, [AFFINITY], check_fleet=_dc_pairs),
    Rule("DRIVER-MIX", "Mixed guest driver versions", "info", "Windows fleet (guest agent or driver CSV)",
         "Mixed VMDP levels make incidents hard to reproduce; non-SUSE virtio drivers are outside the VMDP support "
         "scope. Drivers of emulated (non-virtio) devices reported by the guest agent are not compared.",
         "Standardise on one VMDP release and pin it in the VM templates.",
         False, [VMDP], check_fleet=_driver_mix),
    Rule("DRIVER-OUTDATED", "Guest driver older than the latest known release", "info", "Windows VMs (guest agent or driver CSV)",
         "Fixes only help the VMs running them.",
         "Upgrade VMDP in the guest (a guest reboot is enough).",
         False, [VMDP], check_fleet=_driver_outdated),
    Rule("DRIVER-NOT-WHQL", "VMDP driver not WHQL signed", "info", "Windows VMs (driver CSV with signatures)",
         "The VMDP Community ISO and the official SUSE VMDP package ship drivers with the same names, versions and "
         "dates; only the official package is WHQL certified. Community drivers are attestation signed (Server 2019 "
         "and later: not tested by Microsoft's compatibility program) or signed by SUSE LLC only (Server 2016, "
         "refused with Secure Boot). Only `scripts/collect-guest-drivers.ps1` reads the signature type: guest agent "
         "data and CSV files without the `signature` column are not evaluable.",
         "Install the official SUSE VMDP package from suse.com over the current drivers, keeping the network "
         "settings (`setup.exe` with `/preserve_net_params`), then reboot the guest.",
         False, [VMDP_DOWNLOAD, MS_ATTESTATION], check_fleet=_driver_not_whql),
    Rule("NAD-CONTAINER-IF", "Bridge network without disableContainerInterface", "warning", "cluster",
         "During live migration the VM MAC address moves several times, causing connectivity loss.",
         "Add \"disableContainerInterface\": true to the bridge NAD config (see the issue for the procedure).",
         False, [NAD_ISSUE], check_fleet=_nad),
    Rule("MIGRATION-BANDWIDTH", "Migration bandwidth not set", "info", "cluster",
         "With bandwidthPerMigration unset or 0, migrations run at QEMU's default cap whatever the link speed.",
         "Set an explicit bandwidthPerMigration in the kubevirt-migration setting.",
         False, [BW_ISSUE], check_fleet=_bandwidth),
    Rule("NODE-OVERCOMMIT", "Host overcommit above thresholds", "info", "cluster",
         "High vCPU or memory overcommit on a host increases vCPU wait and the risk of memory pressure.",
         "Rebalance VMs or review the overcommit-config setting.",
         False, [], check_fleet=_overcommit),
    Rule("VM-OVERCOMMIT-STALE", "VM requests computed from an older overcommit-config", "info",
         "VMs with CPU or memory limits",
         "The Harvester webhook sets the requests of a VM from its limits and the overcommit-config setting "
         "(requests = limits x 100 / ratio, cpu in millicores, memory rounded down to a MiB: 4Gi at 150 % gives "
         "2730Mi) only when the VM is created or its limits, reserved memory, dedicated CPU or host devices "
         "change. Changing the setting later does not touch existing VMs: after memory overcommit was lowered "
         "to relieve host pressure, older VMs still reserve the old, smaller amount and the scheduler places "
         "VMs on that basis. A ratio implied by the VM above the setting means it reserves less than the "
         "cluster now intends (host memory pressure risk); below means it reserves more than needed. Not "
         "stale by design: dedicated CPU placement (requests equal limits) and VMs with host devices or GPUs "
         "(memory request equals the guest memory; not evaluable with memory hotplug, where it depends on the "
         "VM's history). Tolerance 1 MiB and 1 millicore; not evaluable without limits, without a readable "
         "overcommit-config, or when a resource with a limit cannot be compared (unless another one differs). With several stale VMs, a fleet line counts them per "
         "implied ratio.",
         "Touch the limits so the Harvester webhook recomputes the requests (for example set the memory again in "
         "the VM edit page), then stop and start the VM from Harvester, or use Restart (the KubeVirt restart "
         "subresource recreates the VMI with the new requests). A live migration keeps the old requests, and so "
         "do a Soft Reboot and a reboot inside the guest. Stopgap when the VM cannot stop yet: an in-place resize "
         "of the memory request of the compute container fixes the scheduler accounting at once, but the next "
         "migration reverts it.",
         True, [HV_OVERCOMMIT, HV_MUTATOR], check_fleet=_overcommit_stale),
    Rule("WIN-VBS-NESTED", "Windows 11 / Server 2025 guest may run VBS nested", "warning",
         "Windows 11 and Windows Server 2025 VMs",
         "Credential Guard is on by default on a domain-joined, non-domain-controller Windows Server 2025 (and "
         "Windows 11) member, which starts virtualization-based security: when the vCPU exposes VMX/SVM, Windows "
         "runs under its own hypervisor nested in KVM, and HVCI without MBEC support falls back to a slow mode. "
         "A domain controller may still be flagged (Microsoft's default for DCs is not the same as for members).",
         "In the guest, check Win32_DeviceGuard (VirtualizationBasedSecurityStatus 2 = running). If VBS is not "
         "required, disable it by Group Policy, or hide the extension on both vendors (a VM can migrate to either "
         "host in a mixed Intel/AMD cluster): spec.template.spec.domain.cpu.features: [{name: vmx, policy: "
         "disable}, {name: svm, policy: disable}].",
         True, [MS_CG, MS_HVCI, KV_HW], check_fleet=_vbs_nested),
    Rule("DC-RESTORE-ROLLBACK", "Domain controller restored from a VM snapshot or backup rolls back AD", "info",
         "domain controllers",
         "KubeVirt exposes no VM-Generation ID, so a domain controller cannot detect that it was restored from a "
         "VM snapshot or backup: it keeps its invocation ID and causes a USN rollback in the domain.",
         "Back up domain controllers with AD-aware system state backups; restore a DC from a VM backup only "
         "isolated, as a non-authoritative restore, or demote and repromote it. Watch for event 2095.",
         False, [MS_VDC, MS_USN, KV_RESTORE], check_fleet=_dc_restore),
    Rule("WIN-SHUTDOWN-GRACE", "Windows VM shutdown grace period below the threshold", "warning", "Windows VMs",
         "When the grace period expires the VM is powered off; Windows installing updates at shutdown can take "
         "longer than KubeVirt's default of %d s. The upstream KubeVirt Windows preference uses 3600 s. The value "
         "in effect for a running VM is the one copied into its VMI at start time, not the current VM spec or the "
         "Harvester default-vm-termination-grace-period-seconds setting: that setting only reaches a VM through "
         "its next create or update." % KUBEVIRT_DEFAULT_GRACE_SECONDS,
         "Set spec.template.spec.terminationGracePeriodSeconds: 3600 on Windows VMs and restart them (or update "
         "them) to apply it; changing the Harvester setting alone does not touch an existing VM.",
         True, [HV_SETTINGS_GRACE, KV_WIN_PREF], check_fleet=_shutdown_grace),
    Rule("WIN-RESERVED-MEMORY", "Windows VM above 8 GiB with less than 256 MiB reserved memory", "warning",
         "Windows VMs above 8 GiB",
         "The SUSE documentation warns that a Windows VM with more than 8 GiB and not enough reserved memory "
         "can crash without warning; the reserved memory is the pod memory left to QEMU outside the guest.",
         "Set 256 to 512 MiB of reserved memory on the VM (annotation harvesterhci.io/reservedMemory, "
         "Advanced Options in the UI); guest memory becomes limits.memory minus that value. Not needed when "
         "additional-guest-memory-overhead-ratio is above 0: it multiplies KubeVirt's own computed memory "
         "overhead (Harvester's default is 1.5 since 1.4), it does not add a fixed amount, and on a current "
         "cluster this rule mainly matters when that setting has been set to 0 or on an older Harvester version.",
         True, [SUSE_WIN, HV_SETTINGS_OVERHEAD], check_fleet=_win_reserved_memory),
    Rule("MIGRATION-NETWORK", "No dedicated VM migration network", "info", "cluster",
         "Without vm-migration-network, live migrations run on the management network shared with the control "
         "plane (and with storage traffic when no storage network is set): large migrations converge slower "
         "and compete with cluster traffic.",
         "Configure the vm-migration-network setting on a dedicated cluster network and VLAN.",
         False, [HV_MIG_NET, KV_MIG], check_fleet=_migration_network),
]

FLEET_BY_ID = {r.id: r for r in FLEET_RULES}
