"""0.13.0 host and VM rules (lot C): a VM's qemu killed by the OOM killer, orphaned PCI device claims,
namespace quotas that block migrations, multipath set-ups at risk, the management bridge MAC, the
systemd mount leak, rotational Longhorn disks and VMI state out of sync.

Every rule is "not evaluable" when its data was not read (kind not collected, host files absent, a
report read back from JSON): missing data is never a pass."""
import datetime
import re
from collections import defaultdict

from harvester_reports.known_issues import parse_version
from harvester_reports.model import LAUNCHER_POD_RE, parse_cpu_milli, parse_quantity_bytes
from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import counts, parse_time, reference_time

HV_OOM_ISSUE = "https://github.com/harvester/harvester/issues/2419"
HV_OOM_OVERHEAD = "https://github.com/harvester/harvester/issues/2522"
HV_PCI_USERNAME = "https://github.com/harvester/harvester/issues/4796"
HV_QUOTA_SCALING = "https://github.com/harvester/harvester/issues/3124"
HV_QUOTA_RACE = "https://github.com/harvester/harvester/issues/7178"
HV_QUOTA_ANNOTATION = "https://github.com/harvester/harvester/issues/9411"
HV_MGMT_BR_MAC = "https://github.com/harvester/harvester/issues/11260"
HV_MGMT_BR_DOC = "https://github.com/harvester/docs/pull/1049"
SYSTEMD_MOUNT_LEAK = "https://github.com/systemd/systemd/issues/37939"
KV_VMI_DESYNC = "https://github.com/kubevirt/kubevirt/issues/16891"
HV_REQUIREMENTS = "https://docs.harvesterhci.io/v1.8/install/requirements"
HV_CSI = "https://docs.harvesterhci.io/v1.8/advanced/csidriver"
MULTIPATH_DOC = "https://documentation.suse.com/sles/15-SP7/html/SLES-all/cha-multipath.html"
NDM_BLOCKDEVICE = "https://github.com/harvester/node-disk-manager"

SYSTEMD_MAX_NAMES = 131072  # systemd's MANAGER_MAX_NAMES: no unit can be loaded beyond it
LONGHORN_TARGET = "iqn.2019-10.io.longhorn:"
# models of a hardware RAID volume or a virtual disk: they often report rotational whatever the media
RAID_OR_VIRTUAL = re.compile(r"PERC|LOGICAL VOLUME|RAID|MR\d{4}|Smart Array|ServeRAID|Virtual Disk|QEMU|VBOX|"
                             r"VMware|Virtual", re.I)
KUBEVIRT_FINALIZERS = ("kubevirt.io/foregroundDeleteVirtualMachine", "foregroundDeleteVirtualMachine",
                       "kubevirt.io/virtualMachineControllerFinalize")
SEVERITY_ORDER = {"info": 0, "warning": 1, "critical": 2}


def _worst(*severities):
    return max(severities, key=lambda s: SEVERITY_ORDER[s])


def _version(cluster):
    """The Harvester version as a comparable tuple, None when unknown or a development build."""
    return parse_version(cluster.version) if cluster.version else None


def _gap_counts(findings, unknown):
    """One cluster-level verdict besides the findings: pass only when nothing was left unknown."""
    return counts(f=len(findings), n=1 if unknown else 0, p=1 if not findings and not unknown else 0)


def _day_time(ts):
    return (ts or "")[:16].replace("T", " ") or "time unknown"


# --- VM-QEMU-OOM -----------------------------------------------------------------------------------

def _qemu_oom(vms, cluster, cfg):
    hosts = cluster.hosts
    read = [h for h in hosts if h.kernel_oom_kills is not None]
    if not read:
        return [], counts(n=1)
    by_pod = {uid: vm.key for vm in vms for uid in vm.launcher_pod_uids}
    known = {vm.key for vm in vms}
    kills = defaultdict(dict)  # target -> {(host, pid, time): (host, kill)}
    by_host = {h.name: h for h in read}
    for h in read:
        for k in h.kernel_oom_kills:
            if not str(k.get("task") or "").startswith("qemu-system"):
                continue
            uid = k.get("pod_uid") or ""
            key = by_pod.get(uid)
            target = "%s/%s" % key if key else ""
            if not target and uid:
                pod = (h.launcher_sandboxes or {}).get(uid) or ""
                ns, _, name = pod.partition("/")
                m = LAUNCHER_POD_RE.match(name)
                if m and (ns, m.group(1)) in known:
                    target = "%s/%s" % (ns, m.group(1))
                elif pod:
                    target = "pod/" + pod  # the VM was renamed, deleted, or its name truncated in the pod name
            if not target:
                # not identified: one finding per host, its pods told apart in the detail (a long-lived
                # cluster can have hundreds of kills of pods gone since)
                target = "host/%s" % h.name
            kills[target][(h.name, k.get("pid"), k.get("time"))] = (h.name, k)
    findings = []
    for target, found in sorted(kills.items()):
        events = sorted(found.values(), key=lambda x: x[1].get("time") or "")
        memcg = sum(1 for _, k in events if k.get("constraint") == "memcg")
        host_wide = len(events) - memcg
        parts = ["%s on %s (%s)" % (_day_time(k.get("time")), h,
                                     "VM over its own memory limit" if k.get("constraint") == "memcg"
                                     else "host out of memory")
                 for h, k in events[-5:]]
        detail = "qemu killed by the OOM killer %d time(s): %s" % (len(events), "; ".join(parts))
        if len(events) > 5:
            detail += " (last 5 shown)"
        if memcg:
            detail += ". The virt-launcher pod limit (guest memory plus overhead) was too small for this guest: " \
                      "raise its reserved memory"
        if host_wide:
            detail += ". The host itself ran out of memory and chose this VM: see HOST-KERNEL-ERRORS and the " \
                      "host's memory overcommit"
        dropped = sorted({h for h, _ in events if by_host[h].kernel_qemu_oom_dropped})
        if dropped:
            detail += ". %s older qemu kill(s) on %s were not kept (only the most recent 200 per host are): the " \
                      "count is a lower bound" % (sum(by_host[h].kernel_qemu_oom_dropped for h in dropped),
                                                  ", ".join(dropped))
        repeat = len(events)
        if target.startswith("host/"):
            per_pod = defaultdict(int)
            for _, k in events:
                per_pod[k.get("pod_uid") or ""] += 1
            uids = sorted(u for u in per_pod if u)
            # severity per VM: a pod's kills, or each kill line without a pod uid on its own
            repeat = max([per_pod[u] for u in uids] + [1])
            if uids:
                detail += ". The VM(s) could not be identified: %d pod(s) not found among the current virt-launcher " \
                          "pods or the containerd log (the VM restarted in a new pod, or was deleted, since): %s" % (
                              len(uids), ", ".join("%s (%d)" % (u, per_pod[u]) for u in uids[:5])
                              + (" and %d more" % (len(uids) - 5) if len(uids) > 5 else ""))
            if per_pod.get(""):
                detail += ". %d kill line(s) carry no pod uid: their VM could not be identified" % per_pod[""]
        elif target.startswith("pod/"):
            detail += ". The pod's VM is not among the VMs read (deleted, renamed or a truncated name)"
        severity = "critical" if repeat >= cfg["vm_qemu_oom_repeat"] else "warning"
        findings.append(Finding("VM-QEMU-OOM", severity, target, detail))
    # a host whose qemu kills went past their cap is not fully evaluated: never a pass for it
    partial = any(h.kernel_qemu_oom_dropped for h in read)
    return findings, _gap_counts(findings, len(read) < len(hosts) or partial)


# --- PCIDEVICE-CLAIM-ORPHANED --------------------------------------------------------------------

def _pci_claims(vms, cluster, cfg):
    claims = cluster.kind_items("PciDeviceClaim")
    if claims is None or not cluster.nodes:
        return [], counts(n=1)
    nodes = {n.get("name") for n in cluster.nodes}
    version = _version(cluster)
    findings, unknown = [], False
    for c in sorted(claims, key=lambda x: (x.get("metadata") or {}).get("name", "")):
        name = (c.get("metadata") or {}).get("name", "")
        spec = c.get("spec") or {}
        issues, severity = [], "info"
        node = spec.get("nodeName") or ""
        if node and node not in nodes:
            issues.append("claimed on node %s, which is no longer in the cluster: the device it reserves is gone, "
                          "the claim is left over" % node)
        if not spec.get("userName"):
            if version is None:
                unknown = True
            elif version < (1, 3, 0, 1):
                issues.append("no user name: before Harvester 1.3.0 a claim made by a user of an external "
                              "identity provider has an empty user name and the UI then refuses to assign or "
                              "release the device (harvester#4796)")
                severity = "warning"
        if issues:
            findings.append(Finding("PCIDEVICE-CLAIM-ORPHANED", severity, "pcideviceclaim/" + name, "; ".join(issues)))
    return findings, _gap_counts(findings, unknown)


# --- QUOTA-BLOCKS-MIGRATION ----------------------------------------------------------------------

def _quota(vms, cluster, cfg):
    quotas = cluster.kind_items("ResourceQuota")
    if quotas is None:
        return [], counts(n=1)
    version = _version(cluster)
    scaled = None if version is None else version >= (1, 2, 0, 1)  # Harvester raises the quota during a migration
    running = defaultdict(list)
    for vm in vms:
        if vm.running:
            running[vm.namespace].append(vm)
    vmi_uids = {vm.vmi_uid for vm in vms if vm.vmi_uid}
    findings, unknown = [], False
    for q in sorted(quotas, key=lambda x: ((x.get("metadata") or {}).get("namespace", ""),
                                           (x.get("metadata") or {}).get("name", ""))):
        meta = q.get("metadata") or {}
        ns = meta.get("namespace", "")
        hard, used = (q.get("spec") or {}).get("hard") or {}, (q.get("status") or {}).get("used") or {}
        issues, severity = [], "info"
        for res, parse, attr, unit in (("limits.memory", parse_quantity_bytes, "memory_limit_bytes", 1024 ** 3),
                                       ("limits.cpu", parse_cpu_milli, "cpu_limit_milli", 1000)):
            if res not in hard:
                continue
            h, u = parse(hard.get(res)), parse(used.get(res))
            if h is None or u is None:
                unknown = True
                continue
            label = "GiB" if unit > 1000 else "CPU"
            if u > h:
                issues.append("%s used %.1f %s above the hard limit %.1f: no new pod fits, a migration target "
                              "pod is refused" % (res, u / unit, label, h / unit))
                severity = "warning"
                continue
            sizes = [(getattr(vm, attr), vm) for vm in running.get(ns, []) if getattr(vm, attr)]
            if not sizes:
                continue
            biggest, vm = max(sizes, key=lambda x: x[0])
            if h - u < biggest:
                text = ("%s headroom %.1f %s below the limit of the largest running VM %s (%.1f %s)"
                        % (res, (h - u) / unit, label, vm.name, biggest / unit, label))
                if scaled is False:
                    issues.append(text + ": its migration target pod does not fit, live migration and node drains "
                                         "fail (Harvester scales the quota during a migration from 1.2.0 only)")
                    severity = "warning"
                elif scaled:
                    issues.append(text + ": Harvester raises the quota during a migration since 1.2.0, so this "
                                         "is context unless migrations fail with exceeded quota")
                else:
                    issues.append(text + " (Harvester version unknown: before 1.2.0 the migration would fail)")
        stale = [k for k in (meta.get("annotations") or {}) if k.startswith("harvesterhci.io/migratingUID-")
                 and k[len("harvesterhci.io/migratingUID-"):] not in vmi_uids]
        if stale:
            issues.append("%d migration annotation(s) left on the quota for VMIs that no longer exist (%s): the "
                          "quota stays raised or blocks the next scaling" % (len(stale), ", ".join(sorted(stale)[:3])))
            severity = "warning"
        if issues:
            findings.append(Finding("QUOTA-BLOCKS-MIGRATION", severity, "quota/%s/%s" % (ns, meta.get("name", "")),
                                    "; ".join(issues)))
    return findings, _gap_counts(findings, unknown)


# --- HOST-MULTIPATH-RISK -------------------------------------------------------------------------

def _san_sessions(h):
    """iSCSI sessions to external targets (Longhorn's own local target left out); None when unknown."""
    if h.iscsi_sessions is not None:
        return sum(n for t, n in h.iscsi_sessions.items() if not t.startswith(LONGHORN_TARGET))
    return h.iscsi_session_count


def _multipath_risk(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return [], counts(n=1)
    findings, c = [], counts()
    limit = SYSTEMD_MAX_NAMES * cfg["host_systemd_units_critical_percent"] / 100.0
    for h in hosts:
        tokens = (h.cmdline or "").split() if h.cmdline is not None else None
        sessions = _san_sessions(h)
        maps = h.multipath_maps
        issues, severity, unknown = [], "warning", []
        # 1. multipathd enabled while nothing is multipathed: it can claim local disks at boot
        if h.multipathd_enabled is None or maps is None or sessions is None:
            unknown.append("multipathd without SAN")
        elif h.multipathd_enabled and maps == 0 and sessions == 0:
            issues.append("multipathd is enabled but no SAN LUN, multipath map or iSCSI session exists: it can "
                          "grab the local disks at boot ('Can't open blockdev', emergency target)")
        # 2. multipath=off on the kernel command line (os.externalstorage disabled) with dm-multipath maps
        if tokens is None or maps is None:
            unknown.append("multipath=off with maps")
        elif "multipath=off" in tokens and maps > 0:
            text = ("multipath=off on the kernel command line while %d dm-multipath map(s) exist: the path devices "
                    "are not hidden from systemd, which loads one unit per path" % maps)
            if h.systemd_units is not None:
                text += " (%d loaded units, systemd stops at %d)" % (h.systemd_units, SYSTEMD_MAX_NAMES)
                if h.systemd_units >= limit:
                    severity = "critical"
            issues.append(text)
        # 3. nompath disables multipath entirely: each SAN path shows as its own disk
        if tokens is None or (maps is None and sessions is None):
            unknown.append("nompath with SAN")
        elif "nompath" in tokens and ((maps or 0) > 0 or (sessions or 0) > 0):
            issues.append("nompath on the kernel command line with SAN paths present: multipath is disabled and "
                          "every path appears as a separate disk")
        if h.systemd_units is not None and h.systemd_units >= limit and severity != "critical":
            issues.append("%d loaded systemd units, near systemd's limit of %d" % (h.systemd_units, SYSTEMD_MAX_NAMES))
            severity = "critical"
        if issues:
            c["finding"] += 1
            findings.append(Finding("HOST-MULTIPATH-RISK", severity, h.name, "; ".join(issues)))
        elif unknown:
            c["na"] += 1
        else:
            c["pass"] += 1
    return findings, c


# --- HOST-MGMT-BRIDGE-MAC-DRIFT ------------------------------------------------------------------

def _mgmt_bridge_mac(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return [], counts(n=1)
    version = _version(cluster)
    findings, c = [], counts()
    for h in hosts:
        if version is not None and version < (1, 7, 0, 0):
            c["pass"] += 1  # before 1.7.0 the bridge MAC was pinned by the network scripts
            continue
        links = {l.get("name"): l for l in h.links or []}
        bridge, bond = links.get("mgmt-br"), links.get("mgmt-bo")
        if bond is None and bridge is not None:
            # a single uplink: the NIC enslaved to the bridge
            bond = next((l for l in h.links if l.get("master") == "mgmt-br" and l.get("kind") not in ("veth", "bridge")),
                        None)
        if h.links is None or bridge is None or bond is None or not bridge.get("mac") or not bond.get("mac") \
                or version is None:
            c["na"] += 1
            continue
        drift = [b for b in [bridge] + [l for n, l in links.items() if str(n).startswith("mgmt-br.")]
                 if b.get("mac") and b["mac"].lower() != bond["mac"].lower()]
        if drift:
            c["finding"] += 1
            findings.append(Finding("HOST-MGMT-BRIDGE-MAC-DRIFT", "critical", h.name, "%s MAC %s differs from %s "
                                    "MAC %s: the bridge took the lowest MAC of its ports (a VM tap), the management "
                                    "address and the VIP move to it when that VM stops (harvester#11260)"
                                    % (", ".join(b["name"] for b in drift), drift[0]["mac"], bond["name"], bond["mac"])))
        else:
            c["pass"] += 1
    return findings, c


# --- HOST-SYSTEMD-LEAK ---------------------------------------------------------------------------

def _systemd_leak(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return [], counts(n=1)
    findings, c = [], counts()
    for h in hosts:
        if h.pid1_rss_kib is None or h.mountinfo_lines is None:
            c["na"] += 1
            continue
        rss_mib = h.pid1_rss_kib / 1024.0
        if rss_mib < cfg["host_pid1_rss_warn_mib"] or h.mountinfo_lines < cfg["host_mountinfo_lines_warn"]:
            c["pass"] += 1
            continue
        share = (rss_mib / 1024.0 / h.memory_gib * 100) if h.memory_gib else None
        severity = "critical" if share is not None and share >= cfg["host_pid1_rss_critical_percent"] else "warning"
        c["finding"] += 1
        findings.append(Finding("HOST-SYSTEMD-LEAK", severity, h.name,
                                "PID 1 (systemd) holds %.1f GiB%s with %d lines in the mount table: systemd keeps "
                                "state for every mount and grows with a mount table that piles up (systemd#37939)"
                                % (rss_mib / 1024.0, " (%.0f %% of the host memory)" % share if share is not None
                                   else "", h.mountinfo_lines)))
    return findings, c


# --- HOST-SLOW-DISK-ETCD -------------------------------------------------------------------------

def _disk_model(cluster, node, dev):
    name = (dev or "").rsplit("/", 1)[-1]
    h = next((x for x in cluster.hosts if x.name == node or x.name.split(".", 1)[0] == node.split(".", 1)[0]), None)
    for g in (h.disks if h is not None else None) or []:
        if name and name in (g.get("names") or []):
            return g.get("model") or ""
    return ""


def _slow_disk(vms, cluster, cfg):
    devices = cluster.kind_items("BlockDevice")
    if devices is None:
        return [], counts(n=1)
    per_node = defaultdict(list)
    for d in devices:
        spec, st = d.get("spec") or {}, d.get("status") or {}
        dev = st.get("deviceStatus") or {}
        if not spec.get("provisioned") or ((dev.get("details") or {}).get("driveType") or "").upper() != "HDD":
            continue
        per_node[spec.get("nodeName") or "?"].append(dev.get("devPath") or (d.get("metadata") or {}).get("name", ""))
    findings = []
    for node, devs in sorted(per_node.items()):
        models = [_disk_model(cluster, node, dev) for dev in devs]
        raid = [m for m in models if m and RAID_OR_VIRTUAL.search(m)]
        severity = "info" if len(raid) == len(devs) else "warning"
        detail = "Longhorn disk(s) reported as rotational (HDD): %s" % ", ".join(
            "%s%s" % (dev, " (%s)" % m if m else "") for dev, m in zip(devs, models))
        if raid:
            detail += ". %s a RAID volume or a virtual disk, which often reports rotational on SSDs: check the " \
                      "media" % ("All are" if severity == "info" else "Some are")
        findings.append(Finding("HOST-SLOW-DISK-ETCD", severity, node, detail))
    return findings, counts(f=len(findings), p=0 if findings else 1)


# --- VMI-STATE-DESYNC ----------------------------------------------------------------------------

def _vmi_desync(vms, cluster, cfg):
    now = reference_time(cluster)
    age = datetime.timedelta(minutes=cfg["vmi_desync_minutes"])
    findings, unknown = [], False
    if not cluster.vmi_read:
        return [], counts(n=1)
    for vm in vms:
        if not vm.vmi_deletion_timestamp:
            continue
        stuck = [f for f in vm.vmi_finalizers if f in KUBEVIRT_FINALIZERS]
        since = parse_time(vm.vmi_deletion_timestamp)
        if not stuck:
            continue
        if since is None:
            unknown = True
            continue
        if now - since >= age:
            findings.append(Finding("VMI-STATE-DESYNC", "warning", "%s/%s" % vm.key,
                                    "VMI deleting since %s with finalizer(s) %s still set: KubeVirt did not finish "
                                    "the deletion (kubevirt#16891)" % (_day_time(vm.vmi_deletion_timestamp),
                                                                       ", ".join(stuck))))
    pods = cluster.orphan_launcher_pods
    if pods is None:
        unknown = True
    known = {vm.key for vm in vms}
    for p in pods or []:
        if p.get("phase") != "Running":
            continue
        created = parse_time(p.get("created"))
        deleting = parse_time(p.get("deleting"))
        if created is None:
            unknown = True
            continue
        if now - created < age or (deleting is not None and now - deleting < age):
            continue  # a VM stopping or just started: normal for a few minutes
        vm = (p["namespace"], p.get("vm") or "")
        m = LAUNCHER_POD_RE.match(p["name"])
        if vm not in known and m:
            vm = (p["namespace"], m.group(1))
        target = "%s/%s" % vm if vm in known else "pod/%s/%s" % (p["namespace"], p["name"])
        findings.append(Finding("VMI-STATE-DESYNC", "warning", target,
                                "virt-launcher pod %s Running on %s since %s while its VMI no longer exists: a qemu "
                                "process may still run outside KubeVirt's control" % (
                                    p["name"], p.get("node") or "?", _day_time(p.get("created")))))
    return findings, _gap_counts(findings, unknown)


NODE_VM_RULES = [
    Rule("VM-QEMU-OOM", "VM killed by the out-of-memory killer", "warning", "all VMs",
         "The kernel OOM killer killed the qemu process of a VM: the guest crashed without warning. Each kill in the "
         "kernel log of the hosts is traced back to its VM through the pod of the killed task (the current "
         "virt-launcher pods, else the pod sandboxes of the containerd log). A memory cgroup kill means the VM "
         "outgrew its own pod limit (guest memory plus overhead), which busy or I/O-heavy guests do; a host-wide kill "
         "means the host ran out of memory and chose this VM, which HOST-KERNEL-ERRORS reports from the host side. "
         "Critical from vm_qemu_oom_repeat kills (2). Extends WIN-RESERVED-MEMORY, which only checks Windows VMs, to "
         "every guest. Not evaluable without a kernel log in the support bundle, nor on a host that logged more qemu "
         "kills than the 200 kept (the oldest were dropped).",
         "For a memory cgroup kill, give the VM more overhead: the harvesterhci.io/reservedMemory annotation or the "
         "additional-guest-memory-overhead-ratio setting. For a host-wide kill, reduce the memory overcommit of the "
         "host or move VMs away (HOST-MEM-OVERCOMMIT, HOST-RESERVED-LOW).",
         False, [HV_OOM_ISSUE, HV_OOM_OVERHEAD], check_fleet=_qemu_oom),
    Rule("PCIDEVICE-CLAIM-ORPHANED", "PCI device claim left over or without a user", "info", "cluster",
         "A PCIDeviceClaim reserves a host PCI device for passthrough. A claim on a node that is no longer in the "
         "cluster is left over. Before Harvester 1.3.0, a claim made by a user of an external identity provider had "
         "an empty user name and the UI could not assign or release the device (warning; a known issue fixed in "
         "1.3.0, harvester#4796). A claim no VM uses is normal: passthrough is enabled ahead of use. Not evaluable "
         "when claims or nodes were not read, or the version is unknown for an empty user name.",
         "Delete the claim of a removed node (Advanced, PCI Devices, disable passthrough); on 1.2 and earlier "
         "re-create an empty-user claim as a local user or upgrade to 1.3.0.",
         False, [HV_PCI_USERNAME], check_fleet=_pci_claims),
    Rule("QUOTA-BLOCKS-MIGRATION", "Namespace quota that blocks live migration", "warning", "cluster",
         "A live migration creates a second virt-launcher pod, which counts against the namespace ResourceQuota. "
         "Before Harvester 1.2.0 a quota whose headroom is smaller than the largest running VM's limits makes that "
         "pod fail, so migrations and node drains fail (warning). Since 1.2.0 Harvester raises the quota during a "
         "migration (races fixed in 1.4.2 and 1.5.0), so a tight quota alone is context (info). A quota used above "
         "its hard limit, or a harvesterhci.io/migratingUID-* annotation left for a VMI that no longer exists, is a "
         "warning on every version.",
         "Raise the quota (or the Rancher project quota) by at least the largest VM's limits, and remove migration "
         "annotations whose VMI is gone.",
         False, [HV_QUOTA_SCALING, HV_QUOTA_RACE, HV_QUOTA_ANNOTATION], check_fleet=_quota, upgrade_blocker=True),
    Rule("HOST-MULTIPATH-RISK", "Multipath set-up that can break a host", "warning", "host",
         "Explicit checks, each not evaluable when its data is missing: multipathd enabled with no SAN LUN, map "
         "or iSCSI session (it can claim the local disks at boot and drop the host to the emergency target); "
         "multipath=off on the kernel command line (Harvester's external storage disabled) while dm-multipath maps "
         "exist, so path devices are not hidden from systemd and every path loads units (critical from "
         "host_systemd_units_critical_percent, 80 %, of systemd's 131072 units, when the unit list was collected: a "
         "support bundle cannot list units); nompath on the kernel command line with SAN paths present. Distinct "
         "from HOST-MULTIPATH-PROFILE (vendor values) and HOST-STORAGE-PATH-EVENTS (path losses).",
         "Disable multipathd where no SAN is used, or enable external storage support (which turns multipath on "
         "consistently) where it is, as the Harvester third-party storage guide describes.",
         True, [HV_CSI, MULTIPATH_DOC], check_fleet=_multipath_risk),
    Rule("HOST-MGMT-BRIDGE-MAC-DRIFT", "Management bridge MAC differs from its uplink", "critical", "host",
         "Since Harvester 1.7.0 (NetworkManager) the mgmt-br bridge no longer pins its MAC to mgmt-bo: it takes the "
         "lowest MAC of its ports, a VM tap device, and when that VM stops or migrates the management address and the "
         "VIP move, cutting management for minutes (harvester#11260, open, fix planned for v1.11.0). Needs the host "
         "links with their MACs (the `ip link` of a full supportconfig); not evaluable otherwise. A bridge that "
         "happens to hold the bond's MAC passes even when not pinned.",
         "Pin the bridge MAC to the bond's: nmcli connection modify bridge-mgmt bridge.mac-address <mgmt-bo MAC>, "
         "made persistent as in the Harvester known-issue documentation.",
         False, [HV_MGMT_BR_MAC, HV_MGMT_BR_DOC], check_fleet=_mgmt_bridge_mac),
    Rule("HOST-SYSTEMD-LEAK", "systemd memory grown with a piled-up mount table", "warning", "host",
         "PID 1 resident memory above host_pid1_rss_warn_mib (2048 MiB) together with a mount table of "
         "host_mountinfo_lines_warn lines (5000) or more: systemd keeps state for every mount and grows when mounts "
         "pile up (systemd#37939, fixed in the kernel). Critical above host_pid1_rss_critical_percent (20 %) of the "
         "host memory. Many mounts with a small PID 1, or a large PID 1 alone, pass. Not evaluable without both "
         "values.",
         "Check the mount table for duplicated mounts, update the host OS to a kernel carrying the fix, and plan a "
         "reboot of the host.",
         True, [SYSTEMD_MOUNT_LEAK], check_fleet=_systemd_leak),
    Rule("HOST-SLOW-DISK-ETCD", "Longhorn disk on rotational media", "warning", "cluster",
         "A provisioned Harvester block device whose drive type is HDD: Longhorn replicas (and etcd when it shares "
         "the disk) need SSD or NVMe latency, as the hardware requirements ask. A hardware RAID volume or a virtual "
         "disk often reports rotational on SSDs: when every such disk of a node has such a model, the finding is "
         "info. The OS disk is not checked (a bundle does not name its partitions). Not evaluable when block "
         "devices were not read.",
         "Move Longhorn disks to SSD or NVMe, or confirm the media behind a RAID volume.",
         False, [HV_REQUIREMENTS, NDM_BLOCKDEVICE], check_fleet=_slow_disk),
    Rule("VMI-STATE-DESYNC", "VM instance out of sync with KubeVirt", "warning", "all VMs",
         "A VMI deleting for more than vmi_desync_minutes (10) with a KubeVirt finalizer still set (kubevirt#16891), "
         "or a running virt-launcher pod older than that whose VMI no longer exists: KubeVirt lost track of the VM "
         "and a qemu may run outside its control. A VM stopping or just started is left out by the age threshold. "
         "Not evaluable when VMIs or virt-launcher pods were not read.",
         "Check the VM's events and the virt-handler log of its node; remove the stuck finalizer or delete the orphan "
         "pod only once the qemu process is confirmed gone.",
         False, [KV_VMI_DESYNC], check_fleet=_vmi_desync),
]
