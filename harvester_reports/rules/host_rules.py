"""0.8.0 host rules (scope "host"): overallocation, storage, network, homogeneity, tuning, time.

Every check runs per HostRecord: "na" when the data it needs was not collected for that host (the
detail says which source was missing), "pass" when the host is out of scope (no iSCSI, no SAN,
nothing running). Thresholds come from the config (documented defaults in config.py); multipath
values come from the storage vendor's public documentation (VENDOR_PROFILES)."""
import datetime
from collections import Counter, defaultdict

from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import counts, reference_time
from harvester_reports.hosts import package_priority
from harvester_reports.sources.nodes import PSTATE_DRIVERS, TAINT_FLAGS, _base_disk

HV_HOST = "https://docs.harvesterhci.io/v1.8/host/"
HV_ADVANCED = "https://docs.harvesterhci.io/v1.8/advanced/index"
HV_NETWORK = "https://docs.harvesterhci.io/v1.8/networking/index"
HV_CSI = "https://docs.harvesterhci.io/v1.8/advanced/csidriver"
HV_TROUBLESHOOT = "https://docs.harvesterhci.io/v1.8/troubleshooting/harvester"
KV_OVERCOMMIT = "https://kubevirt.io/user-guide/compute/node_overcommit/"
KV_NUMA = "https://kubevirt.io/user-guide/compute/numa/"
KV_HW = "https://kubevirt.io/user-guide/compute/virtual_hardware/"
K8S_RESERVED = "https://kubernetes.io/docs/tasks/administer-cluster/reserve-compute-resources/"
GKE_RESERVED = "https://cloud.google.com/kubernetes-engine/docs/concepts/plan-node-sizes#memory_reservations"
HV_MEM_RESERVE_ISSUE = "https://github.com/harvester/harvester/issues/12523"
HV_NODE_FREEZE_ISSUE = "https://github.com/harvester/harvester/issues/12269"
K8S_SWAP = "https://kubernetes.io/docs/concepts/cluster-administration/swap-memory-management/"
LONGHORN_SETTINGS = "https://longhorn.io/docs/1.9.0/references/settings/"
OPEN_ISCSI = "https://github.com/open-iscsi/open-iscsi/blob/master/README"
KERNEL_THP = "https://docs.kernel.org/admin-guide/mm/transhuge.html"
KERNEL_CPUFREQ = "https://docs.kernel.org/admin-guide/pm/cpufreq.html"
KERNEL_CPUIDLE = "https://docs.kernel.org/admin-guide/pm/cpuidle.html"
KERNEL_TIMEKEEPING = "https://docs.kernel.org/timers/timekeeping.html"
KERNEL_BLK_MQ = "https://docs.kernel.org/block/blk-mq.html"
CHRONY = "https://chrony-project.org/doc/4.6/chrony.conf.html"
EVERPURE_DM = "https://support.everpuredata.com/r/linux/recommended-dmmultipath-settings"
EVERPURE_SUSE_ISCSI = "https://support.everpuredata.com/r/linux/suse-iscsi-best-practices-multipath-configuration"
MULTIPATH_DOC = "https://documentation.suse.com/sles/15-SP7/html/SLES-all/cha-multipath.html"
KERNEL_BONDING = "https://docs.kernel.org/networking/bonding.html"
SMARTMONTOOLS = "https://www.smartmontools.org/wiki/FAQ"
KERNEL_PROC_STATES = "https://docs.kernel.org/filesystems/proc.html"
KERNEL_TAINTED = "https://docs.kernel.org/admin-guide/tainted-kernels.html"
KERNEL_MODULE_SIGNING = "https://docs.kernel.org/admin-guide/module-signing.html"
KERNEL_HW_VULN = "https://docs.kernel.org/admin-guide/hw-vuln/index.html"
MPSTAT_MAN = "https://man7.org/linux/man-pages/man1/mpstat.1.html"
IOSTAT_MAN = "https://man7.org/linux/man-pages/man1/iostat.1.html"
HV_UPGRADE = "https://docs.harvesterhci.io/v1.8/upgrade/index"
HV_KSM = "https://docs.harvesterhci.io/v1.8/host/#ksmtuned-mode"
KERNEL_KSM = "https://docs.kernel.org/admin-guide/mm/ksm.html"

# Multipath device settings recommended by storage vendors (values only, from their public pages).
# A value given as a tuple accepts any of its members ("0" and "fail" both stop queueing at once).
VENDOR_PROFILES = {
    "pure": {
        "label": "Pure Storage / Everpure FlashArray (SCSI)",
        "vendor": "PURE", "product": "FlashArray",
        "detect": {"iscsi_target": "purestorage", "disk_model": "FlashArray"},
        "values": {"path_selector": "service-time 0", "path_grouping_policy": "group_by_prio", "prio": "alua",
                   "hardware_handler": "1 alua", "failback": "immediate", "path_checker": "tur",
                   "fast_io_fail_tmo": "10", "dev_loss_tmo": "600", "no_path_retry": ("0", "fail"),
                   "features": "0"},
        "references": [EVERPURE_DM, EVERPURE_SUSE_ISCSI],
    },
}
KERNEL_ERROR_KINDS = (("mce_uncorrected", "uncorrected hardware error"), ("mce", "hardware error (MCE)"),
                      ("hard_lockup", "hard lockup"), ("soft_lockup", "soft lockup"), ("hung_task", "hung task"),
                      ("rcu_stall", "RCU stall"), ("oom_kill", "kernel OOM kill"),
                      ("cgroup_oom_kill", "memory cgroup OOM kill"))
DEEP_CSTATES = ("C3", "C6", "C7", "C8", "C9", "C10")
OUT_OF_SCOPE_MODELS = ("", "host-model", "host-passthrough")


def _n(x) -> str:
    return "{:,}".format(int(x)).replace(",", " ")


def _day(ts: str) -> str:
    return (ts or "")[:10]


def _missing(h, source, what):
    """The na detail: what is missing and why that source has nothing for this host."""
    st = (h.sources or {}).get(source) or {}
    why = st.get("detail") or "not collected"
    if st.get("status") in ("ok", "partial"):
        return "%s not collected for this host" % what
    return "%s unknown: %s" % (what, why)


def _run(rule_id, severity, hosts, check):
    findings, c = [], counts()
    for h in hosts:
        out = check(h)
        c[out[0]] += 1
        if out[0] == "finding":
            findings.append(Finding(rule_id, out[2] if len(out) > 2 else severity, h.name, out[1]))
    return findings, c


NOT_COMPARED = "in the support bundle only, no node of this name in the cluster: left out of the comparisons between hosts"


def _compared(check):
    """A check that compares hosts: a bundle host matching no node of the cluster is not evaluable."""
    def wrapped(h):
        return ("na", NOT_COMPARED) if not h.in_cluster else check(h)
    return wrapped


def _peers(hosts):
    return [h for h in hosts if h.in_cluster]


def _api_hosts(cluster):
    return [h for h in cluster.hosts if (h.sources.get("api") or {}).get("status") == "ok"]


def _no_hosts(cluster):
    return [], counts(n=1)


def _majority(values):
    """The most common value and its count (ties: the smallest value, for a stable report)."""
    counter = Counter(values)
    top = max(counter.values())
    return sorted(v for v, n in counter.items() if n == top)[0], top


# --- overallocation --------------------------------------------------------------------------

def _cpu_overcommit(vms, cluster, cfg):
    hosts = _api_hosts(cluster)
    if not hosts:
        return _no_hosts(cluster)
    pct = (cluster.overcommit or {}).get("cpu")
    warn = pct / 100.0 if isinstance(pct, (int, float)) and not isinstance(pct, bool) and pct > 0 \
        else cfg["host_cpu_overcommit_warn"]
    origin = "overcommit-config cpu %s %%" % pct if warn != cfg["host_cpu_overcommit_warn"] or pct else "default"

    def check(h):
        if h.vcpu_running is None:
            return ("na", "running VMs not read")
        if not h.threads:
            return ("na", "host threads unknown")
        ratio = h.vcpu_running / float(h.threads)
        detail = "%d vCPU of running VMs on %d threads (%.1fx)" % (h.vcpu_running, h.threads, ratio)
        if ratio > warn:
            return ("finding", "%s, above %.0fx (%s)" % (detail, warn, origin), "warning")
        if ratio > cfg["host_cpu_overcommit_info"]:
            return ("finding", "%s, above %gx" % (detail, cfg["host_cpu_overcommit_info"]), "info")
        return ("pass", detail)
    return _run("HOST-CPU-OVERCOMMIT", "warning", hosts, check)


def _mem_overcommit(vms, cluster, cfg):
    hosts = _api_hosts(cluster)
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.memory_running_gib is None:
            return ("na", "running VMs not read")
        if not h.alloc_memory_gib:
            return ("na", "allocatable memory unknown")
        ratio = h.memory_running_gib / h.alloc_memory_gib
        if ratio > cfg["host_memory_overcommit_warn"]:
            return ("finding", "%.0f GiB guest memory of running VMs on %.0f GiB allocatable (%.0f%%), %.0f GiB physical"
                    % (h.memory_running_gib, h.alloc_memory_gib, ratio * 100, h.memory_gib or 0))
        return ("pass", "")
    return _run("HOST-MEM-OVERCOMMIT", "warning", hosts, check)


def _ksm_off(vms, cluster, cfg):
    hosts = _api_hosts(cluster)
    if not hosts:
        return _no_hosts(cluster)
    read = "Ksmtuned" in (cluster.collected or [])
    pct = (cluster.overcommit or {}).get("memory")
    pct = pct if isinstance(pct, (int, float)) and not isinstance(pct, bool) else None

    def check(h):
        if not read:
            return ("na", "Ksmtuned objects (ksmtuneds.node.harvesterhci.io) not read")
        if h.ksm_run is None:
            return ("na", "no Ksmtuned object for this host")
        if h.ksm_run == "run":
            return ("pass", "ksmtuned running (it starts KSM when available memory falls below its threshold)")
        why = []
        if pct is not None and pct > 100:
            why.append("overcommit-config memory %g %%" % pct)
        guest_known = h.memory_running_gib is not None and bool(h.alloc_memory_gib)
        if guest_known and h.memory_running_gib > h.alloc_memory_gib:
            why.append("%.0f GiB guest memory of running VMs above %.0f GiB allocatable"
                       % (h.memory_running_gib, h.alloc_memory_gib))
        if why:
            return ("finding", "KSM not running (spec.run %s) while %s" % (h.ksm_run or "unset", " and ".join(why)))
        # pass only when both figures are known: missing data is never a pass
        missing = ([] if pct is not None else ["overcommit-config not read"]) + \
            ([] if guest_known else ["guest memory or allocatable memory not read"])
        if missing:
            return ("na", "KSM not running; %s, and nothing known shows an overcommit" % " and ".join(missing))
        return ("pass", "KSM not running, no memory overcommit")
    return _run("HOST-KSM-OFF-OVERCOMMIT", "info", hosts, check)


def reserved_need(memory_gib, cfg):
    """Memory to keep from pods for a host of memory_gib: the flat host_reserved_min_percent when set,
    else the tiered kube-reserved formula of managed Kubernetes (host_reserved_tiers then
    host_reserved_above_percent), never below host_reserved_min_gib."""
    if cfg["host_reserved_min_percent"] > 0:
        need = memory_gib * cfg["host_reserved_min_percent"] / 100.0
    else:
        need, left = 0.0, memory_gib
        for size, pct in cfg["host_reserved_tiers"]:
            part = min(left, size)
            need += part * pct / 100.0
            left -= part
        need += max(left, 0) * cfg["host_reserved_above_percent"] / 100.0
    return max(cfg["host_reserved_min_gib"], need)


def _reserved_low(vms, cluster, cfg):
    hosts = _api_hosts(cluster)
    if not hosts:
        return _no_hosts(cluster)
    tiers = ", ".join("%g %% of the %s %g GiB" % (pct, "next" if i else "first", size)
                      for i, (size, pct) in enumerate(cfg["host_reserved_tiers"]))
    basis = ("%g %% of memory" % cfg["host_reserved_min_percent"] if cfg["host_reserved_min_percent"] > 0
             else "tiered: %s, %g %% above" % (tiers, cfg["host_reserved_above_percent"]))

    def check(h):
        if h.reserved_memory_gib is None or not h.memory_gib:
            return ("na", "capacity or allocatable memory unknown")
        need = reserved_need(h.memory_gib, cfg)
        if h.reserved_memory_gib < need:
            args = ", ".join("%s=%s" % kv for kv in sorted(h.kubelet_reserved.items()))
            return ("finding", "%.1f GiB of %.0f GiB kept from pods (capacity - allocatable), below %.1f GiB (%s)%s"
                    % (h.reserved_memory_gib, h.memory_gib, need, basis,
                       "; kubelet %s" % args if args else ""))
        return ("pass", "")
    return _run("HOST-RESERVED-LOW", "warning", hosts, check)


def _numa_fit(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    running = defaultdict(list)
    for vm in vms:
        if vm.running and vm.node:
            running[vm.node].append(vm)

    def check(h):
        if not h.numa_nodes:
            return ("na", _missing(h, "bundle", "NUMA layout (lscpu of the supportconfig)"))
        if h.numa_nodes == 1:
            return ("pass", "one NUMA node")
        if h.vms_running is None:
            return ("na", "running VMs not read")
        threads = min(h.numa_cpus) if h.numa_cpus else (h.threads or 0) // h.numa_nodes
        mem = h.numa_memory_gib or 0
        big = [vm for vm in running.get(h.name, []) if not vm.numa
               and ((threads and vm.vcpu > threads) or (mem and vm.memory_gib > mem))]
        if not big:
            return ("pass", "")
        big.sort(key=lambda v: (-v.vcpu, -v.memory_gib, v.key))
        return ("finding", "%d running VM(s) larger than one NUMA node (%d threads, %.0f GiB): %s" % (
            len(big), threads, mem, ", ".join("%s/%s (%d vCPU, %.0f GiB)" % (v.namespace, v.name, v.vcpu, v.memory_gib)
                                             for v in big[:5]) + (", ..." if len(big) > 5 else "")))
    return _run("HOST-NUMA-FIT", "warning", hosts, check)


# --- storage ---------------------------------------------------------------------------------

def _initiator_dup(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    owners = defaultdict(list)
    for h in _peers(hosts):
        if h.iscsi_initiator:
            owners[h.iscsi_initiator].append(h.name)

    def check(h):
        if h.iscsi_initiator is None:
            return ("na", _missing(h, "bundle", "iSCSI initiator name"))
        if not h.iscsi_initiator:
            return ("finding", "no InitiatorName in /etc/iscsi/initiatorname.iscsi: the host cannot log in to an "
                               "iSCSI target and its uniqueness is not checkable", "warning")
        others = [n for n in owners.get(h.iscsi_initiator, []) if n != h.name]
        if others:
            return ("finding", "initiator name %s also used by %s" % (h.iscsi_initiator, ", ".join(sorted(others))))
        return ("pass", "")
    return _run("HOST-ISCSI-INITIATOR-DUP", "critical", hosts, _compared(check))


def _iscsi_paths(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    by_host = {h.name: h.iscsi_sessions for h in _peers(hosts) if h.iscsi_sessions is not None}
    targets = sorted({t for paths in by_host.values() for t in paths})
    minimum = cfg["host_iscsi_min_paths"]

    def check(h):
        if h.iscsi_sessions is None:
            # Sessions could not be read in the supportconfig: iscsiadm -m node only lists what was
            # once configured, stale after a target is removed, so it is not compared as if it were
            # live path redundancy, only named as a weaker hint.
            if h.iscsi_node_paths is None:
                return ("na", _missing(h, "bundle", "iSCSI sessions"))
            if not h.iscsi_node_paths:
                return ("na", "iSCSI sessions not readable in the supportconfig; no target configured either")
            return ("na", "iSCSI sessions not readable in the supportconfig; configured but not confirmed active: %s"
                    % ", ".join(sorted(h.iscsi_node_paths)))
        if not targets:
            return ("pass", "no iSCSI target")
        issues = []
        for t in targets:
            n = h.iscsi_sessions.get(t, 0)
            best = max(paths.get(t, 0) for paths in by_host.values())
            if n < best or n < minimum:
                issues.append("%s: %d (%s %d)" % (t, n, "other nodes up to" if n < best else "minimum", max(best, minimum)
                                                 if n < best else minimum))
        return ("finding", "sessions per target: %s" % "; ".join(issues)) if issues else ("pass", "")
    return _run("HOST-ISCSI-PATHS", "warning", hosts, _compared(check))


def _norm(value) -> str:
    return " ".join(str(value).replace('"', "").split()).lower()


def _vendors(h):
    found = set()
    for key, prof in VENDOR_PROFILES.items():
        det = prof["detect"]
        stanzas = (h.multipath or {}).get("devices") or []
        if any(_norm(d.get("vendor", "")) == prof["vendor"].lower() for d in stanzas):
            found.add(key)
        if any(det["iscsi_target"] in t for t in list((h.iscsi_sessions or {})) + list((h.iscsi_node_paths or {}))):
            found.add(key)
        if any(det["disk_model"].lower() in (d.get("model") or "").lower() for d in h.disks or []):
            found.add(key)
    return sorted(found)


def _mp_signature(mp):
    if mp is None:
        return "none"
    devices = sorted(tuple(sorted((k, _norm(v)) for k, v in d.items())) for d in mp.get("devices") or [])
    return repr((sorted((k, _norm(v)) for k, v in (mp.get("defaults") or {}).items()), devices))


def _multipath_profile(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    read = [h for h in _peers(hosts) if h.multipath_read]
    signatures = Counter(_mp_signature(h.multipath) for h in read)
    majority, top = _majority([_mp_signature(h.multipath) for h in read]) if read else (None, 0)

    def check(h):
        if not h.multipath_read:
            return ("na", _missing(h, "bundle", "multipath configuration (etc.txt of the supportconfig)"))
        issues = []
        for key in _vendors(h):
            prof = VENDOR_PROFILES[key]
            if h.multipath is None or ("/etc/multipath.conf" not in h.multipath.get("files", ["/etc/multipath.conf"])
                                       and not h.multipath.get("devices")):
                issues.append("%s storage seen, no /etc/multipath.conf: multipath-tools built-in values apply "
                              "(check `multipath -t`)" % prof["label"])
                continue
            stanza = next((d for d in h.multipath.get("devices") or []
                           if _norm(d.get("vendor", "")) == prof["vendor"].lower()
                           and prof["product"].lower() in _norm(d.get("product", ""))), None)
            if stanza is None:
                issues.append("%s storage seen, no device section for vendor %s product %s"
                              % (prof["label"], prof["vendor"], prof["product"]))
                continue
            wrong = []
            for k, expected in prof["values"].items():
                allowed = expected if isinstance(expected, tuple) else (expected,)
                actual = stanza.get(k)
                if actual is None or _norm(actual) not in [_norm(a) for a in allowed]:
                    wrong.append("%s %s (vendor: %s)" % (k, actual if actual is not None else "unset",
                                                        " or ".join(allowed)))
            if wrong:
                issues.append("%s device section differs from the vendor values: %s" % (prof["label"], "; ".join(wrong)))
        if len(read) > 1 and len(signatures) > 1 and _mp_signature(h.multipath) != majority:
            issues.append("multipath.conf differs from %d other node(s)" % top)
        if issues:
            return ("finding", " | ".join(issues))
        return ("pass", "" if h.multipath or _vendors(h) else "no multipath configuration, no known SAN vendor")
    return _run("HOST-MULTIPATH-PROFILE", "warning", hosts, _compared(check))


def _vendor_rules(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    with_oem = [h for h in _peers(hosts) if h.oem_files is not None]
    holders = defaultdict(set)
    cats = {}
    for h in with_oem:
        for f in h.oem_files:
            if f.get("categories"):
                holders[f["name"]].add(h.name)
                cats[f["name"]] = f["categories"]

    def check(h):
        if h.oem_files is None:
            return ("na", _missing(h, "bundle", "OEM files"))
        missing, alone = [], []
        for name, owners in sorted(holders.items()):
            if len(owners) == len(with_oem):
                continue
            label = "%s (%s)" % (name, ", ".join(cats[name]))
            if h.name not in owners and len(owners) * 2 > len(with_oem):
                missing.append("%s, on %d of %d nodes" % (label, len(owners), len(with_oem)))
            elif h.name in owners and len(owners) * 2 <= len(with_oem):
                alone.append("%s, on %d of %d nodes" % (label, len(owners), len(with_oem)))
        parts = (["missing " + "; ".join(missing)] if missing else []) + (["only here and on few nodes: " + "; ".join(alone)]
                                                                           if alone else [])
        return ("finding", " | ".join(parts)) if parts else ("pass", "")
    return _run("HOST-VENDOR-RULES-MISSING", "warning", hosts, _compared(check))


def _longhorn_disk_names(h):
    """Device names on this host whose lsblk model marks them as a Longhorn volume (the local iSCSI
    disk of an attached engine, reported as model VIRTUAL-DISK): a kernel I/O error on one of them
    is a volume problem, not a host disk problem."""
    return {n for d in h.disks or [] for n in d.get("names") or [] if (d.get("model") or "").strip().lower() == "virtual-disk"}


def _disk_issue(ev, longhorn):
    """(count, device note) for a kernel event, lines on a Longhorn device excluded; the device note
    names up to 5 devices by error count, descending."""
    devices = ev.get("devices") or {}
    count = ev["count"] - sum(n for d, n in devices.items() if d in longhorn)
    named = sorted(((d, n) for d, n in devices.items() if d not in longhorn), key=lambda dn: (-dn[1], dn[0]))
    if not named:
        return count, ""
    shown = ", ".join("%s (%s)" % (d, _n(n)) for d, n in named[:5])
    return count, " on %s%s" % (shown, ", ..." if len(named) > 5 else "")


def _disk_errors(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.kernel_events is None and h.disks is None:
            return ("na", _missing(h, "bundle", "kernel log and disks"))
        longhorn = _longhorn_disk_names(h)
        issues, severity = [], "info"
        for kind, label in (("io_error", "I/O error"), ("beyond_end", "\"beyond end of device\"")):
            ev = (h.kernel_events or {}).get(kind)
            if ev and ev.get("count"):
                count, note = _disk_issue(ev, longhorn)
                if count <= 0:
                    continue
                issues.append("%s %s line(s)%s from %s to %s" % (_n(count), label, note, _day(ev.get("first")),
                                                                 _day(ev.get("last"))))
                if kind == "beyond_end" or count >= cfg["host_disk_io_error_lines_warn"]:
                    severity = "warning"
        for d in h.disks or []:
            if d.get("smart") and d["smart"].upper() not in ("PASSED", "OK"):
                severity = "critical"
                issues.append("SMART %s on %s (%s)" % (d["smart"], ", ".join(d.get("names") or []), d.get("model") or "?"))
        unchecked = []
        if h.kernel_events is None:
            unchecked.append("kernel log not read: I/O errors not checked")
        elif h.kernel_log_incomplete:
            unchecked.append(h.kernel_log_incomplete)
        if h.disks is None:
            unchecked.append("disks (lsblk, smartctl) not read: SMART health not checked")
        if issues:
            return ("finding", "; ".join(issues + unchecked), severity)
        if unchecked:
            return ("na", "; ".join(unchecked))
        return ("pass", "")
    return _run("HOST-DISK-ERRORS", "warning", hosts, check)


def _disk_scheduler(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    allowed = set(cfg["host_disk_schedulers"])

    def check(h):
        if h.disks is None:
            return ("na", _missing(h, "bundle", "disks (lsblk of the supportconfig)"))
        odd = ["%s on %d %s disk(s) (%s)" % (d["scheduler"], d.get("count", 1), d.get("model") or "?",
                                             ", ".join(d.get("names") or []))
               for d in h.disks if d.get("rotational") is False and d.get("scheduler") and d["scheduler"] not in allowed]
        odd += ["%s on %d device-mapper device(s)" % (s, n) for s, n in sorted(h.dm_schedulers.items())
                if s not in allowed]
        return ("finding", "; ".join(odd)) if odd else ("pass", "")
    return _run("HOST-DISK-SCHEDULER", "info", hosts, check)


def _longhorn_pressure(vms, cluster, cfg):
    hosts = _api_hosts(cluster)
    if not hosts:
        return _no_hosts(cluster)
    try:
        minimum = float(cluster.longhorn_settings.get("storage-minimal-available-percentage"))
        origin = "Longhorn setting"
    except (TypeError, ValueError):
        minimum, origin = float(cfg["longhorn_disk_min_available_percentage"]), "default"

    def check(h):
        if h.longhorn_disks is None:
            return ("na", "Longhorn nodes not read")
        issues = []
        for d in h.longhorn_disks:
            if d.get("maximum_gib") and d.get("available_gib") is not None:
                pct = 100.0 * d["available_gib"] / d["maximum_gib"]
                if pct < minimum:
                    issues.append("%s: %.0f%% available (%.0f of %.0f GiB), below %.0f%% (%s)" % (
                        d.get("path") or d.get("name"), pct, d["available_gib"], d["maximum_gib"], minimum, origin))
            if d.get("schedulable") is False and d.get("allow_scheduling") is not False:
                issues.append("%s: not schedulable" % (d.get("path") or d.get("name")))
        return ("finding", "; ".join(issues)) if issues else ("pass", "" if h.longhorn_disks else "no Longhorn disk")
    return _run("LONGHORN-DISK-PRESSURE", "warning", hosts, check)


# --- network ---------------------------------------------------------------------------------

def _uplinks(h, cluster):
    """{vlan config name: (cluster network, MTU, uplink NIC names)} that apply to this host."""
    by_name = {v["name"]: v for v in cluster.vlanconfigs}
    names = {s["vlan_config"] for s in cluster.vlan_status if s.get("node") == h.name}
    if not names:  # no VlanStatus: a VLAN config whose node selector matches the hostname label
        for v in cluster.vlanconfigs:
            sel = v.get("node_selector") or {}
            if not sel or sel.get("kubernetes.io/hostname") in (h.name, h.name.split(".", 1)[0]):
                names.add(v["name"])
    return {n: (by_name[n]["cluster_network"], by_name[n].get("mtu"), by_name[n].get("nics") or [])
            for n in sorted(names) if n in by_name}


def _watched(name, uplink_nics):
    base = name.split(".", 1)[0]
    return base.endswith("-br") or base.endswith("-bo") or name in uplink_nics


def _mtu(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    all_nics = {n for v in cluster.vlanconfigs for n in v.get("nics") or []}
    values = defaultdict(list)
    for h in _peers(hosts):
        for nic in h.nics or []:
            if nic.get("mtu") is not None and _watched(nic["name"], all_nics):
                values[nic["name"]].append(nic["mtu"])

    def check(h):
        if h.nics is None:
            return ("na", _missing(h, "prometheus", "interface MTU (node-exporter)"))
        issues = []
        mtus = {n["name"]: n.get("mtu") for n in h.nics}
        for _, (cn, mtu, _nics) in _uplinks(h, cluster).items():
            for dev in (cn + "-br", cn + "-bo"):
                if mtus.get(dev) is not None and mtu and mtus[dev] < mtu:
                    issues.append("%s MTU %d, below the cluster network %s MTU %d" % (dev, mtus[dev], cn, mtu))
        for name, mtu in sorted(mtus.items()):
            if mtu is None or name not in values or len(values[name]) < 2:
                continue
            common, n = _majority(values[name])
            if mtu != common and n > 1:
                issues.append("%s MTU %d, %d other node(s) %d" % (name, mtu, n, common))
        return ("finding", "; ".join(issues)) if issues else ("pass", "")
    return _run("HOST-MTU", "warning", hosts, _compared(check))


def _link(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    speeds = defaultdict(list)
    for h in _peers(hosts):
        nics = {n["name"]: n for n in h.nics or []}
        for vc, (_, _, uplinks) in _uplinks(h, cluster).items():
            for u in uplinks:
                if (nics.get(u) or {}).get("speed_mbps"):
                    speeds[(vc, u)].append(nics[u]["speed_mbps"])

    def check(h):
        if h.nics is None:
            return ("na", _missing(h, "prometheus", "link state (node-exporter)"))
        ups = _uplinks(h, cluster)
        if not ups:
            return ("pass", "no VLAN config uplink on this node")
        nics = {n["name"]: n for n in h.nics}
        issues = []
        for vc, (cn, _, uplinks) in ups.items():
            seen = {u: nics[u] for u in uplinks if u in nics}
            for u, nic in sorted(seen.items()):
                if nic.get("carrier") == 0:
                    issues.append("%s carrier down (uplink of %s)" % (u, vc))
            local = {nic.get("speed_mbps") for nic in seen.values() if nic.get("speed_mbps")}
            if len(local) > 1:
                issues.append("uplinks of %s at different speeds: %s" % (vc, ", ".join(
                    "%s %s Mb/s" % (u, nic.get("speed_mbps")) for u, nic in sorted(seen.items()))))
            for u, nic in sorted(seen.items()):
                s = nic.get("speed_mbps")
                if s and len(speeds[(vc, u)]) > 1:
                    common, n = _majority(speeds[(vc, u)])
                    if s != common and n > 1:
                        issues.append("%s at %s Mb/s, %d other node(s) %s Mb/s" % (u, s, n, common))
        return ("finding", "; ".join(issues)) if issues else ("pass", "")
    return _run("HOST-LINK", "warning", hosts, _compared(check))


def _bond(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.bonds is None:
            return ("na", _missing(h, "prometheus", "bond state (node-exporter)"))
        bad = ["%s: %s of %s members active" % (b["name"], b.get("active"), b.get("slaves")) for b in h.bonds
               if b.get("active") is not None and b.get("slaves") is not None and b["active"] < b["slaves"]]
        return ("finding", "; ".join(bad)) if bad else ("pass", "")
    return _run("HOST-BOND-DEGRADED", "warning", hosts, check)


def _nic_errors(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.nics is None:
            return ("na", _missing(h, "prometheus", "interface counters (node-exporter)"))
        issues = []
        for nic in h.nics:
            errs = (nic.get("rx_errors") or 0) + (nic.get("tx_errors") or 0)
            drops = (nic.get("rx_drops") or 0) + (nic.get("tx_drops") or 0)
            if errs > cfg["host_nic_errors_per_second"]:
                issues.append("%s %.1f errors/s" % (nic["name"], errs))
            if drops > cfg["host_nic_drops_per_second"]:
                issues.append("%s %.0f drops/s" % (nic["name"], drops))
        return ("finding", "; ".join(issues)) if issues else ("pass", "")
    return _run("HOST-NIC-ERRORS", "warning", hosts, check)


# --- homogeneity -----------------------------------------------------------------------------

def _cpu_mismatch(vms, cluster, cfg):
    hosts = [h for h in cluster.hosts if h.schedulable is not False]
    if not hosts:
        return _no_hosts(cluster)
    # only nodes where virt-handler runs (kubevirt.io/schedulable=true) take VMs and carry the
    # KubeVirt CPU labels: a witness node is neither compared nor a reference
    peers = [h for h in _peers(hosts) if h.kubevirt_schedulable]
    named = sorted({vm.cpu_model for vm in vms if vm.cpu_model not in OUT_OF_SCOPE_MODELS}
                   | ({cluster.default_cpu_model} if cluster.default_cpu_model not in (None,) + OUT_OF_SCOPE_MODELS
                      else set()))
    models = [h.kubevirt_host_model or h.cpu_model for h in peers if h.kubevirt_host_model or h.cpu_model]
    common, n = _majority(models) if models else (None, 0)
    feature_sets = [set(h.kubevirt_features) for h in peers if h.kubevirt_features]
    feature_count = Counter(f for s in feature_sets for f in s)

    def check(h):
        model = h.kubevirt_host_model or h.cpu_model
        if not model and h.kubevirt_cpu_models is None:
            return ("na", "CPU model unknown (node labels and supportconfig missing)")
        if h.kubevirt_schedulable is None:
            return ("na", "node labels not read: whether the node takes VMs (kubevirt.io/schedulable) is unknown")
        if not h.kubevirt_schedulable:
            return ("pass", "takes no VMs (no kubevirt.io/schedulable=true label: witness node or no virt-handler)")
        issues, severity = [], "warning"
        if h.kubevirt_cpu_models:  # an empty list is unknown (labels not set yet), not "nothing offered"
            missing = [m for m in named if m not in h.kubevirt_cpu_models]
            if missing:
                severity = "critical"
                issues.append("CPU model(s) used by VMs not offered here: %s" % ", ".join(missing))
        if model and common and model != common and n > 1:
            issues.append("CPU %s, %d other node(s) %s" % (model, n, common))
        if h.kubevirt_features and len(feature_sets) > 1:
            lacking = sorted(f for f, c in feature_count.items() if c * 2 > len(feature_sets)
                             and f not in h.kubevirt_features)
            if lacking:
                issues.append("CPU features most nodes have and this one lacks: %s" % ", ".join(lacking[:12])
                              + (", ..." if len(lacking) > 12 else ""))
        if issues:
            return ("finding", "; ".join(issues), severity)
        if named and not h.kubevirt_cpu_models:
            return ("na", "CPU models offered unknown (no cpu-model label): %s not checked" % ", ".join(named))
        return ("pass", "")
    return _run("HOST-CPU-MISMATCH", "warning", hosts, _compared(check))


VERSION_FIELDS = (("kernel", "kernel"), ("os_image", "OS image"), ("kubelet_version", "kubelet"),
                  ("container_runtime", "container runtime"), ("harvester_version", "Harvester"))


def _version_skew(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    majors = {}
    for key, _ in VERSION_FIELDS:
        vals = [getattr(h, key) for h in _peers(hosts) if getattr(h, key)]
        if len(set(vals)) > 1:
            majors[key] = _majority(vals)

    def check(h):
        if not any(getattr(h, key) for key, _ in VERSION_FIELDS):
            return ("na", "versions unknown")
        issues = []
        for key, label in VERSION_FIELDS:
            v = getattr(h, key)
            if key in majors and v and v != majors[key][0]:
                issues.append("%s %s, %d other node(s) %s" % (label, v, majors[key][1], majors[key][0]))
        return ("finding", "; ".join(issues)) if issues else ("pass", "")
    return _run("HOST-VERSION-SKEW", "info", hosts, _compared(check))


# --- tuning ----------------------------------------------------------------------------------

def _clocksource(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        unstable = ((h.kernel_events or {}).get("clocksource_unstable") or {}).get("count")
        if not h.clocksource and not unstable:
            return ("na", _missing(h, "bundle", "clocksource (kernel log)"))
        if h.kernel_log_incomplete and not unstable:
            return ("na", "clocksource not checked: %s" % h.kernel_log_incomplete)
        if unstable:
            return ("finding", "the kernel marked a clocksource unstable %s time(s), last %s; current %s" % (
                unstable, _day(h.kernel_events["clocksource_unstable"].get("last")), h.clocksource or "unknown"))
        if h.clocksource != "tsc":
            if h.clocksource == "kvm-clock" and "hypervisor" in (h.cpu_flags or []):
                return ("finding", "clocksource kvm-clock (nested or virtualized host)", "info")
            return ("finding", "clocksource %s" % h.clocksource)
        return ("pass", "tsc")
    return _run("HOST-CLOCKSOURCE", "warning", hosts, check)


def _power(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if not h.governor and h.cstates is None:
            return ("na", "governor and C-states unknown (cpupower absent from the supportconfig, no node-exporter "
                          "cpufreq series)")
        issues = []
        # powersave is the normal mode of intel_pstate (and amd-pstate-epp): it still reaches the
        # maximum frequency. Only with another driver (acpi-cpufreq, intel_cpufreq) does it pin the
        # CPUs low; with the driver unknown (node-exporter) it is not judged.
        if h.governor == "powersave" and h.cpufreq_driver and h.cpufreq_driver not in PSTATE_DRIVERS:
            issues.append("CPU frequency governor powersave with the %s driver" % h.cpufreq_driver)
        deep = [c for c in h.cstates or [] if any(c.upper().startswith(d) for d in DEEP_CSTATES)]
        if deep:
            issues.append("deep C-states enabled: %s" % ", ".join(deep))
        if issues:
            return ("finding", "; ".join(issues))
        return ("pass", " ".join(x for x in (h.governor, h.cpufreq_driver and "(%s)" % h.cpufreq_driver) if x))
    return _run("HOST-POWER-PROFILE", "info", hosts, check)


def _thp(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.hugepages_total is None and not h.thp:
            return ("na", _missing(h, "bundle", "memory settings (memory.txt of the supportconfig)"))
        if h.hugepages_total and h.hugepages_free == h.hugepages_total:
            size = (h.hugepage_size_kib or 2048) * h.hugepages_total / 1048576.0
            return ("finding", "%d huge pages (%.1f GiB) reserved and none in use; THP %s"
                    % (h.hugepages_total, size, h.thp or "unknown"))
        return ("pass", "THP %s, %s huge pages" % (h.thp or "unknown", h.hugepages_total
                                                   if h.hugepages_total is not None else "unknown"))
    return _run("HOST-THP-HUGEPAGES", "info", hosts, check)


def _swap(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.swap_total_gib is None:
            return ("na", _missing(h, "bundle", "swap (meminfo or node-exporter)"))
        if h.swap_total_gib > 0:
            return ("finding", "%.1f GiB of swap" % h.swap_total_gib)
        return ("pass", "")
    return _run("HOST-SWAP", "warning", hosts, check)


def _host_disks(h):
    """Base disk names of the host's own filesystems (OS, state, data partitions and Longhorn disk paths),
    None when the filesystems were not read. True in the set means a device-mapper device holds one."""
    if h.filesystems is None:
        return None
    out = set()
    for fs in h.filesystems:
        dev = str(fs.get("device") or "")
        if not dev.startswith("/dev/"):
            continue
        name = dev[len("/dev/"):]
        if name.startswith(("mapper/", "dm-")):
            out.add(True)
        out.add(_base_disk(name))
    return out


def _fs_readonly(h, cfg, now):
    """0.13.0: filesystems the kernel turned read-only, and EROFS errors of the containerd and kubelet
    logs on host paths. The root image of a Harvester host is read-only by design and is never a mount
    error: loop devices (the active image) and optical media (sr*) are left out. Returns (issues,
    critical): only a host disk (one holding a host filesystem) turned read-only within
    host_fs_readonly_recent_days, or an EROFS error, is critical; an older remount of a host disk, a device
    that holds no host filesystem (a Longhorn volume mounted for a pod) or a device that cannot be matched
    (host filesystems not read) is a warning."""
    issues, critical = [], False
    ev = (h.kernel_events or {}).get("fs_readonly") or {}
    if ev.get("count"):
        devices = ev.get("devices")
        kept = sorted(d for d in (devices or {}) if not d.startswith(("loop", "sr")))
        if devices is None:
            issues.append("filesystem turned read-only after an error, last %s" % _day(ev.get("last")))
        elif kept:
            disks = _host_disks(h)
            times = ev.get("device_last") or {}
            recent = datetime.timedelta(days=cfg["host_fs_readonly_recent_days"])
            host, other = [], []
            for d in kept:
                when = times.get(d) or ev.get("last") or ""
                on_host = disks is not None and (_base_disk(d) in disks or (d.startswith("dm-") and True in disks))
                (host if on_host else other).append((d, when))
                t = _utc_time(when)
                if on_host and t is not None and now - t.replace(tzinfo=datetime.timezone.utc) <= recent:
                    critical = True
            if host:
                issues.append("host filesystem turned read-only after an error on %s" % ", ".join(
                    "%s (%s)" % (d, _day(w)) for d, w in host[:5]))
            if other:
                why = "host filesystems unknown" if disks is None else \
                    "not a host filesystem: a Longhorn volume or another pod mount"
                issues.append("filesystem turned read-only after an error on %s (%s)" % (", ".join(
                    "%s (%s)" % (d, _day(w)) for d, w in other[:5]), why))
    erofs = h.runtime_erofs or {}
    if erofs.get("count"):
        critical = True
        issues.append("%s read-only file system error(s) of containerd or the kubelet on host paths%s: %s" % (
            _n(erofs["count"]), ", last %s" % _day(erofs["last"]) if erofs.get("last") else "",
            erofs.get("sample", "")[:160]))
    return issues, critical


OOM_PODS_MAX = 5  # pods named in the OOM kill detail of HOST-KERNEL-ERRORS, the rest counted


def _oom_pod_names(vms, cluster) -> dict:
    """pod uid -> how HOST-KERNEL-ERRORS names it: the system pods (namespace/name) and the virt-launcher
    pods of the VMs read."""
    names = {}
    for p in cluster.kind_items("SystemPod") or []:
        meta = p.get("metadata") or {}
        if meta.get("uid"):
            names[meta["uid"]] = "%s/%s" % (meta.get("namespace", ""), meta.get("name", ""))
    for vm in vms:
        for uid in vm.launcher_pod_uids or []:
            names[uid] = "virt-launcher of VM %s/%s" % vm.key
    return names


def _oom_pods(h, names) -> str:
    """0.14.0: the OOM kills kept for a host (the most recent ones) counted per pod, qemu left out (VM-QEMU-OOM
    names those VMs); "" when there is none."""
    kills = [k for k in h.kernel_oom_kills or [] if not str(k.get("task") or "").startswith("qemu-system")]
    if not kills:
        return ""
    per, outside = defaultdict(int), 0
    for k in kills:
        uid = k.get("pod_uid") or ""
        if not uid:
            outside += 1
            continue
        pod = (h.launcher_sandboxes or {}).get(uid)
        per[names.get(uid) or (pod and "pod " + pod) or "pod " + uid] += 1
    ranked = sorted(per.items(), key=lambda x: (-x[1], x[0]))
    more = len(ranked) - OOM_PODS_MAX
    parts = [", ".join("%s %d" % x for x in ranked[:OOM_PODS_MAX]) + (" and %d more pod(s)" % more if more > 0 else "")]
    if outside:
        parts.append("%d outside any pod" % outside)
    return "OOM kills by pod (%d most recent kept): %s" % (len(kills), "; ".join(x for x in parts if x))


def _kernel_errors(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    now = reference_time(cluster)
    pod_names = _oom_pod_names(vms, cluster)

    def check(h):
        readonly, readonly_critical = _fs_readonly(h, cfg, now)
        if h.kernel_events is None and not readonly:
            return ("na", _missing(h, "bundle", "kernel log"))
        issues = list(readonly)
        for kind, label in KERNEL_ERROR_KINDS:
            ev = (h.kernel_events or {}).get(kind)
            if ev and ev.get("count"):
                issues.append("%s %s line(s), last %s" % (_n(ev["count"]), label, _day(ev.get("last"))))
        qemu = sum(1 for k in h.kernel_oom_kills or [] if str(k.get("task") or "").startswith("qemu-system")) \
            + (h.kernel_qemu_oom_dropped or 0)
        if qemu:
            issues.append("%d OOM kill(s) chose a VM's qemu (the VMs are named by VM-QEMU-OOM)" % qemu)
        if issues:
            pods = _oom_pods(h, pod_names)
            if pods:
                issues.append(pods)
        if not issues:
            if h.kernel_log_incomplete:
                return ("na", "kernel log incomplete: %s" % h.kernel_log_incomplete)
            return ("pass", "window %s to %s" % tuple(_day(x) for x in (h.kernel_log_window or ["", ""])[:2])
                    if h.kernel_log_window else "")
        window = " (kernel log %s to %s)" % (_day(h.kernel_log_window[0]), _day(h.kernel_log_window[1])) \
            if len(h.kernel_log_window) == 2 and h.kernel_log_window[0] else ""
        if h.kernel_log_incomplete:
            window += "; %s" % h.kernel_log_incomplete
        severity = "critical" if (readonly_critical or ((h.kernel_events or {}).get("mce_uncorrected") or {}).get("count")) \
            else "warning"
        return ("finding", "; ".join(issues) + window, severity)
    return _run("HOST-KERNEL-ERRORS", "warning", hosts, check)


# --- time ------------------------------------------------------------------------------------

def _ntp(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    raw = (cluster.harvester_settings or {}).get("ntp-servers")
    empty = cluster.settings_read and (not raw or '"ntpServers":[]' in raw.replace(" ", "")
                                       or '"ntpServers":null' in raw.replace(" ", ""))
    note = "; the ntp-servers setting is empty (see CLUSTER-RESILIENCE-SETTINGS)" if empty else ""

    def check(h):
        if h.ntp_synchronized is None and h.ntp_offset_seconds is None:
            return ("na", "time synchronisation unknown (timedatectl of the supportconfig or node-exporter timex)")
        issues = []
        if h.ntp_synchronized is False:
            issues.append("clock not synchronised")
        if h.ntp_offset_seconds is not None and abs(h.ntp_offset_seconds) > cfg["host_ntp_max_offset_seconds"]:
            issues.append("offset %.3f s (above %g s)" % (h.ntp_offset_seconds, cfg["host_ntp_max_offset_seconds"]))
        return ("finding", "; ".join(issues) + note) if issues else ("pass", "")
    return _run("HOST-NTP", "warning", hosts, check)


# --- 0.9.0: supportconfig data (journal, filesystems, SMART, processes, NIC firmware) -----------

STORAGE_LABELS = (("path_down", "path down"), ("all_paths_down", "all paths lost"),
                  ("queue_if_no_path", "queueing without path"), ("iscsi_conn_error", "iSCSI connection error"),
                  ("iscsi_login_rejected", "iSCSI login rejected"),
                  ("iscsi_recovery_timeout", "iSCSI session recovery timed out"),
                  ("kubelet_eviction", "kubelet eviction"), ("node_pressure", "node pressure"))
PATH_FAILURES = ("path_down", "iscsi_conn_error", "iscsi_login_rejected", "queue_if_no_path")
PATHS_LOST = ("all_paths_down", "iscsi_recovery_timeout")


def _utc_time(ts):
    """datetime of an ISO UTC time, None when unreadable."""
    try:
        return datetime.datetime.strptime((ts or "")[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _minute(ts):
    return (ts or "")[:16].replace("T", " ")


def _storage_events(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    recent_days = cfg["host_storage_events_recent_days"]

    def check(h):
        if h.storage_events is None:
            return ("na", _missing(h, "bundle", "system journal (messages.txt of the supportconfig)"))
        kinds = h.storage_events.get("kinds") or {}
        window = h.storage_events.get("window") or ["", ""]
        # the age of the events is measured from the capture of the bundle (else the journal's end)
        capture = _utc_time(((h.sources or {}).get("bundle") or {}).get("captured_at")) or _utc_time(window[1])
        cutoff = capture - datetime.timedelta(days=recent_days) if capture else None

        def age(ts):
            # a node's supportconfig runs after the bundle's start time: a later line is 0 days old
            t = _utc_time(ts)
            return int(max(0, (capture - t).total_seconds()) // 86400) if capture and t else None

        def recent(kind):
            days = (kinds.get(kind) or {}).get("days") or {}
            return sum(n for day, n in days.items() if cutoff is None or day >= cutoff.strftime("%Y-%m-%d"))

        parts = []
        for kind, label in STORAGE_LABELS:
            ev = kinds.get(kind)
            if not ev or not ev.get("count"):
                continue
            unit = "episode(s)" if kind == "path_down" else "event(s)"
            text = "%s %s %s" % (label, _n(ev["count"]), unit)
            if kind == "path_down" and h.storage_events.get("path_devices"):
                text += " on %d path(s)" % h.storage_events["path_devices"]
            if ev.get("lines", ev["count"]) != ev["count"]:
                text += ", %s lines" % _n(ev["lines"])
            if ev.get("first"):
                text += ", %s to %s" % (_minute(ev["first"]), _minute(ev["last"]))
                days = age(ev["last"])
                if days is not None:
                    text += ", %d day(s) before the capture" % days
            parts.append(text)
        if h.storage_events.get("paths_down_at_end"):
            parts.append("%d path(s) not reported up again by the end of the journal"
                         % h.storage_events["paths_down_at_end"])
        lost_last = max(((kinds.get(k) or {}).get("last") or "" for k in PATHS_LOST
                         if (kinds.get(k) or {}).get("count")), default="")
        lost = any((kinds.get(k) or {}).get("count") for k in PATHS_LOST)
        lost_recent = lost and (cutoff is None or (_utc_time(lost_last) or capture) >= cutoff)
        failures = sum((kinds.get(k) or {}).get("count", 0) for k in PATH_FAILURES)
        failures_recent = sum(recent(k) for k in PATH_FAILURES)
        pressure = sum((kinds.get(k) or {}).get("count", 0) for k in ("kubelet_eviction", "node_pressure"))
        days = defaultdict(int)
        for k in PATH_FAILURES + PATHS_LOST:
            for day, n in ((kinds.get(k) or {}).get("days") or {}).items():
                days[day] += n
        busiest = max(sorted(days.items()), key=lambda dn: dn[1]) if days else None
        if busiest:
            parts.append("busiest day %s (%s events)" % (busiest[0], _n(busiest[1])))
        if window and window[0]:
            start, stop = _utc_time(window[0]), _utc_time(window[1])
            hours = int((stop - start).total_seconds() // 3600) if start and stop else None
            span = "" if hours is None else (" (%d hours)" % hours if hours < 48 else " (%d days)" % (hours // 24))
            parts.append("journal %s to %s%s" % (_day(window[0]), _day(window[1]), span))
        detail = "; ".join(parts)
        if lost and lost_recent:
            return ("finding", detail, "critical")
        if lost:
            detail = "every path of a LUN lost on %s, older than %d days; %s" % (_day(lost_last), recent_days, detail)
        if lost or failures_recent >= cfg["host_storage_path_events_warn"]:
            return ("finding", detail, "warning")
        if failures or pressure:
            return ("finding", detail, "info")
        return ("pass", detail)
    return _run("HOST-STORAGE-PATH-EVENTS", "warning", hosts, check)


def _link_flaps(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    limit = cfg["host_link_flaps_warn"]

    def check(h):
        if h.link_flaps is None:
            return ("na", _missing(h, "bundle", "link state history (system journal or kernel log)"))
        flaps = sorted(h.link_flaps.items(), key=lambda kv: (-kv[1].get("downs", 0), kv[0]))
        text = ", ".join("%s %d down(s), last %s" % (i, ev.get("downs", 0), (ev.get("last") or "?")[:16].replace("T", " "))
                         for i, ev in flaps[:8]) + (", ..." if len(flaps) > 8 else "")
        bad = [i for i, ev in flaps if ev.get("downs", 0) >= limit]
        if bad:
            return ("finding", "%d interface(s) with %d or more link downs: %s" % (len(bad), limit, text))
        return ("pass", text)
    return _run("HOST-LINK-FLAPS", "warning", hosts, check)


def _nic_firmware_skew(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    per_driver = defaultdict(list)
    for h in _peers(hosts):
        for drv, fws in (h.nic_firmware or {}).items():
            per_driver[drv].append(tuple(sorted(fws)))

    def check(h):
        if not h.nic_firmware:
            return ("na", _missing(h, "bundle", "NIC firmware (driver lines of the kernel log, journal or boot.txt)")
                    if h.nic_firmware is None else "no NIC firmware line in the logs read (printed at boot only)")
        issues = []
        for drv, fws in sorted(h.nic_firmware.items()):
            mine = tuple(sorted(fws))
            values = per_driver.get(drv) or []
            if len(values) < 2:
                continue
            common, n = _majority(values)
            if mine != common and n > 1:
                issues.append("%s firmware %s, %d other node(s) %s" % (drv, " / ".join(mine), n, " / ".join(common)))
        return ("finding", "; ".join(issues)) if issues else (
            "pass", "; ".join("%s %s" % (d, " / ".join(sorted(f))) for d, f in sorted(h.nic_firmware.items())))
    return _run("HOST-NIC-FIRMWARE-SKEW", "info", hosts, _compared(check))


def _fs_full(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    warn, crit = cfg["host_fs_warn_percent"], cfg["host_fs_critical_percent"]

    def check(h):
        if h.filesystems is None:
            return ("na", _missing(h, "bundle", "filesystems (df of the supportconfig)"))
        issues, severity = [], "warning"
        for f in h.filesystems:
            for key, label in (("use_pct", "space"), ("inode_pct", "inodes")):
                pct = f.get(key)
                if pct is not None and pct >= warn:
                    if pct >= crit:
                        severity = "critical"
                    issues.append("%s %d%% %s used (%s, %s)" % (f["mount"], pct, label, f.get("device"), f.get("size")))
        if issues:
            return ("finding", "; ".join(issues), severity)
        return ("pass", "%d filesystem(s), fullest %s" % (len(h.filesystems), max(
            ("%s %s%%" % (f["mount"], f["use_pct"]) for f in h.filesystems if f.get("use_pct") is not None),
            key=lambda x: int(x.rsplit(" ", 1)[1][:-1]), default="none")))
    return _run("HOST-FS-FULL", "warning", hosts, check)


def _disk_health(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.smart_disks is None:
            return ("na", _missing(h, "bundle", "SMART details (fs-smartmon of the supportconfig)"))
        unreadable = ("smartctl could not read %d disk(s) in the supportconfig (permission denied in its container): "
                      "their health is unknown" % h.smart_unreadable) if h.smart_unreadable else ""
        if not h.smart_disks:
            if unreadable:
                return ("na", unreadable)
            if h.smart_logical:
                return ("na", "only RAID logical volumes (%d): the health of the physical disks behind the controller "
                              "is not visible to smartctl --all (check it with the controller tool or the BMC)"
                        % h.smart_logical)
            return ("pass", "only SAN LUNs (%d), no local disk with SMART data" % (h.smart_san or 0)) if h.smart_san \
                else ("na", "no smartctl output with disk data")
        issues, severity = [], "info"
        rank = {"info": 0, "warning": 1, "critical": 2}

        def add(text, sev):
            nonlocal severity
            issues.append(text)
            severity = sev if rank[sev] > rank[severity] else severity
        for d in h.smart_disks:
            name = "%s (%s%s)" % (d.get("device"), d.get("model") or "?", ", serial %s" % d["serial"] if d.get("serial") else "")
            if d.get("critical_warning"):
                add("%s NVMe critical warning 0x%02x" % (name, d["critical_warning"]), "critical")
            spare, floor = d.get("available_spare"), d.get("available_spare_threshold")
            if spare is not None and floor is not None and spare < floor:
                add("%s available spare %d%% below its threshold %d%%" % (name, spare, floor), "critical")
            if d.get("wear_pct") is not None and d["wear_pct"] >= cfg["host_disk_wear_warn_percent"]:
                add("%s %d%% of its endurance used" % (name, d["wear_pct"]), "warning")
            for key, label in (("pending", "pending sector(s)"), ("uncorrectable", "uncorrectable error(s)"),
                               ("media_errors", "media error(s)")):
                if d.get(key):
                    add("%s %s %s" % (name, _n(d[key]), label), "warning")
            if d.get("reallocated"):
                add("%s %s reallocated sector(s)" % (name, _n(d["reallocated"])),
                    "warning" if d["reallocated"] >= cfg["host_disk_reallocated_warn"] else "info")
            if d.get("temperature_c") is not None and d["temperature_c"] >= cfg["host_disk_temperature_warn_celsius"]:
                add("%s at %d C" % (name, d["temperature_c"]), "warning")
        if issues:
            return ("finding", "; ".join(issues + ([unreadable] if unreadable else [])), severity)
        return ("pass", "%d local disk(s) healthy%s" % (len(h.smart_disks), "; " + unreadable if unreadable else ""))
    return _run("HOST-DISK-HEALTH", "warning", hosts, check)


def _stuck_processes(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        p = h.stuck_processes
        if p is None:
            return ("na", _missing(h, "bundle", "process states (ps output of the supportconfig basic health check)"))
        if p.get("d"):
            # one short D state is common (a flush, a device probe): several at once point to storage
            # that does not answer; ps gives no elapsed time, so the count decides
            return ("finding", "%d process(es) in D state (uninterruptible, usually waiting on storage) at capture: %s%s"
                    % (p["d"], ", ".join(p.get("d_cmds") or []),
                       "; %d zombie(s)" % p["z"] if p.get("z") else ""),
                    "warning" if p["d"] >= cfg["host_stuck_processes_warn"] else "info")
        if p.get("z"):
            return ("finding", "%d zombie process(es) at capture: %s" % (p["z"], ", ".join(p.get("z_cmds") or [])), "info")
        return ("pass", "")
    return _run("HOST-STUCK-PROCESSES", "warning", hosts, check)


# --- 0.11.0: load and snapshots, kernel taint and modules, OS image, CPU mitigations -------------

def _g(x) -> str:
    return "%g" % round(x, 2)


def _snapshot_when(seconds, at=""):
    return "snapshot of %d s%s" % (seconds or 0, " at %s" % at if at else " during the supportconfig collection "
                                                                          "(iostat prints no time)")


def _load_high(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    info, warn = cfg["host_load_per_thread_info"], cfg["host_load_per_thread_warn"]

    def check(h):
        if h.load_avg is None:
            return ("na", _missing(h, "bundle", "load averages (uptime of the supportconfig)"))
        if not h.threads:
            return ("na", "host threads unknown")
        per = h.load_avg[2] / float(h.threads)
        detail = "load average %s (1, 5, 15 min)%s on %d threads: %.2f per thread over 15 minutes" % (
            ", ".join(_g(x) for x in h.load_avg), " at %s" % h.load_at if h.load_at else "", h.threads, per)
        hint = ("; the load counts runnable vCPU threads, so VMs wait for CPU (see HOST-CPU-OVERCOMMIT and, "
                "measured, MET-VCPU-DELAY)")
        if per > warn:
            return ("finding", "%s, above %g%s" % (detail, warn, hint), "warning")
        if per > info:
            return ("finding", "%s, above %g%s" % (detail, info, hint), "info")
        return ("pass", detail)
    return _run("HOST-LOAD-HIGH", "warning", hosts, check)


def _cpu_snapshot(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    iowait, steal, irq = (cfg["host_cpu_snapshot_iowait_percent"], cfg["host_cpu_snapshot_steal_percent"],
                          cfg["host_cpu_snapshot_irq_percent"])

    def check(h):
        snap = h.cpu_snapshot
        if snap is None:
            return ("na", _missing(h, "bundle", "CPU snapshot (mpstat of the supportconfig)"))
        a = snap.get("all") or {}
        issues = []
        if (a.get("iowait") or 0) > iowait:
            issues.append("iowait %s%% (above %g%%)" % (_g(a["iowait"]), iowait))
        if (a.get("steal") or 0) > steal:
            issues.append("steal %s%% (above %g%%): a nested or virtualised host, a bare-metal host has none"
                          % (_g(a["steal"]), steal))
        for key, label in (("max_soft", "softirq"), ("max_irq", "hardware interrupts")):
            top = snap.get(key) or {}
            if top.get("pct") is not None and round(top["pct"]) >= irq:
                issues.append("CPU %s at %s%% %s (interrupts pinned to one CPU)" % (top.get("cpu"), _g(top["pct"]), label))
        when = _snapshot_when(snap.get("seconds"), snap.get("at"))
        summary = "usr %s%%, sys %s%%, guest %s%%, idle %s%%" % tuple(_g(a.get(k) or 0) for k in ("usr", "sys", "guest", "idle"))
        if issues:
            return ("finding", "%s; %s (%s)" % ("; ".join(issues), when, summary))
        return ("pass", "%s (%s)" % (when, summary))
    return _run("HOST-CPU-SNAPSHOT", "info", hosts, check)


OS_MOUNTS = ("/", "/usr/local", "/oem", "/run/initramfs/cos-state")
LONGHORN_DEFAULT_DISK = "/var/lib/harvester/defaultdisk"


def disk_roles(h) -> dict:
    """{block device: "OS disk" | "Longhorn disk" | "OS disk, Longhorn disk" | "Longhorn volume"} from the
    0.8.0 / 0.9.0 disk data: the device of the OS mounts, of the Longhorn disk paths (the default disk
    often shares the OS disk), and the Longhorn volumes lsblk reports (model VIRTUAL-DISK)."""
    found = defaultdict(set)
    paths = {d.get("path") for d in h.longhorn_disks or [] if d.get("path")} or {LONGHORN_DEFAULT_DISK}
    for f in h.filesystems or []:
        device = f.get("device") or ""
        dev = _base_disk(device.rsplit("/", 1)[-1])
        if not dev or device.startswith("/dev/loop"):
            continue
        if f.get("mount") in paths:
            found[dev].add("Longhorn disk")
        elif f.get("mount") in OS_MOUNTS:
            found[dev].add("OS disk")
    for d in h.disks or []:
        if d.get("model") == "VIRTUAL-DISK":
            for name in d.get("names") or []:
                found[name].add("Longhorn volume")
    order = ("OS disk", "Longhorn disk", "Longhorn volume")
    return {dev: ", ".join(r for r in order if r in roles) for dev, roles in found.items()}


def _disk_io_snapshot(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)
    util, wait = cfg["host_disk_io_snapshot_util_percent"], cfg["host_disk_io_snapshot_await_ms"]

    def check(h):
        io = h.disk_io_snapshot
        if io is None:
            return ("na", _missing(h, "bundle", "disk I/O snapshot (iostat of the supportconfig)"))
        if io.get("since_boot_only"):
            return ("na", "iostat printed only its averages since boot (a single report): no snapshot")
        roles = disk_roles(h)
        slow = [d for d in io.get("devices") or [] if (d.get("util") or 0) > util and (d.get("await") or 0) > wait]
        when = _snapshot_when(io.get("seconds"))
        if slow:
            text = "; ".join("%s%s %s%% util, await %s ms, queue %s" % (
                d["device"], " (%s)" % roles[d["device"]] if d["device"] in roles else "", _g(d["util"]),
                _g(d["await"]), _g(d.get("aqu_sz") or 0)) for d in slow[:8])
            return ("finding", "%s%s; %s, above %g%% util with await above %g ms" % (
                text, ", ..." if len(slow) > 8 else "", when, util, wait))
        busiest = (io.get("devices") or [None])[0]
        return ("pass", "%s, %d device(s)%s" % (when, io.get("device_count") or 0, ", busiest %s %s%% util" % (
            busiest["device"], _g(busiest.get("util") or 0)) if busiest else ""))
    return _run("HOST-DISK-IO-SNAPSHOT", "info", hosts, check)


TAINT_WARNING = ("D", "L", "M", "B", "W")
TAINT_MODULES = ("P", "O", "E", "C", "X", "n")
TAINT_MEANING = dict(TAINT_FLAGS.values())


def _kernel_tainted(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.kernel_tainted is None:
            return ("na", _missing(h, "bundle", "kernel taint (/proc/sys/kernel/tainted of the supportconfig)"))
        if h.kernel_tainted == 0:
            return ("pass", "not tainted")
        flags = h.kernel_taint_flags or []
        detail = "tainted %d: %s" % (h.kernel_tainted, ", ".join(
            "%s (%s)" % (f, TAINT_MEANING[f]) if f in TAINT_MEANING else f for f in flags))
        if any(f in TAINT_MODULES for f in flags):
            detail += "; modules: see HOST-MODULES-THIRD-PARTY"
        return ("finding", detail, "warning" if any(f in TAINT_WARNING for f in flags) else "info")
    return _run("HOST-KERNEL-TAINTED", "warning", hosts, check)


def _modules_third_party(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.third_party_modules is None:
            return ("na", _missing(h, "bundle", "loaded modules (modinfo in modules.txt of the supportconfig)"))
        mods = h.third_party_modules
        if not mods:
            return ("pass", "%s loaded module(s), all SUSE in-tree and signed" % h.modules_checked)

        def one(m):
            notes = ["out of tree"] if m.get("intree") != "Y" else []
            notes.append("signed by %s" % m["signer"] if m.get("signer") else "unsigned")
            return "%s%s (%s)" % (m["name"], " " + m["version"] if m.get("version") else "", ", ".join(notes))
        return ("finding", "%d of %s loaded module(s) not SUSE in-tree: %s%s" % (
            len(mods), h.modules_checked, ", ".join(one(m) for m in mods[:20]), ", ..." if len(mods) > 20 else ""))
    return _run("HOST-MODULES-THIRD-PARTY", "info", hosts, check)


def _cpu_vulnerable(vms, cluster, cfg):
    hosts = cluster.hosts
    if not hosts:
        return _no_hosts(cluster)

    def check(h):
        if h.cpu_vulnerabilities is None:
            return ("na", _missing(h, "bundle", "CPU vulnerabilities (sysfs, supportconfig basic health check)"))
        bad = sorted((n, s) for n, s in h.cpu_vulnerabilities.items() if s.startswith("Vulnerable"))
        if bad:
            return ("finding", "%s (a security and performance trade-off chosen by the operator)"
                    % "; ".join("%s: %s" % kv for kv in bad))
        return ("pass", "%d entries, none vulnerable" % len(h.cpu_vulnerabilities))
    return _run("HOST-CPU-VULNERABLE", "info", hosts, check)


def _by_value(values: dict) -> str:
    """{host: value} -> "v1 on a, b; v2 on c" (most hosts first)."""
    groups = defaultdict(list)
    for name, v in sorted(values.items()):
        groups[v].append(name)
    return "; ".join("%s on %s" % (v, ", ".join(names)) for v, names in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])))


def _os_image_skew(vms, cluster, cfg):
    peers = _peers(cluster.hosts)
    if not peers:
        return [], counts(n=1)
    if len(peers) == 1:
        return [], counts(p=1)
    readable = [h for h in peers if h.os_packages]
    if len(readable) < 2:
        return [], counts(n=1)
    kernels = {h.name: h.kernel for h in readable if h.kernel}
    entries = defaultdict(dict)  # package -> {host: entry}
    for h in readable:
        for d in h.packages_differing or []:
            entries[d["name"]][h.name] = d
    parts = []
    if len(set(kernels.values())) > 1:
        parts.append("kernel release differs: %s" % _by_value(kernels))
    names = sorted(entries, key=package_priority)
    if names:
        texts = []
        for name in names[:8]:
            per = entries[name]
            text = "; ".join("%s on %s" % (v, ", ".join(sorted(hs))) for v, hs in sorted(
                _group_versions(per).items()))
            rest = [h.name for h in readable if h.name not in per]
            if rest:
                text += ", %s on the %d other node(s)" % (next(iter(per.values()))["others"], len(rest))
            texts.append("%s %s" % (name, text))
        if cluster.packages_differing_total is not None:
            total = "%d" % cluster.packages_differing_total
        else:  # a report without the build-time total: the per-host lists may be capped, a lower bound
            total = "at least %d" % max([len(names)] + [h.packages_differing_count or 0 for h in readable])
        parts.append("%s package(s) differ: %s%s" % (total, "; ".join(texts), "; ..." if len(names) > 8 else ""))
    if not parts:
        return [], counts(p=1)
    dates = {h.name: h.image_build_date[:10] for h in readable if h.image_build_date}
    if len(set(dates.values())) > 1:
        parts.append("Image build dates: %s" % _by_value(dates))
    microcode_only = len(set(kernels.values())) <= 1 and names and all(n.startswith("ucode-") for n in names)
    detail = ". ".join(parts) + "."
    if microcode_only:
        return [Finding("CLUSTER-OS-IMAGE-SKEW", "info", "nodes/os-image",
                        "microcode only: " + detail)], counts(f=1)
    return [Finding("CLUSTER-OS-IMAGE-SKEW", "warning", "nodes/os-image", detail)], counts(f=1)


def _group_versions(per: dict) -> dict:
    out = defaultdict(list)
    for host_name, d in per.items():
        out[d["version"]].append(host_name)
    return out


def _mitigation_skew(vms, cluster, cfg):
    peers = _peers(cluster.hosts)
    if not peers:
        return [], counts(n=1)
    if len(peers) == 1:
        return [], counts(p=1)
    readable = [h for h in peers if h.cpu_vulnerabilities is not None]
    if len(readable) < 2:
        return [], counts(n=1)
    groups = defaultdict(list)
    for h in readable:  # a host without a known CPU model cannot be grouped: left out
        if h.cpu_model or h.kubevirt_host_model:
            groups[h.cpu_model or h.kubevirt_host_model].append(h)
    findings, c = [], counts()
    for model, members in sorted(groups.items()):
        if len(members) < 2:
            continue
        diffs = []
        for name in sorted({n for h in members for n in h.cpu_vulnerabilities}):
            values = {h.name: h.cpu_vulnerabilities.get(name, "absent") for h in members}
            if len(set(values.values())) > 1:
                diffs.append("%s: %s" % (name, _by_value(values)))
        if diffs:
            findings.append(Finding("CLUSTER-MITIGATION-SKEW", "info", "cpu-model/" + model, "; ".join(diffs)))
            c["finding"] += 1
        else:
            c["pass"] += 1
    if not c["pass"] and not c["finding"]:
        c["na"] = 1  # no two hosts of the same known CPU model: nothing compared
    return findings, c


def _rule(rid, title, severity, rationale, fix, refs, check, restart=False):
    return Rule(rid, title, severity, "host", rationale, fix, restart, refs, check_fleet=check)


HOST_RULES = [
    _rule("HOST-CPU-OVERCOMMIT", "Host vCPU overcommit above the configured ratio", "warning",
          "vCPUs of running VMs per host thread. Above the overcommit-config ratio (Harvester's default 1600 %, "
          "16x) VMs wait for CPU; above 4x it is worth watching. NODE-OVERCOMMIT reports the same load against "
          "its own lower thresholds, CLUSTER-N1-HEADROOM the loss of the busiest node.",
          "Rebalance VMs across hosts, add hosts, or lower the vCPU count of idle VMs.",
          [KV_OVERCOMMIT, HV_ADVANCED], _cpu_overcommit),
    _rule("HOST-MEM-OVERCOMMIT", "Guest memory of running VMs above the host allocatable memory", "warning",
          "Guest memory beyond what the kubelet can allocate only fits through memory overcommit: a burst of the "
          "guests then reaches the host OOM killer or freezes the node without one.",
          "Rebalance VMs, add memory or hosts, or reduce the memory overcommit ratio.",
          [KV_OVERCOMMIT, HV_ADVANCED], _mem_overcommit),
    _rule("HOST-KSM-OFF-OVERCOMMIT", "KSM not running on a host with memory overcommit", "info",
          "Kernel samepage merging (KSM, started and stopped by Harvester's ksmtuned on each node) shares identical guest memory pages, which "
          "gives memory overcommit some room: with the overcommit-config memory ratio above 100 % or more guest "
          "memory than the host can allocate, a host where KSM is stopped relies on the guests never touching all "
          "their memory. This is context, not a recommendation to enable KSM blindly: ksmd costs CPU while it "
          "scans, and merged pages are a known side channel between guests on multi-tenant hosts.",
          "Weigh the trade-off for the host: lower the memory overcommit ratio or rebalance VMs, or set the host's "
          "ksmtuned Run Strategy to Run (Harvester UI: Hosts, Edit Config, Ksmtuned tab; spec.run of its Ksmtuned "
          "object), applied live, and watch the memory saved and the ksmd CPU time.",
          [HV_KSM, KERNEL_KSM, KV_OVERCOMMIT], _ksm_off),
    _rule("HOST-RESERVED-LOW", "Too little memory reserved for the host system", "warning",
          "Capacity minus allocatable is what the kubelet keeps from pods for the OS, RKE2, Longhorn and the "
          "kubelet itself. Below the kube-reserved memory managed Kubernetes services size by tiers (GKE, AKS: "
          "25 % of the first 4 GiB, 20 % of the next 4, 10 % of the next 8, 6 % of the next 112, 2 % above "
          "128 GiB, about 27 GiB for 1 TiB) a busy host has no margin: the management plane competes with the "
          "VMs (a management cluster OOM came from this). This is Harvester's default, not a local misconfiguration: "
          "the installer reserves CPU only (system-reserved / kube-reserved cpu) and leaves the kubelet memory "
          "eviction at 100Mi, so allocatable memory equals capacity; see harvester/harvester#12523 and #12269.",
          "Lower the memory overcommit ratio (Harvester overcommit-config setting, applied live) while the "
          "upstream issue is open. Reserving memory by hand (system-reserved and kube-reserved memory and an "
          "eviction threshold in an extra RKE2 config file, then a kubelet restart node by node) is outside the "
          "tested defaults: check it with SUSE support first.",
          [HV_MEM_RESERVE_ISSUE, HV_NODE_FREEZE_ISSUE, K8S_RESERVED, GKE_RESERVED, HV_HOST], _reserved_low,
          restart=True),
    _rule("HOST-NUMA-FIT", "Running VM larger than one NUMA node of its host", "warning",
          "A VM with more vCPUs or memory than one NUMA node, without a guest NUMA topology, spreads over nodes: "
          "remote memory access slows it, a frequent cause of unexplained VM slowness on large hosts.",
          "Size the VM to fit one NUMA node, or give it dedicated CPUs with guest NUMA passthrough.",
          [KV_NUMA, KV_HW], _numa_fit, restart=True),
    _rule("HOST-ISCSI-INITIATOR-DUP", "Same iSCSI initiator name on several hosts", "critical",
          "The array identifies hosts by initiator name: two hosts with the same name share LUN masks and "
          "reservations, a direct risk of data corruption (often a cloned OS image).",
          "Give each host a unique InitiatorName in /etc/iscsi/initiatorname.iscsi and update the array host "
          "definitions.",
          [OPEN_ISCSI, HV_CSI], _initiator_dup),
    _rule("HOST-ISCSI-PATHS", "iSCSI paths per target differ between hosts or below the minimum", "warning",
          "A host with fewer sessions to a target than the others (or below two) loses redundancy: one link or "
          "controller failure takes its LUNs down while other hosts survive. Longhorn's own per-volume target "
          "(iqn.2019-10.io.longhorn:*) is excluded: it is a single local session on whichever node the volume is "
          "attached, not a storage-array path. When sessions cannot be read in the supportconfig, the configured "
          "iscsiadm -m node records are named but not compared (they outlive a removed target).",
          "Log in to every portal of the target on each host (iscsiadm -m discovery / -m node -l) and check the "
          "iSCSI interfaces.",
          [OPEN_ISCSI, HV_CSI], _iscsi_paths),
    _rule("HOST-MULTIPATH-PROFILE", "Multipath settings differ from the storage vendor values", "warning",
          "multipath decides how a LUN behaves when paths fail: queueing forever (no_path_retry queue) hangs the "
          "host on an all-paths-down event, wrong timeouts lengthen failovers. Checked against the vendor's "
          "published values (first profile: Pure Storage / Everpure FlashArray) and between hosts, on the configuration "
          "multipathd uses: /etc/multipath.conf then the /etc/multipath/conf.d/*.conf drop-ins in name order.",
          "Align the device section of /etc/multipath.conf with the vendor values on every host (through an OEM "
          "file so it survives upgrades), then `multipathd reconfigure`; check the effective values with "
          "`multipath -t` and `multipathd show maps status`.",
          [EVERPURE_DM, EVERPURE_SUSE_ISCSI, HV_CSI], _multipath_profile),
    _rule("HOST-VENDOR-RULES-MISSING", "Storage or kernel OEM files present on some hosts only", "warning",
          "Vendor udev rules, multipath, iSCSI or NVMe settings are applied through /oem files: a host without "
          "the file of the others behaves differently on the same storage.",
          "Copy the missing OEM file to the host (or remove a stray one), then reboot it in a maintenance window.",
          [HV_HOST], _vendor_rules, restart=True),
    _rule("HOST-DISK-ERRORS", "Disk I/O errors in the kernel log or failing SMART health", "warning",
          "I/O errors and \"beyond end of device\" lines show failing disks, lost paths or stale multipath "
          "devices left after a volume was detached (a LUN number later reused by another volume is a data "
          "integrity risk). Named by device when the kernel line carries one; a device that lsblk reports as a "
          "Longhorn volume (model VIRTUAL-DISK) is excluded, since its errors are a volume problem, not a host "
          "disk. A few I/O error lines are information (a path flap), from "
          "host_disk_io_error_lines_warn lines (100) or any \"beyond end of device\" a warning. A SMART health "
          "other than PASSED announces a disk failure (critical).",
          "Identify the devices (dmesg, multipath -ll), replace failing disks, and clean stale SCSI devices "
          "and maps with the storage vendor.",
          [HV_TROUBLESHOOT, EVERPURE_SUSE_ISCSI], _disk_errors),
    _rule("HOST-DISK-SCHEDULER", "I/O scheduler other than none or mq-deadline on flash devices", "info",
          "SSD, NVMe and multipath devices are best served by none (or mq-deadline); bfq or kyber add latency.",
          "Set the scheduler with a udev rule in an OEM file (queue/scheduler), as storage vendors document.",
          [KERNEL_BLK_MQ], _disk_scheduler),
    _rule("LONGHORN-DISK-PRESSURE", "Longhorn disk short of free space or not schedulable", "warning",
          "Below storage-minimal-available-percentage Longhorn stops scheduling replicas on the disk; a full disk "
          "degrades volumes.",
          "Free space (snapshots, orphan replicas), add disks, or rebalance replicas.",
          [LONGHORN_SETTINGS], _longhorn_pressure),
    _rule("HOST-MTU", "Interface MTU differs between hosts or below the cluster network", "warning",
          "A bridge, bond or uplink with another MTU than on the other hosts, or below its VLAN config, drops "
          "large frames only on that host: migrations and VM traffic fail depending on placement.",
          "Set the same MTU on the VLAN config and the uplinks of every host.",
          [HV_NETWORK], _mtu),
    _rule("HOST-LINK", "Uplink down or at a different speed", "warning",
          "A configured uplink without carrier, or members of an uplink at different speeds, halves the "
          "bandwidth or the redundancy of a cluster network on that host.",
          "Check cabling, switch ports and NIC firmware; use members of the same speed.",
          [HV_NETWORK], _link),
    _rule("HOST-BOND-DEGRADED", "Bond with inactive members", "warning",
          "A bond running with fewer active members than configured has lost its redundancy.",
          "Restore the failed link (cable, switch port, NIC).",
          [HV_NETWORK], _bond),
    _rule("HOST-NIC-ERRORS", "Interface errors or drops above the threshold", "warning",
          "Steady receive or transmit errors point at cabling or NIC problems; drops at saturation or ring "
          "buffers too small.",
          "Check the link (cable, optics, switch counters), NIC firmware and ring sizes.",
          [HV_NETWORK], _nic_errors),
    _rule("HOST-CPU-MISMATCH", "CPU model or features differ between hosts", "warning",
          "Live migration needs the destination to offer the VM's CPU model and features: a host with another "
          "CPU generation receives fewer VMs, and a VM whose named CPU model a host does not offer can never "
          "run there (critical).",
          "Use a CPU model every host offers for portable VMs, or keep hosts of one CPU generation per cluster.",
          [KV_HW, HV_HOST], _cpu_mismatch, restart=True),
    _rule("HOST-VERSION-SKEW", "Kernel, OS, kubelet or Harvester version differs between hosts", "info",
          "Different versions on hosts show an upgrade that did not finish on every node. NODE-HYGIENE keeps "
          "the cordoned and maintenance nodes.",
          "Finish the upgrade on the hosts that lag behind.",
          [HV_HOST], _version_skew),
    _rule("HOST-CLOCKSOURCE", "Host clocksource is not tsc", "warning",
          "VMs keep time best on a host using the TSC; a fallback to hpet or acpi_pm (the kernel marks the TSC "
          "unstable) makes timekeeping slower and guest clocks drift (seen with SAP HANA hosts). kvm-clock on a "
          "host whose CPU flags include hypervisor (a nested or virtualized host, a lab) is normal there and only "
          "information.",
          "Check BIOS power and TSC settings and firmware, then reboot; investigate why the TSC was marked unstable.",
          [KERNEL_TIMEKEEPING], _clocksource, restart=True),
    _rule("HOST-POWER-PROFILE", "CPU power saving favours energy over latency", "info",
          "Deep C-states, and the powersave governor with a driver other than intel_pstate (which keeps the "
          "lowest frequencies), save energy at the cost of wake-up latency and jitter for latency-sensitive "
          "VMs: a trade-off to choose, not an error. powersave under intel_pstate is its normal mode.",
          "For latency-sensitive workloads select a performance profile in the BIOS (or cpupower), and limit "
          "C-states.",
          [KERNEL_CPUFREQ, KERNEL_CPUIDLE], _power, restart=True),
    _rule("HOST-THP-HUGEPAGES", "Huge pages reserved but unused", "info",
          "Static huge pages are taken from the host memory at boot: unused they are lost to VMs and the system. "
          "The transparent huge pages mode is shown for reference.",
          "Remove the hugepages reservation from the kernel arguments, or give the VMs that need them hugepages.",
          [KERNEL_THP], _thp, restart=True),
    _rule("HOST-SWAP", "Swap enabled on a host", "warning",
          "Harvester hosts run without swap: a swapping host slows every VM unpredictably, and the kubelet memory "
          "accounting assumes no swap.",
          "Disable swap on the host (swapoff and remove it from the OEM configuration).",
          [K8S_SWAP], _swap, restart=True),
    _rule("HOST-KERNEL-ERRORS", "Hardware errors, lockups or OOM kills in the kernel log", "warning",
          "Machine check errors, soft or hard lockups, hung tasks, RCU stalls and OOM kills in the collected kernel "
          "log precede host freezes and VM crashes; an uncorrected hardware error is critical. A filesystem the "
          "kernel turned read-only after an error (ext4 remount, btrfs forced read-only, XFS shutdown) on a host disk "
          "(one holding an OS, state or data filesystem of the host) within host_fs_readonly_recent_days (30), or "
          "read-only file system errors of containerd or the kubelet on the host's writable paths (/var/lib/kubelet, "
          "/var/lib/rancher, /var/lib/longhorn, /usr/local...), is critical: pods and volumes on it fail. An older "
          "remount of a host disk, or one of a device holding no host filesystem (a Longhorn volume mounted for a "
          "pod), is a warning. The root "
          "image is read-only by design and is never reported (loop devices are left out). This is the host view of "
          "OOM kills; VM-QEMU-OOM names the VMs whose qemu was killed. The other OOM kills kept (the most recent "
          "ones per host) are counted per pod: a system pod or a VM's virt-launcher pod by its name, any other pod "
          "(another namespace, or a pod gone since) by its uid.",
          "Check the hardware (BMC event log, memory, firmware) for MCEs, the memory pressure and reservations "
          "for OOM kills, the storage paths for hung tasks; for a read-only filesystem, the disk behind it "
          "(HOST-DISK-ERRORS, SMART), then repair it and reboot the host.",
          [HV_TROUBLESHOOT], _kernel_errors),
    _rule("HOST-NTP", "Host clock not synchronised", "warning",
          "An unsynchronised host clock drifts, and a VM's clock is set from its host after every live migration; "
          "certificates and etcd suffer too. The node-exporter offset is the kernel's pending adjustment "
          "(node_timex_offset_seconds), not the offset from the NTP server.",
          "Set the ntp-servers setting and check that every host reaches the servers (timedatectl, chronyc).",
          [CHRONY, HV_ADVANCED], _ntp),
    _rule("HOST-STORAGE-PATH-EVENTS", "Storage path failures or node pressure in the system journal", "warning",
          "multipathd and iSCSI lines in the journal of the supportconfig show storage paths going down and coming "
          "back: repeated path losses precede I/O hangs, and \"remaining active paths: 0\" or an iSCSI \"session "
          "recovery timed out\" means every path of a LUN was lost: critical within the last "
          "host_storage_events_recent_days (7) before the capture, a warning with its date when older. Path losses "
          "are counted in episodes per path (multipathd repeats its line while a path stays down, the kernel logs "
          "the same failure), iSCSI connection errors per event (the kernel and iscsid lines of one error count "
          "once), each kind with its first and last time, its age and the busiest day, in UTC; from "
          "host_storage_path_events_warn episodes and events (10) within the recent days a warning, otherwise "
          "information. Kubelet eviction and node pressure lines are shown too (information); reinstated paths "
          "are not failures. The detail states the journal window covered.",
          "Match the times with the switch, array and host network logs; check the iSCSI interfaces, cabling and "
          "array controller events, then the multipath settings (HOST-MULTIPATH-PROFILE).",
          [MULTIPATH_DOC, OPEN_ISCSI, EVERPURE_SUSE_ISCSI], _storage_events),
    _rule("HOST-LINK-FLAPS", "Network interface link going down repeatedly", "warning",
          "Link down lines of the NIC drivers and of bonding in the journal and the kernel log (a driver unload at "
          "shutdown is not counted; virtual interfaces are left out; a bond slave's flap, logged by its driver and by "
          "bonding, counts once). From host_link_flaps_warn downs (3) of one "
          "interface a flapping link: cable, optics, switch port or NIC firmware. Also makes network checks possible "
          "without Prometheus.",
          "Check the cable, optics and switch port counters of the interface, and the NIC firmware (HOST-NIC-FIRMWARE-SKEW).",
          [HV_NETWORK, KERNEL_BONDING], _link_flaps),
    _rule("HOST-NIC-FIRMWARE-SKEW", "NIC firmware differs between hosts", "info",
          "The firmware a NIC driver prints when it probes the card (qede, i40e, mlx5...), compared per driver "
          "between hosts: a host left on another firmware behaves differently (link, offloads, known bugs). Known "
          "only when the probe lines are still in the logs read (dmesg or journal of the boot), and taken from the last "
          "boot only (a log spanning two boots would show the firmware before and after an update).",
          "Align the NIC firmware of every host to the version validated by the server vendor, in a maintenance window.",
          [HV_HOST], _nic_firmware_skew, restart=True),
    _rule("HOST-FS-FULL", "Host filesystem almost full", "warning",
          "A full system or data filesystem (or one out of inodes) stops the kubelet, containerd, Longhorn or "
          "logging on the host. Space and inodes of the host filesystems from df (memory, overlay and pod volume "
          "mounts and the read-only OS image left out): from host_fs_warn_percent (85 %) a warning, from "
          "host_fs_critical_percent (95 %) critical.",
          "Free space (old images: `crictl rmi --prune`, logs, orphan Longhorn replicas) or grow the disk.",
          [HV_TROUBLESHOOT], _fs_full),
    _rule("HOST-DISK-HEALTH", "Local disk wear, bad sectors or temperature from SMART", "warning",
          "SMART details of the local disks (smartctl --all of the supportconfig; SAN LUNs left out): endurance "
          "used from host_disk_wear_warn_percent (80 %), pending or uncorrectable sectors and NVMe media errors, "
          "reallocated sectors (from host_disk_reallocated_warn, 100, a warning), temperature from "
          "host_disk_temperature_warn_celsius (65 C), and an NVMe critical warning or available spare below its "
          "threshold (critical). A failed overall health is reported by HOST-DISK-ERRORS. Not evaluable when smartctl "
          "could not open the disks in the supportconfig container, or when it sees only RAID logical volumes "
          "(HPE Smart Array, MegaRAID, PERC), whose physical disks it cannot read.",
          "Plan the replacement of worn or failing disks with the server vendor; check cooling for hot disks.",
          [SMARTMONTOOLS, HV_TROUBLESHOOT], _disk_health),
    _rule("HOST-STUCK-PROCESSES", "Processes stuck in D state or zombies on a host", "warning",
          "Processes in uninterruptible sleep (D) at the capture usually wait on storage that does not answer (a "
          "lost path, a hung NFS or iSCSI target): they cannot be killed and block the tasks that depend on them. "
          "supportconfig's own processes are left out. From host_stuck_processes_warn processes in D state (3) a "
          "warning, fewer is information (a single short D state is common; the ps of the supportconfig gives no "
          "elapsed time). Zombies (Z) are only information.",
          "Find what the D-state processes wait on (`cat /proc/<pid>/stack`, dmesg hung task lines, storage paths).",
          [KERNEL_PROC_STATES, HV_TROUBLESHOOT], _stuck_processes),
    _rule("HOST-LOAD-HIGH", "Host load average above its thread count", "warning",
          "The 15-minute load average of uptime per host thread. On a Harvester host the load counts runnable vCPU "
          "threads: above one per thread VMs wait for CPU. From host_load_per_thread_info (1.0) information, from "
          "host_load_per_thread_warn (1.5) a warning. HOST-CPU-OVERCOMMIT gives the configured vCPU ratio, "
          "MET-VCPU-DELAY the measured wait per VM (Prometheus).",
          "Rebalance VMs across hosts, add hosts, or reduce the vCPUs of busy VMs; confirm with the measured vCPU "
          "delay over a longer window.",
          [KERNEL_PROC_STATES, KV_OVERCOMMIT], _load_high),
    _rule("HOST-CPU-SNAPSHOT", "CPU snapshot with I/O wait, steal or one CPU saturated by interrupts", "info",
          "mpstat -P ALL of the supportconfig covers about 3 seconds at the collection: a snapshot, so only extreme "
          "values are reported, with their time. iowait above host_cpu_snapshot_iowait_percent (20 %) points at "
          "storage, steal above host_cpu_snapshot_steal_percent (5 %) at a nested or virtualised host (a bare-metal "
          "host has none), and one CPU at host_cpu_snapshot_irq_percent (100 %) of softirq or hardware interrupts at "
          "interrupts pinned to a single CPU (irqbalance, NIC queue affinity).",
          "Check the storage paths for iowait, the hypervisor below for steal, and the interrupt affinity "
          "(/proc/interrupts, irqbalance, NIC queues) for a saturated CPU.",
          [MPSTAT_MAN, HV_HOST], _cpu_snapshot),
    _rule("HOST-DISK-IO-SNAPSHOT", "Disk saturated with high latency in the I/O snapshot", "info",
          "iostat -x of the supportconfig: the first report (averages since boot) is skipped, the others (about "
          "3 seconds) averaged per device. A device above host_disk_io_snapshot_util_percent (90 %) utilisation with "
          "an await above host_disk_io_snapshot_await_ms (20 ms) was saturated at the collection; the OS disk, "
          "Longhorn disks and Longhorn volumes are named when the disk data tells them apart. A snapshot: confirm "
          "with the measured latency (Prometheus) before acting.",
          "Look at what writes to the device (Longhorn replicas, rebuilds, backups, logs), spread replicas over "
          "more disks, or move busy volumes.",
          [IOSTAT_MAN, LONGHORN_SETTINGS], _disk_io_snapshot),
    _rule("HOST-KERNEL-TAINTED", "Kernel tainted", "warning",
          "/proc/sys/kernel/tainted decoded bit by bit (kernel documentation, tainted-kernels). D (the kernel died: "
          "oops or BUG), L (soft lockup), M (machine check), B (bad page) and W (kernel warning) are a warning: the "
          "kernel met an error since boot. P (proprietary), O (out-of-tree), E (unsigned module), C (staging), X "
          "(externally supported module) and, on SUSE kernels, n (bit 31, unsupported module) are information, see HOST-MODULES-THIRD-PARTY; other bits (K live patch...) "
          "are listed as information.",
          "For D, L, M, B or W read the kernel log of the host (HOST-KERNEL-ERRORS) and the BMC event log; for module "
          "taints check the modules with the hardware vendor and SUSE support. The taint clears only at reboot.",
          [KERNEL_TAINTED, HV_TROUBLESHOOT], _kernel_tainted),
    _rule("HOST-MODULES-THIRD-PARTY", "Kernel modules that are not SUSE in-tree", "info",
          "modinfo of every loaded module (modules.txt of the supportconfig): out of tree (no intree: Y line, the "
          "kernel prints none for an out-of-tree module, even one signed by SUSE), no signer, or a signer that does "
          "not name SUSE. A third-party storage or network driver matters for support cases and performance; "
          "listed with its version and signer.",
          "Keep third-party drivers at the version certified by the hardware vendor for this SUSE release, and "
          "mention them in support cases.",
          [KERNEL_MODULE_SIGNING, KERNEL_TAINTED], _modules_third_party),
    _rule("HOST-CPU-VULNERABLE", "CPU vulnerability reported as not mitigated", "info",
          "The kernel's status of each CPU vulnerability (sysfs vulnerabilities, supportconfig basic health check): "
          "an entry starting with Vulnerable is not mitigated. Mitigations cost performance; choosing them is a "
          "security and performance trade-off for the operator, the report states the facts only.",
          "Review the entries against the security policy; mitigations depend on the microcode, the kernel and its "
          "command line (mitigations=, spectre_v2=...).",
          [KERNEL_HW_VULN], _cpu_vulnerable),
]

HOST_CLUSTER_RULES = [
    Rule("CLUSTER-OS-IMAGE-SKEW", "OS image differs between nodes", "warning", "cluster",
         "The Harvester OS is an immutable image: every node should run the same kernel and packages (rpm.txt of "
         "the supportconfig; install dates are the image build date, not a patch date). A difference means an "
         "upgrade that did not complete on every node, or a node installed from another ISO. The detail names the "
         "first differing packages, kernel, microcode, containerd and rke2 first. Microcode only is information (it "
         "changes CPU behaviour and mitigations, and can matter for live migration).",
         "Finish the upgrade on the nodes that lag behind, or reinstall the odd node from the cluster's version.",
         False, [HV_UPGRADE, HV_HOST], check_fleet=_os_image_skew),
    Rule("CLUSTER-MITIGATION-SKEW", "CPU vulnerability status differs between hosts of the same CPU model", "info",
         "cluster",
         "Hosts of one CPU model should report the same vulnerability statuses; a difference usually comes from the "
         "microcode, the kernel or a kernel command line (mitigations=off) on one node, and changes performance and "
         "exposure depending on where a VM runs. Hosts without a known CPU model are left out; not evaluable when "
         "no two hosts share a model.",
         "Align microcode, kernel and kernel command line across the hosts of the model.",
         False, [KERNEL_HW_VULN, HV_HOST], check_fleet=_mitigation_skew),
]
