"""One HostRecord per node, from the Kubernetes API (nodes, Longhorn nodes, placed VMs) and the
host files of a support bundle; Prometheus node-exporter data is added later (metrics.py).
Each datum records where it came from and when (data_sources), each source whether it was
available for the host and why not (sources)."""
import hashlib
import re
from collections import Counter
from typing import Dict, List, Optional

from harvester_reports.model import HostRecord
from harvester_reports.snapshot import Snapshot

ROLE_PREFIX = "node-role.kubernetes.io/"
CPU_MODEL_PREFIX = "cpu-model.node.kubevirt.io/"
CPU_FEATURE_PREFIX = "cpu-feature.node.kubevirt.io/"
HOST_MODEL_PREFIX = "host-model-cpu.node.kubevirt.io/"
BUNDLE_FIELDS = ("cpu_model", "cpu_flags", "sockets", "cores_per_socket", "threads_per_core", "numa_nodes", "numa_cpus",
                 "cmdline", "clocksource", "governor", "cpufreq_driver", "cstates", "thp", "hugepages_total",
                 "hugepages_free", "hugepage_size_kib", "swap_total_gib", "sysctl", "iscsi_initiator", "iscsi_sessions",
                 "iscsi_session_count", "iscsi_node_paths", "iscsi_timeouts", "oem_files", "disks", "dm_schedulers",
                 "kernel_events", "kernel_log_window", "kernel_log_incomplete", "ntp_synchronized", "kubelet_reserved",
                 "harvester_version", "storage_events", "link_flaps", "nic_firmware", "filesystems", "smart_disks",
                 "smart_unreadable", "smart_san", "smart_logical", "stuck_processes", "load_avg", "load_at",
                 "cpu_snapshot", "disk_io_snapshot", "kernel_tainted", "kernel_taint_flags", "modules_checked",
                 "third_party_modules", "cpu_vulnerabilities", "image_build_date", "event_times",
                 # 0.13.0
                 "oem_kernel_args", "ifname_pins", "mgmt_interfaces", "links", "pid1_rss_kib", "mountinfo_lines",
                 "kernel_modules", "module_params",
                 # 0.13.0 lot C (host and VM rules)
                 "kernel_oom_kills", "kernel_qemu_oom_dropped", "runtime_erofs", "launcher_sandboxes",
                 "multipathd_enabled", "multipath_maps", "systemd_units")
NO_BUNDLE = "no support bundle given (host files come from a bundle: Harvester UI, Support page)"
NOT_IN_BUNDLE = "this node was not collected in the support bundle"
NO_NODE = ("no node of this name in %s (removed or renamed since the capture?): host files shown, "
           "left out of the comparisons between hosts")
PROMETHEUS_NOT_CONFIGURED = "Prometheus not configured (--prometheus)"


def source_status(status: str, detail: str = "", captured_at: Optional[str] = None) -> dict:
    return {"status": status, "detail": detail, "captured_at": captured_at or ""}


def _set(h: HostRecord, name: str, value, source: str, at: Optional[str]) -> None:
    setattr(h, name, value)
    h.data_sources[name] = [source, at or ""]


def _short(name: str) -> str:
    return name.split(".", 1)[0]


def match_bundle_host(node: str, bundle_hosts) -> Optional[str]:
    """The bundle host directory of a node: same name, else same short name (FQDN vs hostname)."""
    if node in bundle_hosts:
        return node
    short = [b for b in bundle_hosts if _short(b) == _short(node)]
    return short[0] if len(short) == 1 else None


def _longhorn_disks(obj: dict) -> List[dict]:
    spec, status = obj.get("spec") or {}, obj.get("status") or {}
    disk_status = status.get("diskStatus") or {}
    out = []
    for name, d in sorted((spec.get("disks") or {}).items()):
        st = disk_status.get(name) or {}
        conds = {c.get("type"): c.get("status") for c in st.get("conditions") or [] if isinstance(c, dict)}
        if isinstance(st.get("conditions"), dict):  # older Longhorn: conditions as a map
            conds = {k: (v or {}).get("status") for k, v in st["conditions"].items()}

        def gib(v):
            try:
                return round(float(v) / 1024 ** 3, 2)
            except (TypeError, ValueError):
                return None
        out.append({"name": name, "path": str(d.get("path") or ""), "allow_scheduling": d.get("allowScheduling"),
                    "reserved_gib": gib(d.get("storageReserved")), "maximum_gib": gib(st.get("storageMaximum")),
                    "available_gib": gib(st.get("storageAvailable")), "scheduled_gib": gib(st.get("storageScheduled")),
                    "ready": None if "Ready" not in conds else conds["Ready"] == "True",
                    "schedulable": None if "Schedulable" not in conds else conds["Schedulable"] == "True"})
    return out


def _from_node(h: HostRecord, n: dict, at: Optional[str]) -> None:
    labels = n.get("labels") or {}

    def api(name, value):
        _set(h, name, value, "api", at)

    api("roles", sorted(k[len(ROLE_PREFIX):] for k in labels if k.startswith(ROLE_PREFIX)))
    api("ready", n.get("ready"))
    api("schedulable", not n.get("unschedulable") and labels.get("kubevirt.io/schedulable") != "false")
    api("addresses", list(n.get("addresses") or []))
    if n.get("cpu"):
        api("threads", int(n["cpu"]))
    api("memory_gib", round(n.get("memory_gib") or 0, 2) if n.get("memory_gib") else None)
    api("alloc_cpu", n.get("alloc_cpu"))
    api("alloc_memory_gib", None if n.get("alloc_memory_gib") is None else round(n["alloc_memory_gib"], 2))
    if n.get("alloc_memory_gib") is not None and n.get("memory_gib"):
        api("reserved_memory_gib", round(n["memory_gib"] - n["alloc_memory_gib"], 2))
    if n.get("alloc_cpu") is not None and n.get("cpu"):
        api("reserved_cpu", round(n["cpu"] - n["alloc_cpu"], 3))
    for key, name in (("kernel", "kernel"), ("os_image", "os_image"), ("kubelet", "kubelet_version"),
                      ("container_runtime", "container_runtime")):
        if n.get(key):
            api(name, n[key])
    if labels:
        api("kubevirt_schedulable", labels.get("kubevirt.io/schedulable") == "true")
        api("kubevirt_cpu_models", sorted(k[len(CPU_MODEL_PREFIX):] for k, v in labels.items()
                                          if k.startswith(CPU_MODEL_PREFIX) and v == "true"))
        api("kubevirt_features", sorted(k[len(CPU_FEATURE_PREFIX):] for k, v in labels.items()
                                        if k.startswith(CPU_FEATURE_PREFIX) and v == "true"))
        host_model = sorted(k[len(HOST_MODEL_PREFIX):] for k, v in labels.items()
                            if k.startswith(HOST_MODEL_PREFIX) and v == "true")
        if host_model:
            api("kubevirt_host_model", host_model[0])


def _int_or_none(value) -> Optional[int]:
    try:
        return None if value is None or isinstance(value, bool) else int(value)
    except (TypeError, ValueError):
        return None


def _from_ksmtuned(h: HostRecord, obj: dict, at: Optional[str]) -> None:
    """KSM state of the node from its Ksmtuned object (ksmtuneds.node.harvesterhci.io)."""
    spec, status = obj.get("spec") or {}, obj.get("status") or {}
    _set(h, "ksm_run", str(spec.get("run") or ""), "api", at)
    _set(h, "ksm_mode", str(spec.get("mode") or ""), "api", at)
    _set(h, "ksm_phase", str(status.get("ksmdPhase") or ""), "api", at)
    for name, key in (("ksm_shared", "shared"), ("ksm_sharing", "sharing"), ("ksm_unshared", "unshared"),
                      ("ksm_full_scans", "fullScans")):
        _set(h, name, _int_or_none(status.get(key)), "api", at)


def _from_bundle(h: HostRecord, facts: dict, at: Optional[str]) -> None:
    for name in BUNDLE_FIELDS:
        if name in facts and facts[name] not in (None, ""):
            _set(h, name, facts[name], "bundle", at)
    if "etc" in (facts.get("sections") or {}):
        h.multipath_read = bool(facts["sections"]["etc"])
        if h.multipath_read:
            _set(h, "multipath", facts.get("multipath"), "bundle", at)
    if h.threads is None and facts.get("threads"):
        _set(h, "threads", facts["threads"], "bundle", at)
    if h.memory_gib is None and facts.get("meminfo_total_gib"):
        _set(h, "memory_gib", facts["meminfo_total_gib"], "bundle", at)
    h.bundle_sections = dict(facts.get("sections") or {})


# packages whose version the report shows and compares first (kernel, microcode, container runtime, RKE2)
KEY_PACKAGE_RE = re.compile(r"^(kernel-default|ucode-intel|ucode-amd|containerd|rke2(-[\w-]+)?)$")
KEY_PACKAGE_ORDER = ("kernel", "ucode", "containerd", "rke2")
MAX_DIFFERING = 100


def package_priority(name: str):
    """Sort key: kernel, microcode, containerd and rke2 packages first, then by name."""
    rank = next((i for i, p in enumerate(KEY_PACKAGE_ORDER) if name.startswith(p)), len(KEY_PACKAGE_ORDER))
    return rank, name


def package_summary(packages: Dict[str, str]) -> dict:
    """What a host record keeps of its package list: count, digest and the key package versions."""
    digest = hashlib.sha256("\n".join("%s %s" % kv for kv in sorted(packages.items())).encode()).hexdigest()[:16]
    return {"count": len(packages), "digest": digest,
            "versions": {n: v for n, v in sorted(packages.items()) if KEY_PACKAGE_RE.match(n)}}


def packages_differing(lists: Dict[str, Dict[str, str]]) -> Dict[str, List[dict]]:
    """Per host, the packages whose version differs from the other hosts: from the most common version
    when there is one ("others" is that version), on every host when the versions are tied ("others"
    lists the other versions). A package missing on a host is "absent"."""
    out: Dict[str, List[dict]] = {h: [] for h in lists}
    for name in sorted({n for p in lists.values() for n in p}, key=package_priority):
        values = {h: p.get(name, "absent") for h, p in lists.items()}
        counter = Counter(values.values())
        if len(counter) == 1:
            continue
        top = max(counter.values())
        leaders = sorted(v for v, n in counter.items() if n == top)
        for h, v in sorted(values.items()):
            if len(leaders) == 1 and v == leaders[0]:
                continue
            others = leaders[0] if len(leaders) == 1 else ", ".join(sorted(x for x in counter if x != v))
            out[h].append({"name": name, "version": v, "others": others})
    return out


def _add_packages(hosts: List[HostRecord], lists: Dict[str, Dict[str, str]], at: Optional[str]) -> Optional[int]:
    """Package summaries and per-host differences; returns the number of distinct differing packages."""
    for h in hosts:
        if lists.get(h.name):
            _set(h, "os_packages", package_summary(lists[h.name]), "bundle", at)
    compared = {h.name: lists[h.name] for h in hosts if h.in_cluster and lists.get(h.name)}
    if len(compared) < 2:
        return None
    per_host = packages_differing(compared)
    for name, diff in per_host.items():
        h = next(x for x in hosts if x.name == name)
        _set(h, "packages_differing", diff[:MAX_DIFFERING], "bundle", at)
        _set(h, "packages_differing_count", len(diff), "bundle", at)
    return len({d["name"] for diff in per_host.values() for d in diff})


def build_hosts(snap: Snapshot, vms, facts) -> List[HostRecord]:
    at_api = snap.collected_at
    at_bundle = snap.host_files_at
    hosts: Dict[str, HostRecord] = {}
    for n in facts.nodes:
        h = HostRecord(name=n["name"])
        _from_node(h, n, at_api)
        h.sources["api"] = source_status("ok", "node object", at_api)
        hosts[h.name] = h
    nodes_read = "Node" in snap.collected or bool(facts.nodes)
    used = set()
    packages: Dict[str, Optional[Dict[str, str]]] = {}  # full package lists, only while the hosts are built
    for h in hosts.values():
        b = match_bundle_host(h.name, snap.host_files) if snap.host_files_read else None
        if not snap.host_files_read:
            h.sources["bundle"] = source_status("missing", NO_BUNDLE)
        elif b is None:
            h.sources["bundle"] = source_status("missing", NOT_IN_BUNDLE, at_bundle)
        else:
            used.add(b)
            parts = snap.host_files[b].get("bundle_parts") or []
            _from_bundle(h, snap.host_files[b], at_bundle)
            packages[h.name] = snap.host_files[b].get("packages")
            status = "ok" if "supportconfig" in parts else ("partial" if parts else "missing")
            detail = ", ".join(parts) if parts else "no readable host file"
            if parts and "supportconfig" not in parts:
                detail += " (no supportconfig archive)"
            h.sources["bundle"] = source_status(status, detail, at_bundle)
    for b in sorted(set(snap.host_files) - used):  # in the bundle, not (or no longer) in the API
        h = HostRecord(name=b)
        _from_bundle(h, snap.host_files[b], at_bundle)
        packages[b] = snap.host_files[b].get("packages")
        parts = snap.host_files[b].get("bundle_parts") or []
        if nodes_read:  # a removed or renamed node: its host files are shown but compared with no one
            h.in_cluster = False
            detail = NO_NODE % ("the live cluster" if snap.source == "live" else "the bundle")
        else:
            detail = "nodes not read"
        h.sources["api"] = source_status("missing", detail)
        h.sources["bundle"] = source_status("ok" if "supportconfig" in parts else "partial", ", ".join(parts), at_bundle)
        hosts[b] = h
    longhorn = {(o.get("metadata") or {}).get("name"): o for o in snap.objects.get("LonghornNode", [])}
    ksm = {(o.get("metadata") or {}).get("name"): o for o in snap.objects.get("Ksmtuned", [])}
    load: Dict[str, List[float]] = {}
    for vm in vms:
        if vm.running and vm.node:
            entry = load.setdefault(vm.node, [0, 0, 0.0])
            entry[0] += 1
            entry[1] += vm.vcpu
            entry[2] += vm.memory_gib or 0
    for h in hosts.values():
        h.sources.setdefault("prometheus", source_status("missing", PROMETHEUS_NOT_CONFIGURED))
        if "LonghornNode" in snap.collected:
            _set(h, "longhorn_disks", _longhorn_disks(longhorn[h.name]) if h.name in longhorn else [], "api", at_api)
        if h.name in ksm:
            _from_ksmtuned(h, ksm[h.name], at_api)
        if facts.vmi_read and h.sources["api"]["status"] == "ok":
            n_vms, vcpu, mem = load.get(h.name, [0, 0, 0.0])
            _set(h, "vms_running", int(n_vms), "api", at_api)
            _set(h, "vcpu_running", int(vcpu), "api", at_api)
            _set(h, "memory_running_gib", round(mem, 2), "api", at_api)
        if h.numa_nodes and h.memory_gib:
            src = h.data_sources.get("numa_nodes") or ["bundle", at_bundle or ""]
            _set(h, "numa_memory_gib", round(h.memory_gib / h.numa_nodes, 2), src[0], src[1])
    facts.packages_differing_total = _add_packages(list(hosts.values()), packages, at_bundle)
    return sorted(hosts.values(), key=lambda x: x.name)

