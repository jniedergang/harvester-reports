"""Normalise raw objects into one record per VM and cluster facts."""
import json
import re
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal, DecimalException
from typing import Dict, List, Optional, Set, Tuple

from harvester_reports.errors import make_error
from harvester_reports.snapshot import SLIM_KINDS, Snapshot

UNITS = {
    "Ki": 1 / 1024 ** 2, "Mi": 1 / 1024, "Gi": 1, "Ti": 1024, "Pi": 1024 ** 2, "Ei": 1024 ** 3,
    "k": 1e3 / 1024 ** 3, "K": 1e3 / 1024 ** 3, "M": 1e6 / 1024 ** 3, "G": 1e9 / 1024 ** 3,
    "T": 1e12 / 1024 ** 3, "P": 1e15 / 1024 ** 3, "E": 1e18 / 1024 ** 3, "m": 1e-3 / 1024 ** 3,
}
# 2-letter binary suffixes first so e.g. "Ki" is not mistaken for a bare "K"/"k".
UNIT_SUFFIXES = ("Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "k", "K", "M", "G", "T", "P", "E", "m")
CPU_UNITS = {"n": 1e-9, "u": 1e-6, "m": 1e-3}
VMWARE_OUI = ("00:50:56", "00:0c:29", "00:05:69")
# Harvester settings copied into the facts; backup-target is reduced to a boolean (it can carry
# credentials) and no other setting value is kept.
SETTINGS_KEPT = ("upgrade-config", "storage-network", "vm-force-reset-policy", "auto-rotate-rke2-certs",
                 "ntp-servers", "csi-driver-config")
LONGHORN_SETTINGS_KEPT = ("replica-soft-anti-affinity", "storage-minimal-available-percentage",
                          "replica-auto-balance", "default-replica-count")
# "snapshot-max-count" (Longhorn's own cap on the snapshots of one volume) is not collected: no
# rule reads it, and checking "near the cap" would need each LonghornVolume's own snapshot count,
# which is not read either (see CHANGELOG and the SNAPSHOT-ACCUMULATION rationale).
LONGHORN_DRIVER = "driver.longhorn.io"
DEFAULT_MTU = 1500


def parse_quantity_gib(q) -> float:
    """Parse a Kubernetes quantity (binary/decimal suffix or exponent notation) into GiB."""
    s = str(q)
    for unit in UNIT_SUFFIXES:
        if s.endswith(unit):
            return float(s[: -len(unit)]) * UNITS[unit]
    return float(s) / 1024 ** 3  # plain number, including "1e3" exponent notation


_EXACT_UNITS = {"Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4, "Pi": 1024 ** 5, "Ei": 1024 ** 6,
                "n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"), "k": 10 ** 3, "K": 10 ** 3,
                "M": 10 ** 6, "G": 10 ** 9, "T": 10 ** 12, "P": 10 ** 15, "E": 10 ** 18}


def _quantity_decimal(q) -> Optional[Decimal]:
    """A Kubernetes quantity as an exact Decimal (for the webhook arithmetic, where a GiB float
    loses the MiB), None when unreadable."""
    if isinstance(q, bool) or q is None:
        return None
    s = str(q).strip()
    for unit in sorted(_EXACT_UNITS, key=len, reverse=True):
        if s.endswith(unit) and s[:-len(unit)]:
            s, scale = s[:-len(unit)], Decimal(_EXACT_UNITS[unit])
            break
    else:
        scale = Decimal(1)
    try:
        value = Decimal(s) * scale
        return value if value.is_finite() else None
    except DecimalException:  # invalid, or an exponent out of range (a crafted bundle): unknown
        return None


def _rounded_up(q, factor) -> Optional[int]:
    value = _quantity_decimal(q)
    if value is None:
        return None
    try:
        return int((value * factor).to_integral_value(rounding=ROUND_CEILING))
    except DecimalException:
        return None


def parse_quantity_bytes(q) -> Optional[int]:
    """Bytes of a memory quantity, rounded up like resource.Quantity.Value(); None when unreadable."""
    return _rounded_up(q, 1)


def parse_cpu_milli(q) -> Optional[int]:
    """Millicores of a CPU quantity, rounded up like resource.Quantity.MilliValue(); None when unreadable."""
    return _rounded_up(q, 1000)


def parse_cpu(q) -> float:
    s = str(q)
    for unit, scale in CPU_UNITS.items():
        if s.endswith(unit):
            return float(s[: -len(unit)]) * scale
    return float(s)


@dataclass
class VMRecord:
    namespace: str
    name: str
    os_family: str = "unknown"
    os_name: str = ""
    running: bool = False
    node: str = ""
    vcpu: int = 1
    sockets: int = 1
    cores: int = 1
    threads: int = 1
    memory_gib: float = 0.0
    cpu_model: str = ""
    dedicated_cpu: bool = False
    numa: bool = False
    io_threads_policy: str = ""
    hyperv: Set[str] = field(default_factory=set)
    timers: Dict[str, dict] = field(default_factory=dict)
    nics: List[dict] = field(default_factory=list)
    multiqueue: bool = False
    disks: List[dict] = field(default_factory=list)
    cpu_limit: Optional[float] = None
    cpu_request: Optional[float] = None
    qos_class: str = ""
    machine_type: str = ""
    firmware: str = "bios"
    eviction_strategy: str = ""
    agent_connected: Optional[bool] = None
    drivers: List[dict] = field(default_factory=list)
    vmware_origin: bool = False
    is_dc: bool = False
    dc_candidate: bool = False
    anti_affinity: bool = False
    metrics: Dict[str, float] = field(default_factory=dict)
    # 0.3.0: guest OS version as reported by the guest agent (Windows: versionId and build number)
    os_version_id: str = ""
    os_kernel_release: str = ""
    cpu_features: List[dict] = field(default_factory=list)  # {"name", "policy"}, policy defaults to require
    termination_grace_seconds: Optional[int] = None  # VM spec value only, see WIN-SHUTDOWN-GRACE
    vmi_termination_grace_seconds: Optional[int] = None  # VMI spec value: what is actually in effect while running
    reserved_memory_gib: Optional[float] = None  # limits.memory - guest memory, else the annotation
    panic_devices: List[str] = field(default_factory=list)  # models
    # 0.4.0: runtime state (None = unknown, e.g. VM not running or kind not collected)
    printable_status: str = ""
    paused_reason: str = ""  # reason of the VMI Paused condition when paused
    live_migratable: Optional[bool] = None
    not_migratable_reason: str = ""
    outdated_launcher: Optional[bool] = None
    restart_required: bool = False
    run_strategy: str = ""
    running_field: Optional[bool] = None  # deprecated spec.running
    failed_migrations: Optional[int] = None  # failed VMIMs kept by KubeVirt; None = kind not collected
    # creationTimestamp of each failed VMIM kept by KubeVirt, "" when missing; None = kind not collected
    failed_migration_timestamps: Optional[List[str]] = None
    # 0.15.0: the same for the failed VMIMs whose status.migrationState.completed is not true and that are not
    # being deleted (the Harvester webhook refuses a kubevirt-migration change while one exists)
    failed_migration_incomplete_timestamps: Optional[List[str]] = None
    last_migration_failure: str = ""
    last_migration_failure_time: str = ""  # VMI migrationState endTimestamp, else startTimestamp; "" when missing
    memory_max_guest_gib: Optional[float] = None
    memory_at_boot_gib: Optional[float] = None
    memory_current_gib: Optional[float] = None
    memory_requested_gib: Optional[float] = None
    hot_memory_change: bool = False
    tpm: str = ""  # "" none, "ephemeral", "persistent"
    secure_boot: bool = False
    inputs: List[dict] = field(default_factory=list)  # {"type", "bus"}
    launcher_node_selector: Optional[Dict[str, str]] = None  # running virt-launcher pod
    launcher_affinity: Optional[List[List[dict]]] = None  # required nodeSelectorTerms
    backups: Optional[List[dict]] = None  # VirtualMachineBackup {"name", "type", "ready", "created"}
    # 0.5.0: spec.domain.clock.timezone, and the guest's own time zone (WIN-CLOCK-UTC). The guest
    # value comes only from the live guestosinfo subresource timezone field; a bundle never fills it.
    clock_timezone: str = ""
    guest_timezone_offset_seconds: Optional[int] = None
    guest_timezone_zone: str = ""
    # VMI status launcherContainerImageVersion (WIN-CLOCK-UTC): the VMI is read in full, live and
    # from a bundle, so this needs no extra collection; "" when not running or not reported.
    launcher_image: str = ""
    # 0.6.0: why drivers is empty ("" when it is not, or unknown in a report written before 0.6.0):
    # bundle mode, collection not enabled, VM not running, no guest agent, exec forbidden...
    drivers_reason: str = ""
    # 0.9.0: Warning events of the VM, its VMI, virt-launcher pods and volumes ({"reason", "kind", "name",
    # "count", "first", "last", "message", "component"}); None when the events of its namespace were not read
    warning_events: Optional[List[dict]] = None
    # 0.10.0: network adapter advanced settings read in the guest (guest_network.py), None when not
    # collected; guest_nics_reason says why. nics above is the VM spec, this is the guest's view.
    guest_nics: Optional[List[dict]] = None
    guest_nics_reason: str = ""
    # 0.10.0: exact template resources (VM-OVERCOMMIT-STALE redoes the webhook's integer arithmetic,
    # which the rounded GiB / cpu floats above cannot), and the host devices and GPUs (deviceName)
    cpu_limit_milli: Optional[int] = None
    cpu_request_milli: Optional[int] = None
    memory_limit_bytes: Optional[int] = None
    memory_request_bytes: Optional[int] = None
    memory_guest_bytes: Optional[int] = None
    host_devices: List[str] = field(default_factory=list)
    memory_hotplug: bool = False  # annotation harvesterhci.io/enableCPUAndMemoryHotplug (case-insensitive "true")
    # 0.13.0 lot C: uid of the VMI and of its current virt-launcher pods (VM-QEMU-OOM), the VMI's
    # deletionTimestamp and finalizers (VMI-STATE-DESYNC), and the effective options of its last
    # migration (VMI status.migrationState.migrationConfiguration: allowAutoConverge, allowPostCopy...)
    vmi_uid: str = ""
    launcher_pod_uids: List[str] = field(default_factory=list)
    vmi_deletion_timestamp: str = ""
    vmi_finalizers: List[str] = field(default_factory=list)
    migration_config: Optional[dict] = None
    # 0.14.0: the values of the chosen annotation and label keys (ClusterFacts.vm_metadata_keys), keyed
    # "annotation:KEY" / "label:KEY"; a key the VM does not carry is absent. No other metadata is kept.
    metadata_values: Dict[str, str] = field(default_factory=dict)
    # 0.15.0: spec.domain.firmware.bootloader.efi.persistent (VM-EFI-PERSISTENT-NVRAM), and of the running
    # virt-launcher pod the compute container image and whether it mounts a volume on /usr/share/OVMF (the
    # injected-firmware workaround of VM-UEFI-FLASH-SIZE); None when the launcher pod was not read or matched
    efi_persistent: bool = False
    launcher_pod_image: str = ""
    launcher_ovmf_mount: Optional[bool] = None
    # 0.15.0: software left in the guest after a migration from VMware (guest_software.py), None when not
    # collected; guest_software_reason says why. An empty list: collected, nothing found.
    guest_software: Optional[List[dict]] = None
    guest_software_reason: str = ""

    @property
    def key(self) -> Tuple[str, str]:
        return (self.namespace, self.name)


@dataclass
class HostRecord:
    """One node (0.8.0). None means unknown (source absent or section missing), never "no".
    data_sources maps a field name to [source, captured_at] (source: api, bundle or prometheus);
    sources maps each source to {"status": ok | partial | missing, "detail", "captured_at"}."""
    name: str
    roles: List[str] = field(default_factory=list)
    ready: Optional[bool] = None
    schedulable: Optional[bool] = None
    addresses: List[str] = field(default_factory=list)
    cpu_model: str = ""
    cpu_flags: Optional[List[str]] = None
    kubevirt_cpu_models: Optional[List[str]] = None  # cpu-model.node.kubevirt.io/<model>=true
    kubevirt_host_model: str = ""
    kubevirt_features: Optional[List[str]] = None  # cpu-feature.node.kubevirt.io/<feature>=true
    kubevirt_schedulable: Optional[bool] = None  # label kubevirt.io/schedulable=true (virt-handler runs)
    sockets: Optional[int] = None
    cores_per_socket: Optional[int] = None
    threads_per_core: Optional[int] = None
    threads: Optional[int] = None  # logical CPUs
    numa_nodes: Optional[int] = None
    numa_cpus: List[int] = field(default_factory=list)
    numa_memory_gib: Optional[float] = None  # memory / NUMA nodes (the per-node split is not collected)
    memory_gib: Optional[float] = None
    alloc_cpu: Optional[float] = None
    alloc_memory_gib: Optional[float] = None
    reserved_cpu: Optional[float] = None  # capacity - allocatable
    reserved_memory_gib: Optional[float] = None
    kubelet_reserved: Dict[str, str] = field(default_factory=dict)  # kubelet args from the bundle rke2 config
    kernel: str = ""
    os_image: str = ""
    kubelet_version: str = ""
    container_runtime: str = ""
    harvester_version: str = ""
    cmdline: Optional[str] = None
    clocksource: str = ""
    governor: str = ""
    cpufreq_driver: str = ""  # cpupower frequency-info driver (intel_pstate, acpi-cpufreq...)
    cstates: Optional[List[str]] = None
    thp: str = ""
    hugepages_total: Optional[int] = None
    hugepages_free: Optional[int] = None
    hugepage_size_kib: Optional[int] = None
    swap_total_gib: Optional[float] = None
    sysctl: Dict[str, str] = field(default_factory=dict)
    nics: Optional[List[dict]] = None  # {"name", "mtu", "speed_mbps", "carrier", "rx_errors", "tx_errors", "rx_drops", "tx_drops"}
    bonds: Optional[List[dict]] = None  # {"name", "active", "slaves"}
    iscsi_initiator: Optional[str] = None  # "" = file read, no initiator name
    iscsi_sessions: Optional[Dict[str, int]] = None  # target -> sessions
    iscsi_session_count: Optional[int] = None  # total when the targets could not be read
    iscsi_node_paths: Optional[Dict[str, int]] = None  # target -> configured node records
    iscsi_timeouts: Dict[str, str] = field(default_factory=dict)
    multipath: Optional[dict] = None  # {"defaults", "devices", "blacklist_exceptions"}
    multipath_read: bool = False  # etc.txt was read (multipath None then means no multipath.conf)
    oem_files: Optional[List[dict]] = None  # {"name", "categories"}
    disks: Optional[List[dict]] = None  # grouped: {"model", "rotational", "scheduler", "count", "names", "size", "smart"}
    dm_schedulers: Dict[str, int] = field(default_factory=dict)
    kernel_events: Optional[Dict[str, dict]] = None  # kind -> {"count", "first", "last"}
    kernel_log_window: List[str] = field(default_factory=list)
    kernel_log_incomplete: str = ""  # why the kernel log is partial (current log too large or absent)
    ntp_synchronized: Optional[bool] = None
    ntp_offset_seconds: Optional[float] = None
    vms_running: Optional[int] = None
    vcpu_running: Optional[int] = None
    memory_running_gib: Optional[float] = None
    longhorn_disks: Optional[List[dict]] = None
    disk_latency_ms: Dict[str, float] = field(default_factory=dict)  # max read / write over the window
    memory_available_ratio: Optional[float] = None
    cpu_frequency_mhz: Optional[float] = None
    # 0.9.0 supportconfig data: system journal events (multipathd, iSCSI, kubelet pressure) by kind
    # {"kinds": {kind: {"count", "first", "last", "days": {day: count}}}, "window": [first, last],
    # "path_devices"}; link downs per interface {"downs", "first", "last"} (journal and kernel log);
    # NIC firmware per driver {firmware: devices}; filesystems {"mount", "device", "type", "size",
    # "use_pct", "inode_pct"}; local disks' SMART details; processes in D or Z state at capture
    storage_events: Optional[dict] = None
    link_flaps: Optional[Dict[str, dict]] = None
    nic_firmware: Optional[Dict[str, Dict[str, int]]] = None
    filesystems: Optional[List[dict]] = None
    smart_disks: Optional[List[dict]] = None  # {"device", "model", "serial", "type", "health", "wear_pct", ...}
    smart_unreadable: Optional[int] = None  # smartctl outputs that could not open their disk
    smart_san: Optional[int] = None  # SAN LUNs left out of the SMART checks
    smart_logical: Optional[int] = None  # RAID logical volumes left out (their disks are not visible)
    stuck_processes: Optional[dict] = None  # {"d", "z", "d_cmds", "z_cmds"}
    warning_events: Optional[List[dict]] = None  # Warning events of the Node object (as on VMRecord)
    # 0.11.0 supportconfig data. Load averages 1/5/15 min and the time uptime printed; CPU snapshot of
    # mpstat ({"at", "seconds", "samples", "cpus", "all": {usr, sys, iowait, irq, soft, steal, guest, idle...},
    # "max_soft" / "max_irq": {"cpu", "pct"}}); disk snapshot of iostat ({"reports", "seconds",
    # "since_boot_only", "device_count", "devices": [{"device", "r_s", "w_s", "r_await", "w_await", "await",
    # "aqu_sz", "util"}]}, idle devices left out); kernel taint value and its letters; loaded modules
    # checked and the third-party ones ({"name", "version", "signer", "intree"}); CPU vulnerabilities
    # {name: status}. Packages: the full list is not kept (thousands of entries per host), only
    # {"count", "digest", "versions": {kernel, ucode, containerd, rke2 packages}} and, computed when
    # the hosts are built, the packages whose version differs from the other nodes ({"name", "version",
    # "others"}, "absent" when not installed; None when fewer than two nodes have a package list).
    load_avg: Optional[List[float]] = None
    load_at: str = ""
    cpu_snapshot: Optional[dict] = None
    disk_io_snapshot: Optional[dict] = None
    kernel_tainted: Optional[int] = None
    kernel_taint_flags: Optional[List[str]] = None
    modules_checked: Optional[int] = None
    third_party_modules: Optional[List[dict]] = None
    cpu_vulnerabilities: Optional[Dict[str, str]] = None
    os_packages: Optional[dict] = None
    image_build_date: str = ""  # newest install date of rpm -qa --last (build host time)
    packages_differing: Optional[List[dict]] = None
    # 0.12.0 event timeline: {"storage", "link", "kernel"} -> sorted ISO UTC times of the journal's
    # storage path and iSCSI failures, link downs (journal or kernel log) and kernel errors and OOM
    # kills (kernel log), the most recent 500 of each kind; None when no journal or kernel log was read
    event_times: Optional[Dict[str, List[str]]] = None
    # 0.12.0 KSM of the node (Harvester Ksmtuned object of the same name): spec.run (stop, run, prune),
    # spec.mode, status.ksmdPhase and the ksmd page counters (pages of 4 KiB); None when not read
    ksm_run: Optional[str] = None
    ksm_mode: Optional[str] = None
    ksm_phase: Optional[str] = None
    ksm_shared: Optional[int] = None
    ksm_sharing: Optional[int] = None
    ksm_unshared: Optional[int] = None
    ksm_full_scans: Optional[int] = None
    packages_differing_count: Optional[int] = None
    # 0.13.0 bundle data (None: not in the bundle). oem_kernel_args: third_party_kernel_args of the OEM
    # grubenv ("" when not set); ifname_pins: ifname=<name>:<mac> pins of the kernel command line and the
    # OEM arguments {name: mac}; mgmt_interfaces: management interfaces of the OEM install config
    # [{"name", "mac"}]; links: `ip -d link` of a supportconfig network.txt [{"name", "mac", "master",
    # "state", "mtu", "kind"}] (a Harvester bundle's supportconfig has none); pid1_rss_kib: resident
    # memory of PID 1 (systemd), KiB; mountinfo_lines: lines of the host mountinfo (or /proc/mounts);
    # kernel_modules: loaded modules (one modinfo section each, "-" written "_"); module_params:
    # parameters set explicitly on the kernel command line or in /etc/modprobe.d {module: {param: value}},
    # booleans as Y / N (a parameter not listed has its module default)
    oem_kernel_args: Optional[str] = None
    ifname_pins: Optional[Dict[str, str]] = None
    mgmt_interfaces: Optional[List[dict]] = None
    links: Optional[List[dict]] = None
    pid1_rss_kib: Optional[int] = None
    mountinfo_lines: Optional[int] = None
    kernel_modules: Optional[List[str]] = None
    module_params: Optional[Dict[str, Dict[str, str]]] = None
    # 0.13.0 lot C (None: not in the bundle). kernel_oom_kills: OOM killer summary lines of the kernel log,
    # the most recent 200 of other tasks plus the most recent 200 of a VM's qemu, in log order [{"time",
    # "constraint" (memcg, none...), "pod_uid", "task", "pid"}]; kernel_qemu_oom_dropped: qemu kills older
    # than the 200 kept (VM-QEMU-OOM is then partial);
    # runtime_erofs: EROFS errors on host paths in the containerd and kubelet logs {"count", "first",
    # "last", "sample"}; launcher_sandboxes: virt-launcher pod sandboxes of the containerd log whose qemu
    # was OOM-killed {pod uid: "namespace/pod"}; multipathd_enabled: multipathd linked in a systemd .wants
    # directory; multipath_maps: dm-multipath maps in /dev/mapper; systemd_units: loaded systemd units
    kernel_oom_kills: Optional[List[dict]] = None
    kernel_qemu_oom_dropped: Optional[int] = None
    runtime_erofs: Optional[dict] = None
    launcher_sandboxes: Optional[Dict[str, str]] = None
    multipathd_enabled: Optional[bool] = None
    multipath_maps: Optional[int] = None
    systemd_units: Optional[int] = None
    bundle_sections: Dict[str, bool] = field(default_factory=dict)
    data_sources: Dict[str, List[str]] = field(default_factory=dict)
    sources: Dict[str, dict] = field(default_factory=dict)
    # False for a host of the bundle that matches no node of the cluster: shown, not compared
    in_cluster: bool = True


@dataclass
class ClusterFacts:
    nodes: List[dict] = field(default_factory=list)
    nads: List[dict] = field(default_factory=list)
    migration_bandwidth: Optional[str] = None
    overcommit: Dict[str, int] = field(default_factory=dict)
    version: Optional[str] = None
    errors: List[dict] = field(default_factory=list)  # structured errors, see errors.py
    vmi_read: bool = True
    default_cpu_model: Optional[str] = None  # KubeVirt cpuModel; "" = unset (host-model), None = not read
    default_grace_seconds: Optional[int] = None  # default-vm-termination-grace-period-seconds
    migration_network: Optional[str] = None  # vm-migration-network; "" = empty or absent, None = not read
    additional_guest_memory_overhead_ratio: Optional[float] = None  # None = absent/unreadable; see settings_read
    settings_read: bool = False  # "Setting" kind was collected at all, see WIN-RESERVED-MEMORY
    # 0.4.0
    collected: List[str] = field(default_factory=list)  # kinds read, even when empty
    collected_at: Optional[str] = None  # capture time (bundle name or live read), ISO UTC
    default_eviction_strategy: Optional[str] = None  # KubeVirt evictionStrategy; "" unset, None not read
    harvester_settings: Dict[str, str] = field(default_factory=dict)  # SETTINGS_KEPT, value or default
    backup_target_set: Optional[bool] = None  # None = settings not read; the value is never kept
    longhorn_settings: Dict[str, str] = field(default_factory=dict)  # LONGHORN_SETTINGS_KEPT
    vlanconfigs: List[dict] = field(default_factory=list)  # {"name", "cluster_network", "mtu"}
    cluster_networks: List[str] = field(default_factory=list)
    # 0.6.0: the vmdp_latest threshold in effect, so a report shows the reference it was checked
    # against (empty in a report written before 0.6.0)
    vmdp_latest: Dict[str, str] = field(default_factory=dict)
    # 0.8.0: one record per node (host analysis), and the vlanstatuses read (node -> cluster networks)
    hosts: List[HostRecord] = field(default_factory=list)
    vlan_status: List[dict] = field(default_factory=list)  # {"node", "cluster_network", "vlan_config", "ready"}
    # 0.9.0: Warning events ({"namespace", "reason", "kind", "name", "count", "first", "last", "message",
    # "component"}) and PodDisruptionBudgets ({"namespace", "name", "owners", "selector", "min_available",
    # "max_unavailable", "disruptions_allowed", "expected_pods", "current_healthy", "desired_healthy"});
    # None when not read; event_namespaces: those whose events were read (None: all, a live read)
    warning_events: Optional[List[dict]] = None
    event_namespaces: Optional[List[str]] = None
    pdbs: Optional[List[dict]] = None
    pdb_namespaces: Optional[List[str]] = None  # those whose PDBs were read (None: all, a live read)
    # 0.11.0: distinct packages whose version differs between the nodes, counted before the per-host
    # lists are capped (None: fewer than two nodes with a package list, or a report written before)
    packages_differing_total: Optional[int] = None
    # 0.13.0: warning_events above is aggregated per (namespace, kind, reason, object) with an "events"
    # count of the events merged, and capped to the WARNING_EVENTS_KEPT most recent entries (report.json
    # stayed unbounded before: a cold-boot bundle gave 2.7 MB of events). total: Warning events read;
    # dropped: aggregated entries left out by the cap. None when the events were not read.
    warning_events_total: Optional[int] = None
    warning_events_dropped: Optional[int] = None
    # 0.13.0 kinds (snapshot.SLIM_KINDS, and LonghornVolume) read, even when empty, and their number of objects. The slim
    # objects themselves are held for the rules during an audit (kind_items) and are not serialised:
    # report.json keeps only these counts.
    kinds_count: Dict[str, int] = field(default_factory=dict)
    # 0.13.0: the certificate of the ssl-certificates Harvester setting (the UI and API endpoint):
    # {"set": bool, "readable": bool, "not_after": ISO UTC or ""}; None when the settings were not read.
    # Only the expiry is kept, never the certificate or its key.
    ssl_certificate: Optional[dict] = None
    # 0.13.0: the known issues table used ({"source": built-in | file, "file", "version", "schema", "entries",
    # "skipped"}); None in a report written before, or when it could not be loaded
    known_issues: Optional[dict] = None
    # 0.13.0: the Harvester upgrades (upgrade_summary): {"count": n, "latest": None | {...}}; None when the
    # upgrades were not read
    upgrade: Optional[dict] = None
    # 0.13.0 lot C: virt-launcher pods whose VMI no longer exists (VMI-STATE-DESYNC), None when not read
    orphan_launcher_pods: Optional[List[dict]] = None
    # 0.14.0: the VM annotation and label keys chosen for the audit ("annotation:KEY" / "label:KEY", in order)
    vm_metadata_keys: List[str] = field(default_factory=list)
    # 0.14.0: the support bundle holds no Kubernetes object (no yamls/): host checks only, every rule that
    # needs cluster resources is na; the distinct lines of bundleGenerationError.log (first ones) and their
    # number, None for a live read or a report written before 0.14.0
    bundle_incomplete: bool = False
    bundle_generation_errors: Optional[List[str]] = None
    bundle_generation_errors_total: Optional[int] = None

    # --- 0.13.0 accessors for the rules ---------------------------------------------------------
    # Every 0.13.0 kind is a list of slim dicts in the Kubernetes shape (metadata / spec / status,
    # only the keys of snapshot.slim_<kind>). A rule must treat None (kind not read: API absent,
    # Forbidden, or a report read back from JSON) as "not evaluable", never as "no object".

    def setting(self, source: str, name: str) -> Optional[str]:
        """The value of a Harvester ("harvester") or Longhorn ("longhorn") setting for the rules:
        its value, else its default, "" when absent from a list that was read; None when that list
        was not read. Credential-bearing settings (SENSITIVE_SETTINGS) read as "<set>" or "" only.
        Not serialised."""
        values = self.__dict__.get("_settings", {}).get(source)
        return None if values is None else values.get(name, "")

    def set_settings(self, source: str, values: Dict[str, str]) -> None:
        """Record the setting values of a source as read (tests and the model)."""
        self.__dict__.setdefault("_settings", {})[source] = {
            k: sanitize_setting(source, k, v) for k, v in values.items()}

    def set_kind(self, kind: str, items: List[dict]) -> None:
        """Record the slim objects of a kind as read (tests and the model)."""
        self.__dict__.setdefault("_kinds", {})[kind] = list(items)
        self.kinds_count[kind] = len(items)

    def kind_items(self, kind: str) -> Optional[List[dict]]:
        """The slim objects of a 0.13.0 kind, [] when read with none, None when not read."""
        return self.__dict__.get("_kinds", {}).get(kind)

    def setting_status(self, source: str, name: str) -> Optional[dict]:
        """The status of a Harvester ("harvester") or Longhorn ("longhorn") setting for the rules:
        {"applied": True | False | None (Longhorn status.applied), "conditions": [{"type", "status",
        "reason", "message", "time"}]} (Harvester status.conditions); {} when the setting is absent from a
        list that was read; None when that list was not read. Not serialised (0.13.0, lot B)."""
        values = self.__dict__.get("_setting_status", {}).get(source)
        return None if values is None else values.get(name, {})

    def set_setting_status(self, source: str, values: Dict[str, dict]) -> None:
        """Record the setting statuses of a source as read (tests and the model)."""
        self.__dict__.setdefault("_setting_status", {})[source] = dict(values)

    def kind_collected(self, kind: str) -> bool:
        return kind in self.__dict__.get("_kinds", {})

    def all_warning_events(self) -> Optional[List[dict]]:
        """The Warning events the rules read: every event as collected (one dict per event, not
        aggregated, not capped) during an audit; the aggregated list for a report read back from JSON."""
        raw = getattr(self, "_raw_warning_events", None)
        return raw if raw is not None else self.warning_events


UPGRADE_FINAL_STATES = ("Succeeded", "Failed")


def upgrade_summary(items: List[dict]) -> dict:
    """The Upgrade tab header from the slim HarvesterUpgrade objects: the upgrade labelled
    harvesterhci.io/latestUpgrade, else the newest one, with its version, previous version, state,
    whether it is still in progress, and its node states counted ({state: nodes})."""
    if not items:
        return {"count": 0, "latest": None}
    labelled = [u for u in items if (u["metadata"].get("labels") or {}).get("harvesterhci.io/latestUpgrade") == "true"]
    u = labelled[0] if labelled else max(items, key=lambda x: x["metadata"].get("creationTimestamp") or "")
    state = (u["metadata"].get("labels") or {}).get("harvesterhci.io/upgradeState", "")
    completed = next((c.get("status") for c in u["status"].get("conditions") or [] if c.get("type") == "Completed"), "")
    nodes: Dict[str, int] = {}
    for n in (u["status"].get("nodeStatuses") or {}).values():
        nodes[n.get("state") or "unknown"] = nodes.get(n.get("state") or "unknown", 0) + 1
    return {"count": len(items), "latest": {
        "name": u["metadata"].get("name", ""), "version": u["spec"].get("version", ""),
        "previous_version": u["status"].get("previousVersion", ""), "state": state,
        "in_progress": state not in UPGRADE_FINAL_STATES and completed not in ("True", "False"),
        "created": u["metadata"].get("creationTimestamp", ""), "nodes": dict(sorted(nodes.items()))}}


WARNING_EVENTS_KEPT = 1000


def aggregate_events(events: List[dict], cap: int = WARNING_EVENTS_KEPT) -> Tuple[List[dict], int]:
    """Warning events merged per (namespace, kind, reason, object): counts summed, first and last
    times widened, message and component of the most recent; the cap most recent entries kept.
    Returns (entries, number of entries dropped)."""
    merged: Dict[Tuple[str, str, str, str], dict] = {}
    for ev in events:
        key = (ev.get("namespace", ""), ev.get("kind", ""), ev.get("reason", ""), ev.get("name", ""))
        cur = merged.get(key)
        if cur is None:
            merged[key] = dict(ev, events=1)
            continue
        cur["events"] += 1
        cur["count"] = cur.get("count", 1) + ev.get("count", 1)
        firsts = [t for t in (cur.get("first"), ev.get("first")) if t]
        cur["first"] = min(firsts) if firsts else ""
        if (ev.get("last") or "") > (cur.get("last") or ""):
            cur["last"], cur["message"], cur["component"] = ev.get("last", ""), ev.get("message", ""), ev.get(
                "component", "")
    out = sorted(merged.values(), key=lambda x: (x.get("last") or "", x.get("count", 1)), reverse=True)
    return out[:cap], max(0, len(out) - cap)


def _os_family(vm: dict, vmi: dict) -> Tuple[str, str]:
    info = (vmi.get("status") or {}).get("guestOSInfo") or {}
    label = ((vm.get("metadata") or {}).get("labels") or {}).get("harvesterhci.io/os", "")
    pretty = info.get("prettyName") or ""
    os_id = info.get("id") or ""
    if os_id == "mswindows" or label == "windows":
        return "windows", pretty
    if os_id or label:
        return "linux", pretty
    return "unknown", pretty


def _reserved_memory_gib(meta: dict, dom: dict, lim: dict) -> Optional[float]:
    """The Harvester mutator sets guest = limits.memory - reserved (annotation, else 100Mi), so the
    difference is what is applied; the annotation alone is the fallback when guest memory is absent."""
    guest = (dom.get("memory") or {}).get("guest")
    if guest and "memory" in lim:
        return parse_quantity_gib(lim["memory"]) - parse_quantity_gib(guest)
    ann = (meta.get("annotations") or {}).get("harvesterhci.io/reservedMemory")
    return parse_quantity_gib(ann) if ann else None


def _classify_dc(r: "VMRecord", config: dict) -> None:
    """A DC candidate is a name match that is not known to be Linux; a confirmed DC also needs Windows."""
    name_matches = any(re.search(p, r.name, re.I) for p in config["dc_name_patterns"])
    r.dc_candidate = name_matches and r.os_family != "linux"
    r.is_dc = name_matches and r.os_family == "windows"


def _vm_record(vm: dict, vmi: Optional[dict], config: dict) -> VMRecord:
    meta = vm.get("metadata") or {}
    tmpl = ((vm.get("spec") or {}).get("template") or {}).get("spec") or {}
    dom = tmpl.get("domain") or {}
    cpu = dom.get("cpu") or {}
    dev = dom.get("devices") or {}
    res = dom.get("resources") or {}
    vmi = vmi or {}
    status = vmi.get("status") or {}
    r = VMRecord(namespace=meta.get("namespace", ""), name=meta.get("name", ""))
    r.os_family, r.os_name = _os_family(vm, vmi)
    info = status.get("guestOSInfo") or {}
    r.os_version_id, r.os_kernel_release = str(info.get("versionId") or ""), str(info.get("kernelRelease") or "")
    r.running = status.get("phase") == "Running"
    r.node = status.get("nodeName", "")
    r.sockets, r.cores, r.threads = (int(cpu.get(k) or 1) for k in ("sockets", "cores", "threads"))
    r.vcpu = r.sockets * r.cores * r.threads
    lim, req = res.get("limits") or {}, res.get("requests") or {}
    mem = (dom.get("memory") or {}).get("guest") or req.get("memory") or lim.get("memory")
    r.memory_gib = parse_quantity_gib(mem) if mem else 0.0
    r.cpu_model = cpu.get("model", "")
    r.cpu_features = [{"name": f.get("name", ""), "policy": f.get("policy") or "require"}
                      for f in cpu.get("features") or []]
    grace = tmpl.get("terminationGracePeriodSeconds")
    r.termination_grace_seconds = int(grace) if grace is not None else None
    vmi_grace = (vmi.get("spec") or {}).get("terminationGracePeriodSeconds")
    r.vmi_termination_grace_seconds = int(vmi_grace) if vmi_grace is not None else None
    r.reserved_memory_gib = _reserved_memory_gib(meta, dom, lim)
    r.panic_devices = [p.get("model", "") for p in dev.get("panicDevices") or []]
    r.dedicated_cpu = bool(cpu.get("dedicatedCpuPlacement"))
    r.numa = "numa" in cpu
    r.io_threads_policy = dom.get("ioThreadsPolicy", "")
    hyperv_cfg = (dom.get("features") or {}).get("hyperv") or {}
    r.hyperv = {k for k, v in hyperv_cfg.items() if not (isinstance(v, dict) and v.get("enabled") is False)}
    clock = dom.get("clock") or {}
    r.timers = clock.get("timer") or {}
    r.clock_timezone = str(clock.get("timezone") or "")
    nets = {n.get("name"): (n.get("multus") or {}).get("networkName", "pod" if "pod" in n else "")
            for n in tmpl.get("networks") or []}
    for i in dev.get("interfaces") or []:
        r.nics.append({"name": i.get("name"), "model": i.get("model", "virtio"),
                       "network": nets.get(i.get("name"), ""), "mac": i.get("macAddress", "")})
    r.multiqueue = bool(dev.get("networkInterfaceMultiqueue"))
    volumes = {v.get("name"): v for v in tmpl.get("volumes") or []}
    for d in dev.get("disks") or []:
        kind = next((k for k in ("disk", "cdrom", "lun") if k in d), "disk")
        vol = volumes.get(d.get("name")) or {}
        source = next((k for k in vol if k != "name"), "")
        claim = ((vol.get("persistentVolumeClaim") or {}).get("claimName")
                 or (vol.get("dataVolume") or {}).get("name") or "")
        r.disks.append({"name": d.get("name"), "kind": kind, "bus": (d.get(kind) or {}).get("bus", "virtio"),
                        "cache": d.get("cache", ""), "error_policy": d.get("errorPolicy", ""),
                        "boot_order": d.get("bootOrder"), "source": source, "claim": claim,
                        "storage_class": None, "provisioner": None, "volume_mode": None,
                        "replicas": None, "robustness": None})
    r.cpu_limit = parse_cpu(lim["cpu"]) if "cpu" in lim else None
    r.cpu_request = parse_cpu(req["cpu"]) if "cpu" in req else None
    r.cpu_limit_milli, r.cpu_request_milli = parse_cpu_milli(lim.get("cpu")), parse_cpu_milli(req.get("cpu"))
    r.memory_limit_bytes, r.memory_request_bytes = parse_quantity_bytes(lim.get("memory")), parse_quantity_bytes(
        req.get("memory"))
    r.memory_guest_bytes = parse_quantity_bytes((dom.get("memory") or {}).get("guest"))
    r.memory_hotplug = str((meta.get("annotations") or {}).get("harvesterhci.io/enableCPUAndMemoryHotplug")
                           or "").lower() == "true"
    r.host_devices = [str(d.get("deviceName") or d.get("name") or "") for d in
                      list(dev.get("hostDevices") or []) + list(dev.get("gpus") or [])]
    r.qos_class = status.get("qosClass", "")
    r.machine_type = (dom.get("machine") or {}).get("type", "")
    r.firmware = "efi" if "efi" in ((dom.get("firmware") or {}).get("bootloader") or {}) else "bios"
    r.eviction_strategy = tmpl.get("evictionStrategy", "")
    if r.running:
        r.agent_connected = any(c.get("type") == "AgentConnected" and c.get("status") == "True"
                                for c in status.get("conditions") or [])
    r.vmware_origin = any(n["mac"].lower().startswith(VMWARE_OUI) for n in r.nics)
    r.anti_affinity = bool(((tmpl.get("affinity") or {}).get("podAntiAffinity")))
    _runtime_fields(r, vm, vmi, tmpl, dom, dev)
    return r


def _gib_or_none(q) -> Optional[float]:
    return parse_quantity_gib(q) if q not in (None, "") else None


def _condition(conditions, ctype) -> Optional[dict]:
    return next((c for c in conditions or [] if c.get("type") == ctype), None)


def _runtime_fields(r: VMRecord, vm: dict, vmi: dict, tmpl: dict, dom: dict, dev: dict) -> None:
    spec, vm_status = vm.get("spec") or {}, vm.get("status") or {}
    status = vmi.get("status") or {}
    conditions = status.get("conditions") or []
    r.printable_status = str(vm_status.get("printableStatus") or "")
    restart = _condition(vm_status.get("conditions"), "RestartRequired")
    r.restart_required = bool(restart and restart.get("status") == "True")
    r.run_strategy = str(spec.get("runStrategy") or "")
    r.running_field = spec["running"] if isinstance(spec.get("running"), bool) else None
    paused = _condition(conditions, "Paused")
    if paused and paused.get("status") == "True":
        r.paused_reason = str(paused.get("reason") or "Paused")
    if r.running:
        lm = _condition(conditions, "LiveMigratable")
        if lm is not None:
            r.live_migratable = lm.get("status") == "True"
            if not r.live_migratable:
                r.not_migratable_reason = ": ".join(x for x in (lm.get("reason"), lm.get("message")) if x)
        r.outdated_launcher = "kubevirt.io/outdatedLauncherImage" in ((vmi.get("metadata") or {}).get("labels") or {})
        r.launcher_image = str(status.get("launcherContainerImageVersion") or "")
    hot = _condition(conditions, "HotMemoryChange")
    r.hot_memory_change = bool(hot and hot.get("status") == "True")
    mig = status.get("migrationState") or {}
    vmi_meta = vmi.get("metadata") or {}
    r.vmi_uid = str(vmi_meta.get("uid") or "")
    r.vmi_deletion_timestamp = str(vmi_meta.get("deletionTimestamp") or "")
    r.vmi_finalizers = [str(f) for f in vmi_meta.get("finalizers") or []]
    conf = mig.get("migrationConfiguration")
    if isinstance(conf, dict):
        r.migration_config = {k: conf[k] for k in ("allowAutoConverge", "allowPostCopy", "bandwidthPerMigration",
                                                   "completionTimeoutPerGiB") if k in conf}
    if mig.get("failed"):
        r.last_migration_failure = str(mig.get("failureReason") or "failed")
        r.last_migration_failure_time = str(mig.get("endTimestamp") or mig.get("startTimestamp") or "")
    vmi_mem = (((vmi.get("spec") or {}).get("domain") or {}).get("memory") or {})
    r.memory_max_guest_gib = _gib_or_none(vmi_mem.get("maxGuest") or (dom.get("memory") or {}).get("maxGuest"))
    mem = status.get("memory") or {}
    r.memory_at_boot_gib = _gib_or_none(mem.get("guestAtBoot"))
    r.memory_current_gib = _gib_or_none(mem.get("guestCurrent"))
    r.memory_requested_gib = _gib_or_none(mem.get("guestRequested"))
    tpm = dev.get("tpm")
    if isinstance(tpm, dict) and tpm.get("enabled") is not False:
        r.tpm = "persistent" if tpm.get("persistent") else "ephemeral"
    efi = ((dom.get("firmware") or {}).get("bootloader") or {}).get("efi")
    r.secure_boot = isinstance(efi, dict) and efi.get("secureBoot", True) is not False
    r.efi_persistent = isinstance(efi, dict) and efi.get("persistent") is True
    r.inputs = [{"type": i.get("type", ""), "bus": i.get("bus", "")} for i in dev.get("inputs") or []]


def _node(n: dict) -> dict:
    meta, spec, status = n.get("metadata") or {}, n.get("spec") or {}, n.get("status") or {}
    cap, alloc = status.get("capacity") or {}, status.get("allocatable") or {}
    info = status.get("nodeInfo") or {}
    ready = _condition(status.get("conditions"), "Ready")
    return {"name": meta["name"], "cpu": parse_cpu(cap.get("cpu", 0)),
            "memory_gib": parse_quantity_gib(cap.get("memory", "0")),
            "alloc_cpu": parse_cpu(alloc["cpu"]) if "cpu" in alloc else None,
            "alloc_memory_gib": parse_quantity_gib(alloc["memory"]) if "memory" in alloc else None,
            "labels": {str(k): str(v) for k, v in (meta.get("labels") or {}).items()},
            "ready": None if ready is None else ready.get("status") == "True",
            "unschedulable": bool(spec.get("unschedulable")),
            "maintenance": str((meta.get("annotations") or {}).get("harvesterhci.io/maintain-status") or ""),
            "kernel": str(info.get("kernelVersion") or ""), "os_image": str(info.get("osImage") or ""),
            # 0.8.0
            "kubelet": str(info.get("kubeletVersion") or ""),
            "container_runtime": str(info.get("containerRuntimeVersion") or ""),
            "addresses": [str(a.get("address")) for a in status.get("addresses") or []
                          if a.get("type") == "InternalIP" and a.get("address")],
            "taints": [str(t.get("key") or "") for t in spec.get("taints") or []]}


def _json_or_none(value):
    try:
        return json.loads(value) if value else None
    except ValueError:
        return None


def _backup_target_set(value: str) -> bool:
    conf = _json_or_none(value)
    if isinstance(conf, dict):
        return bool(str(conf.get("endpoint") or "").strip())
    return bool(str(value or "").strip())


# settings whose value may carry a credential, a key or a private address: the rules see only
# whether they are set ("<set>" or "")
SENSITIVE_SETTINGS = {
    "harvester": ("backup-target", "http-proxy", "ssl-certificates", "additional-ca", "containerd-registry",
                  "cluster-registration-url", "ssl-parameters"),
    "longhorn": ("backup-target", "backup-target-credential-secret"),
}
SETTING_VALUE_MAX = 256
SET = "<set>"


def sanitize_setting(source: str, name: str, value) -> str:
    """A setting value as the rules may see it (see SENSITIVE_SETTINGS); http-proxy is set when its
    httpProxy or httpsProxy is (a noProxy list alone proxies nothing)."""
    text = "" if value is None else str(value)
    if name not in SENSITIVE_SETTINGS.get(source, ()):
        return text[:SETTING_VALUE_MAX]
    if source == "harvester" and name == "http-proxy":
        conf = _json_or_none(text)
        if isinstance(conf, dict):
            return SET if any(str(conf.get(k) or "").strip() for k in ("httpProxy", "httpsProxy")) else ""
    if source == "harvester" and name == "backup-target":
        return SET if _backup_target_set(text) else ""
    conf = _json_or_none(text)
    if isinstance(conf, dict):
        return SET if any(str(v or "").strip() for v in conf.values()) else ""
    return SET if text.strip() else ""


def ssl_certificate_expiry(value: str) -> dict:
    """{"set", "readable", "not_after"} of the ssl-certificates setting value (JSON with
    publicCertificate, ca and privateKey): only publicCertificate is read, and only its expiry kept."""
    from harvester_reports.der import not_after
    conf = _json_or_none(value)
    cert = str(conf.get("publicCertificate") or "") if isinstance(conf, dict) else ""
    if not cert.strip():
        return {"set": False, "readable": False, "not_after": ""}
    when = not_after(cert)
    return {"set": True, "readable": when is not None,
            "not_after": when.strftime("%Y-%m-%dT%H:%M:%SZ") if when else ""}


def _int_or(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _cluster(snap: Snapshot) -> ClusterFacts:
    c = ClusterFacts(errors=list(snap.errors), vmi_read="VirtualMachineInstance" in snap.objects,
                      settings_read="Setting" in snap.objects)
    c.collected = sorted(snap.collected | set(snap.objects))
    c.collected_at = snap.collected_at
    c.bundle_incomplete = bool(getattr(snap, "bundle_incomplete", False))
    c.bundle_generation_errors = getattr(snap, "generation_errors", None)
    c.bundle_generation_errors_total = getattr(snap, "generation_errors_total", None)
    for n in snap.objects.get("Node", []):
        c.nodes.append(_node(n))
    for nad in snap.objects.get("NetworkAttachmentDefinition", []):
        conf = _json_or_none((nad.get("spec") or {}).get("config") or "{}")
        conf = conf if isinstance(conf, dict) else {}
        labels = nad["metadata"].get("labels") or {}
        c.nads.append({"namespace": nad["metadata"].get("namespace", ""), "name": nad["metadata"]["name"],
                       "type": conf.get("type", ""), "disable_container_interface": conf.get("disableContainerInterface"),
                       "mtu": _int_or(conf.get("mtu"), None),
                       "cluster_network": str(labels.get("network.harvesterhci.io/clusternetwork") or "")})
    for kv in snap.objects.get("KubeVirt", []):
        conf = (kv.get("spec") or {}).get("configuration") or {}
        mig = conf.get("migrations") or {}
        c.migration_bandwidth = str(mig["bandwidthPerMigration"]) if "bandwidthPerMigration" in mig else ""
        c.default_cpu_model = conf.get("cpuModel") or ""
        c.default_eviction_strategy = str(conf.get("evictionStrategy") or "")
    for vc in snap.objects.get("VlanConfig", []):
        spec = vc.get("spec") or {}
        mtu = (((spec.get("uplink") or {}).get("linkAttributes") or {}).get("mtu"))
        c.vlanconfigs.append({"name": vc["metadata"]["name"], "cluster_network": str(spec.get("clusterNetwork") or ""),
                              "mtu": _int_or(mtu, DEFAULT_MTU) or DEFAULT_MTU,
                              "nics": [str(n) for n in (spec.get("uplink") or {}).get("nics") or []],
                              "node_selector": {str(k): str(v) for k, v in (spec.get("nodeSelector") or {}).items()}})
    for vs in snap.objects.get("VlanStatus", []):
        st = vs.get("status") or {}
        ready = _condition(st.get("conditions"), "ready")
        c.vlan_status.append({"node": str(st.get("node") or ""), "cluster_network": str(st.get("clusterNetwork") or ""),
                              "vlan_config": str(st.get("vlanConfig") or ""),
                              "ready": None if ready is None else ready.get("status") == "True"})
    c.cluster_networks = sorted(cn["metadata"]["name"] for cn in snap.objects.get("ClusterNetwork", []))
    if "Setting" in snap.objects:
        c.set_settings("harvester", {str(x["metadata"]["name"]): x.get("value") or x.get("default") or ""
                                     for x in snap.objects.get("Setting", [])})
    if "LonghornSetting" in snap.objects:
        c.set_settings("longhorn", {str(x["metadata"]["name"]): "" if x.get("value") is None else x.get("value")
                                    for x in snap.objects.get("LonghornSetting", [])})
    for kind in SLIM_KINDS:
        if kind in snap.collected or kind in snap.objects:
            c.set_kind(kind, snap.objects.get(kind, []))
    # 0.14.0 (LONGHORN-HOTPLUG-ORPHAN): the running virt-launcher pods (already slim) and the claim names
    if "LauncherPod" in snap.collected:
        c.set_kind("LauncherPod", snap.objects.get("LauncherPod", []))
    if "PersistentVolumeClaim" in snap.collected:
        c.set_kind("PersistentVolumeClaim", [
            {"metadata": {"namespace": str((x.get("metadata") or {}).get("namespace") or ""),
                          "name": str((x.get("metadata") or {}).get("name") or "")}}
            for x in snap.objects.get("PersistentVolumeClaim", []) if isinstance(x, dict)])
    if c.kind_collected("HarvesterUpgrade"):
        c.upgrade = upgrade_summary(c.kind_items("HarvesterUpgrade"))
    if "LonghornVolume" in snap.collected:  # count_above volumes of the known issues
        c.kinds_count["LonghornVolume"] = len(snap.objects.get("LonghornVolume", []))
        # lot B rules (migration and robustness fields): slim volumes, held like the 0.13.0 kinds
        c.set_kind("LonghornVolume", [slim_longhorn_volume(v) for v in snap.objects.get("LonghornVolume", [])
                                      if isinstance(v, dict)])
    for source, kind in (("harvester", "Setting"), ("longhorn", "LonghornSetting")):
        if kind in snap.objects:
            c.set_setting_status(source, {str((x.get("metadata") or {}).get("name")): setting_status_of(x)
                                          for x in snap.objects.get(kind, []) if isinstance(x, dict)})
    if "Event" in snap.collected:
        raw = [_event(e) for e in snap.objects.get("Event", [])]
        raw.sort(key=lambda x: (x["last"], x["count"]), reverse=True)
        c._raw_warning_events = raw  # not a dataclass field: never serialised, see all_warning_events
        c.warning_events, c.warning_events_dropped = aggregate_events(raw)
        c.warning_events_total = len(raw)
        c.event_namespaces = None if snap.event_namespaces is None else sorted(snap.event_namespaces)
    if "PodDisruptionBudget" in snap.collected:
        c.pdbs = [_pdb(p) for p in snap.objects.get("PodDisruptionBudget", [])]
        c.pdb_namespaces = None if snap.pdb_namespaces is None else sorted(snap.pdb_namespaces)
    for s in snap.objects.get("LonghornSetting", []):
        if s["metadata"]["name"] in LONGHORN_SETTINGS_KEPT:
            c.longhorn_settings[s["metadata"]["name"]] = str(s.get("value") if s.get("value") is not None else "")
    if c.settings_read:
        c.ssl_certificate = {"set": False, "readable": False, "not_after": ""}
        c.migration_network = ""
        c.backup_target_set = False
    for s in snap.objects.get("Setting", []):
        name, value = s["metadata"]["name"], s.get("value") or s.get("default") or ""
        if name in SETTINGS_KEPT:
            c.harvester_settings[name] = str(value)
        if name == "backup-target":
            c.backup_target_set = _backup_target_set(value)
        if name == "overcommit-config" and value:
            try:
                c.overcommit = json.loads(value)
            except ValueError:
                pass
        if name == "server-version":
            c.version = value
        if name == "ssl-certificates":
            c.ssl_certificate = ssl_certificate_expiry(s.get("value") or "")
        if name == "vm-migration-network":
            c.migration_network = value
        if name == "default-vm-termination-grace-period-seconds" and str(value).strip().isdigit():
            c.default_grace_seconds = int(value)
        if name == "additional-guest-memory-overhead-ratio" and value:
            try:
                c.additional_guest_memory_overhead_ratio = float(value)
            except ValueError:
                pass  # unreadable: left at None, the per-VM reserved-memory logic applies
    return c


def _blank(value) -> str:
    """A string field of a bundle object: "" for None and for the "null" text some bundles write."""
    text = "" if value is None else str(value)
    return "" if text == "null" else text


def slim_longhorn_volume(v: dict) -> dict:
    """volumes.longhorn.io for the lot B rules: name, migration request and state, access mode,
    robustness and node, in the Kubernetes shape of the 0.13.0 kinds; 0.15.0: the engine image wanted and
    current (an engine upgrade not finished while they differ)."""
    meta, spec, st = v.get("metadata") or {}, v.get("spec") or {}, v.get("status") or {}
    return {"metadata": {"name": _blank(meta.get("name")), "namespace": _blank(meta.get("namespace"))},
            "spec": {"migrationNodeID": _blank(spec.get("migrationNodeID")),
                     "accessMode": _blank(spec.get("accessMode")), "migratable": spec.get("migratable") is True,
                     "image": _blank(spec.get("image"))},
            "status": {k: _blank(st.get(k)) for k in ("currentMigrationNodeID", "currentNodeID", "state",
                                                      "robustness", "currentImage")}}


def setting_status_of(s: dict) -> dict:
    """The status of one setting object: Longhorn status.applied, Harvester status.conditions."""
    st = s.get("status") if isinstance(s.get("status"), dict) else {}
    applied = st.get("applied")
    conds = []
    for cond in st.get("conditions") or []:
        if isinstance(cond, dict):
            conds.append({"type": _blank(cond.get("type")), "status": _blank(cond.get("status")),
                          "reason": _blank(cond.get("reason")), "message": _blank(cond.get("message"))[:300],
                          "time": _blank(cond.get("lastUpdateTime") or cond.get("lastTransitionTime"))})
    return {"applied": applied if isinstance(applied, bool) else None, "conditions": conds[:20]}


def _event(e: dict) -> dict:
    inv = e.get("involvedObject") or {}
    return {"namespace": str((e.get("metadata") or {}).get("namespace") or inv.get("namespace") or ""),
            "reason": str(e.get("reason") or ""), "kind": str(inv.get("kind") or ""), "name": str(inv.get("name") or ""),
            "count": _int_or(e.get("count"), 1) or 1, "first": str(e.get("firstTimestamp") or ""),
            "last": str(e.get("lastTimestamp") or ""), "message": str(e.get("message") or ""),
            "component": str((e.get("source") or {}).get("component") or "")}


def _pdb(p: dict) -> dict:
    meta, spec, status = p.get("metadata") or {}, p.get("spec") or {}, p.get("status") or {}
    sel = spec.get("selector") or {}
    return {"namespace": str(meta.get("namespace") or ""), "name": str(meta.get("name") or ""),
            "owners": [str(o.get("kind") or "") for o in meta.get("ownerReferences") or []],
            "selector": {str(k): str(v) for k, v in (sel.get("matchLabels") or {}).items()},
            "min_available": None if spec.get("minAvailable") is None else str(spec["minAvailable"]),
            "max_unavailable": None if spec.get("maxUnavailable") is None else str(spec["maxUnavailable"]),
            "disruptions_allowed": _int_or(status.get("disruptionsAllowed"), None),
            "expected_pods": _int_or(status.get("expectedPods"), None),
            "current_healthy": _int_or(status.get("currentHealthy"), None),
            "desired_healthy": _int_or(status.get("desiredHealthy"), None)}


OVMF_DIR = "/usr/share/OVMF"  # 0.15.0: the firmware directory of the virt-launcher image
LAUNCHER_POD_RE = re.compile(r"^virt-launcher-(.+)-[a-z0-9]{5}$")
MAX_EVENTS_PER_TARGET = 20


def _attach_events(vms, facts: ClusterFacts) -> None:
    """Warning events onto their VM (VirtualMachine, VirtualMachineInstance, virt-launcher pod,
    PersistentVolumeClaim or DataVolume of one of its disks) and their host (Node). A VM whose
    namespace's events were not read keeps None."""
    events = facts.all_warning_events()
    if events is None:
        return
    read = None if facts.event_namespaces is None else set(facts.event_namespaces)
    by_key = {vm.key: vm for vm in vms}
    claims = {}
    for vm in vms:
        if read is None or vm.namespace in read:
            vm.warning_events = []
        for d in vm.disks:
            if d.get("claim"):
                claims[(vm.namespace, d["claim"])] = vm
    hosts = {h.name: h for h in facts.hosts}
    short = {}
    for h in facts.hosts:
        short.setdefault(h.name.split(".", 1)[0], []).append(h)
        if (h.sources.get("api") or {}).get("status") == "ok" and (read is None or "default" in read):
            h.warning_events = []  # Node events are written in the default namespace
            h.data_sources["warning_events"] = ["api", facts.collected_at or ""]
    for ev in events:
        kind, ns, name = ev["kind"], ev["namespace"], ev["name"]
        target = None
        if kind in ("VirtualMachine", "VirtualMachineInstance"):
            target = by_key.get((ns, name))
        elif kind == "Pod":
            m = LAUNCHER_POD_RE.match(name)
            target = by_key.get((ns, m.group(1))) if m else None
        elif kind in ("PersistentVolumeClaim", "DataVolume"):
            target = claims.get((ns, name))
        elif kind == "Node":
            target = hosts.get(name)
            if target is None:
                same = short.get(name.split(".", 1)[0]) or []
                target = same[0] if len(same) == 1 else None
            if target is not None and target.warning_events is None:
                target.warning_events = []
        if target is not None and target.warning_events is not None \
                and len(target.warning_events) < MAX_EVENTS_PER_TARGET:
            target.warning_events.append(ev)


def _ns_name(o: dict) -> Tuple[str, str]:
    meta = o.get("metadata") or {}
    return (meta.get("namespace", ""), meta.get("name", ""))


def _resolve_storage(vms, snap: Snapshot) -> None:
    if "PersistentVolumeClaim" not in snap.collected:
        return
    pvcs = {_ns_name(p): p for p in snap.objects.get("PersistentVolumeClaim", [])}
    classes = {sc["metadata"]["name"]: sc for sc in snap.objects.get("StorageClass", [])}
    lh = {v["metadata"]["name"]: v for v in snap.objects.get("LonghornVolume", [])}
    for r in vms:
        for d in r.disks:
            pvc = pvcs.get((r.namespace, d["claim"])) if d["claim"] else None
            if pvc is None:
                continue
            spec = pvc.get("spec") or {}
            sc = classes.get(spec.get("storageClassName") or "") or {}
            d["storage_class"] = spec.get("storageClassName") or ""
            d["volume_mode"] = spec.get("volumeMode") or "Filesystem"
            d["provisioner"] = sc.get("provisioner") if sc else None
            vol = lh.get(spec.get("volumeName") or "")
            if vol is not None:
                d["replicas"] = _int_or((vol.get("spec") or {}).get("numberOfReplicas"), None)
                d["robustness"] = str((vol.get("status") or {}).get("robustness") or "")
            elif d["provisioner"] == LONGHORN_DRIVER:
                d["replicas"] = _int_or((sc.get("parameters") or {}).get("numberOfReplicas"), None)


# nodeSelector keys that KubeVirt derives from the VM and the node labeller; they are recomputed for
# every migration target pod, unlike a node pin added by one migration request.
GENERATED_SELECTOR = (".node.kubevirt.io/", "node.kubevirt.io/", "kubevirt.io/schedulable", "kubernetes.io/arch",
                      "cpumanager")


def _carried_selector(pod: dict, vmi_selector: dict) -> Dict[str, str]:
    """The nodeSelector the next migration target pod will get: what KubeVirt regenerates (CPU model
    and feature labels, schedulable, arch) plus the VMI's own nodeSelector. A pin found only on the
    current pod (Harvester's "migrate to node" adds the hostname through the migration's
    addedNodeSelector) does not apply to the next migration."""
    selector = (pod.get("spec") or {}).get("nodeSelector") or {}
    return {k: v for k, v in selector.items()
            if k in vmi_selector or any(g in k for g in GENERATED_SELECTOR[:2]) or k in GENERATED_SELECTOR[2:]}


def _attach_runtime_objects(vms, vmis, snap: Snapshot) -> None:
    templates = {_ns_name(vm): (((vm.get("spec") or {}).get("template") or {}).get("spec") or {}).get("nodeSelector") or {}
                 for vm in snap.objects.get("VirtualMachine", [])}
    for key, vmi in vmis.items():
        if (vmi.get("spec") or {}).get("nodeSelector") is not None:
            templates[key] = vmi["spec"]["nodeSelector"] or {}
    failed, incomplete = {}, {}
    for m in snap.objects.get("VirtualMachineInstanceMigration", []):
        status = m.get("status") or {}
        if status.get("phase") == "Failed":
            meta = m.get("metadata") or {}
            key = (meta.get("namespace", ""), (m.get("spec") or {}).get("vmiName", ""))
            failed.setdefault(key, []).append(str(meta.get("creationTimestamp") or ""))
            incomplete.setdefault(key, [])
            if (status.get("migrationState") or {}).get("completed") is not True and not meta.get("deletionTimestamp"):
                incomplete[key].append(str(meta.get("creationTimestamp") or ""))
    pods = {}
    for p in snap.objects.get("LauncherPod", []):
        labels = (p.get("metadata") or {}).get("labels") or {}
        # kubevirt.io/created-by is the VMI uid; vm.kubevirt.io/name is truncated for long VM names
        pods.setdefault(("uid", labels.get("kubevirt.io/created-by", "")), []).append(p)
        pods.setdefault((p["metadata"].get("namespace", ""), labels.get("vm.kubevirt.io/name", "")), []).append(p)
    backups = {}
    for b in snap.objects.get("VirtualMachineBackup", []):
        meta, spec, status = b.get("metadata") or {}, b.get("spec") or {}, b.get("status") or {}
        key = (meta.get("namespace", ""), (spec.get("source") or {}).get("name", ""))
        backups.setdefault(key, []).append({
            "name": meta.get("name", ""), "type": spec.get("type") or "backup",
            "ready": bool(status.get("readyToUse")),
            "created": str(status.get("creationTime") or meta.get("creationTimestamp") or "")})
    for r in vms:
        if "VirtualMachineInstanceMigration" in snap.collected:
            r.failed_migration_timestamps = failed.get(r.key, [])
            r.failed_migrations = len(r.failed_migration_timestamps)
            r.failed_migration_incomplete_timestamps = incomplete.get(r.key, [])
        if "VirtualMachineBackup" in snap.collected:
            r.backups = sorted(backups.get(r.key, []), key=lambda b: (b["created"], b["name"]), reverse=True)
        uid = ((vmis.get(r.key) or {}).get("metadata") or {}).get("uid")
        candidates = (pods.get(("uid", uid)) if uid else None) or pods.get(r.key) or []
        r.launcher_pod_uids = sorted({str((p.get("metadata") or {}).get("uid") or "") for p in candidates} - {""})
        if r.running and candidates:
            pod = next((p for p in candidates if (p.get("spec") or {}).get("nodeName") == r.node), None)
            pod = pod or (candidates[0] if len(candidates) == 1 else None)
            if pod is not None:
                spec = pod.get("spec") or {}
                r.launcher_pod_image = str(spec.get("image") or "")
                r.launcher_ovmf_mount = any(str(m).rstrip("/") == OVMF_DIR or str(m).startswith(OVMF_DIR + "/")
                                            for m in spec.get("mountPaths") or [])
                r.launcher_node_selector = _carried_selector(pod, templates.get(r.key) or {})
                r.launcher_affinity = [
                    [{"key": e.get("key", ""), "operator": e.get("operator", ""), "values": list(e.get("values") or [])}
                     for e in term.get("matchExpressions") or []]
                    + [{"key": e.get("key", ""), "operator": e.get("operator", ""),
                        "values": list(e.get("values") or []), "field": True}
                       for e in term.get("matchFields") or []]
                    for term in spec.get("nodeSelectorTerms") or []]


DRIVERS_FROM_BUNDLE = "bundle mode (no guest agent query)"
DRIVERS_NOT_ENABLED = "collection not enabled (--collect-guest-drivers)"
DRIVERS_NOT_RUNNING = "VM not running"


def _attach_drivers(vms, snap: Snapshot) -> None:
    """Drivers collected through the guest agent, else the reason they are unknown."""
    for r in vms:
        if r.key in snap.drivers:
            r.drivers, r.drivers_reason = list(snap.drivers[r.key]), ""
            if not r.drivers:
                r.drivers_reason = "the guest agent reported no PCI device driver"
        elif snap.source == "bundle":
            r.drivers_reason = DRIVERS_FROM_BUNDLE
        elif not snap.drivers_collection:
            r.drivers_reason = DRIVERS_NOT_ENABLED
        else:
            r.drivers_reason = snap.drivers_reason.get(r.key) or (DRIVERS_NOT_RUNNING if not r.running else "not collected")


def _guest_timezone(tz):
    """Zone name and UTC offset (seconds) from the guestosinfo "timezone" field.

    KubeVirt returns a "<zone>, <offset>" string (e.g. "Romance Standard Time, 3600"); a mapping with
    zone/offset keys is accepted too. Anything unparseable leaves the offset unknown."""
    if isinstance(tz, dict):
        off = tz.get("offset")
        try:
            off = int(off) if off is not None else None
        except (TypeError, ValueError):
            off = None
        return str(tz.get("zone") or ""), off
    if not isinstance(tz, str) or not tz.strip():
        return "", None
    zone, sep, off = tz.rpartition(",")
    if not sep:
        return tz.strip(), None
    try:
        return zone.strip(), int(off.strip())
    except ValueError:
        return tz.strip(), None


def orphan_launcher_pods(vms, vmis, snap: Snapshot) -> Optional[List[dict]]:
    """virt-launcher pods whose VMI (label kubevirt.io/created-by, the VMI uid) does not exist, in the
    namespaces of the VMs; None when pods or VMIs were not read."""
    if "LauncherPod" not in snap.collected or "VirtualMachineInstance" not in snap.collected:
        return None
    namespaces = {vm.namespace for vm in vms}
    uids = {str((v.get("metadata") or {}).get("uid") or "") for v in vmis.values()}
    out = []
    for p in snap.objects.get("LauncherPod", []):
        meta = p.get("metadata") or {}
        owner = str((meta.get("labels") or {}).get("kubevirt.io/created-by") or "")
        if meta.get("namespace") not in namespaces or not owner or owner in uids:
            continue
        out.append({"namespace": str(meta.get("namespace") or ""), "name": str(meta.get("name") or ""),
                    "vm": str((meta.get("labels") or {}).get("vm.kubevirt.io/name") or ""),
                    "node": str((p.get("spec") or {}).get("nodeName") or ""),
                    "phase": str((p.get("status") or {}).get("phase") or ""),
                    "created": str(meta.get("creationTimestamp") or ""),
                    "deleting": str(meta.get("deletionTimestamp") or "")})
    return out


def build_model(snap: Snapshot, config: dict):
    vmis = {(o["metadata"].get("namespace"), o["metadata"]["name"]): o
            for o in snap.objects.get("VirtualMachineInstance", [])}
    vms = []
    for vm in snap.objects.get("VirtualMachine", []):
        meta = vm.get("metadata") or {}
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        try:
            vms.append(_vm_record(vm, vmis.get((ns, name)), config))
        except Exception as exc:  # malformed object: skip it, do not abort the whole report
            snap.errors.append(make_error("vm_parse_failed", "VM %s/%s: %s" % (ns, name, exc),
                                          kind="VirtualMachine", target="%s/%s" % (ns, name)))
    for r in vms:
        g = snap.guest.get(r.key) or {}
        os_ = (g.get("osinfo") or {}).get("os") or {}
        if r.os_family == "unknown" and os_.get("id"):
            r.os_family = "windows" if os_["id"] == "mswindows" else "linux"
        if os_.get("prettyName") and not r.os_name:
            r.os_name = os_["prettyName"]
        if not r.os_version_id:
            r.os_version_id = str(os_.get("versionId") or "")
        if not r.os_kernel_release:
            r.os_kernel_release = str(os_.get("kernelRelease") or "")
        zone, offset = _guest_timezone((g.get("osinfo") or {}).get("timezone"))
        if offset is not None:
            r.guest_timezone_offset_seconds = offset
        if zone:
            r.guest_timezone_zone = zone
        _classify_dc(r, config)
    _resolve_storage(vms, snap)
    _attach_runtime_objects(vms, vmis, snap)
    _attach_drivers(vms, snap)
    vms.sort(key=lambda v: v.key)
    facts = _cluster(snap)
    facts.vmdp_latest = dict(config.get("vmdp_latest") or {})
    facts.orphan_launcher_pods = orphan_launcher_pods(vms, vmis, snap)
    from harvester_reports.hosts import build_hosts
    facts.hosts = build_hosts(snap, vms, facts)
    _attach_events(vms, facts)
    return vms, facts


def attach_vm_metadata(vms, facts: ClusterFacts, snap: Snapshot, keys) -> None:
    """0.14.0: keep, on each VM record, the values of the chosen keys ("annotation:KEY" / "label:KEY") read from
    its VirtualMachine metadata, and record the keys on the cluster. Nothing else of the metadata is kept, and
    each value is cut at VM_METADATA_VALUE_MAX characters."""
    from harvester_reports.config import cut_metadata_value
    facts.vm_metadata_keys = list(keys or [])
    if not facts.vm_metadata_keys:
        return
    meta = {}
    for vm in snap.objects.get("VirtualMachine", []):
        m = vm.get("metadata") or {}
        meta[(m.get("namespace", ""), m.get("name", ""))] = m
    for r in vms:
        m = meta.get(r.key) or {}
        source = {"annotation": m.get("annotations") or {}, "label": m.get("labels") or {}}
        values = {}
        for column in facts.vm_metadata_keys:
            kind, _, key = column.partition(":")
            found = source.get(kind) or {}
            if isinstance(found, dict) and key in found:
                values[column] = cut_metadata_value(found[key])
        r.metadata_values = values
