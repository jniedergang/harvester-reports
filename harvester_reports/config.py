"""Default thresholds, overridable by a YAML file or a dict."""
import copy
import re
import warnings
from typing import Optional

from harvester_reports.errors import ConfigError, read_error_reason

YAML_REQUIRED = "PyYAML is required for --bundle and --config (pip install PyYAML, or the python3-PyYAML package)"

DEFAULTS = {
    "dc_name_patterns": [r"(^|[-_.])dc\d*([-_.]|$)", r"(^|[-_.])ddc\d*([-_.]|$)", r"(^|[-_.])ad\d+([-_.]|$)"],
    "dc_min_vcpu": 4,
    "dc_min_memory_gib": 8,
    "multiqueue_min_vcpu": 4,
    "large_vm_vcpu": 16,
    "large_vm_memory_gib": 128,
    "large_vm_migration_memory_gib": 32,
    "windows_min_grace_seconds": 3600,
    "node_vcpu_ratio_warn": 2.0,
    "node_memory_ratio_warn": 0.9,
    # latest known SUSE VMDP driver versions (name substring -> version); each driver has its own
    # version number. Bus/Balloon, SCSI and Serial: VMDP 2.5.5.3, read from its guest agent reply.
    "vmdp_latest": {"SUSE Network Driver": "2.6.1.51", "SUSE Block Driver": "2.6.0.24",
                    "SUSE Bus/Balloon Driver": "2.6.0.14", "SUSE SCSI Driver": "1.0.1.18",
                    "SUSE Serial Driver": "1.0.1.14"},
    # virt-launcher images known to ship no /usr/share/zoneinfo, so spec.domain.clock.timezone
    # silently falls back to UTC (WIN-CLOCK-UTC); matched by registry/repository prefix against
    # the VMI status launcherContainerImageVersion. Measured on Harvester 1.9.1 (KubeVirt 1.8.4).
    "launcher_images_without_tzdata": ["registry.suse.com/suse/sles/16.0/virt-launcher:"],
    # 0.15.0: virt-launcher images whose UEFI firmware (OVMF, without Secure Boot) is the 2 MiB build: a VM started
    # on one cannot live-migrate to the 4 MiB firmware of a Harvester 1.9 launcher (VM-UEFI-FLASH-SIZE), and its
    # persistent NVRAM stops the 4 MiB firmware (VM-EFI-PERSISTENT-NVRAM). Default: the SLE 15 SP7 images
    # (Harvester 1.7.x and 1.8.x, same 2 MiB OVMF); the 1.9 image is 16.0.
    "launcher_images_uefi_2mb": ["registry.suse.com/suse/sles/15.7/virt-launcher:"],
    "backup_max_age_days": 7,
    "migration_failure_max_age_days": 7,
    "snapshot_max_age_days": 30,
    "snapshot_max_count": 10,
    "longhorn_min_available_percentage": 10,
    "metrics_throttle_warn": 0.05,
    "metrics_vcpu_delay_warn": 0.1,
    "metrics_rx_drops_warn": 1000,
    # 0.8.0 host analysis. CPU overcommit: the Harvester overcommit-config "cpu" percentage is the
    # warning ratio when it is readable (1600 % = 16x by default), else host_cpu_overcommit_warn.
    "host_cpu_overcommit_warn": 16.0,
    "host_cpu_overcommit_info": 4.0,
    "host_memory_overcommit_warn": 1.0,  # guest memory of running VMs / allocatable memory
    # HOST-RESERVED-LOW: capacity - allocatable memory below max(host_reserved_min_gib, need), need
    # the tiered kube-reserved formula of managed Kubernetes (GKE, AKS): host_reserved_tiers lists
    # [GiB, percent] slices from the bottom (25 % of the first 4 GiB, 20 % of the next 4...), then
    # host_reserved_above_percent of the rest (about 27 GiB for 1 TiB). host_reserved_min_percent > 0
    # replaces the tiers by a flat percentage of the memory (the 0.8.0 development default was 3).
    "host_reserved_min_gib": 1.0,
    "host_reserved_tiers": [[4, 25], [4, 20], [8, 10], [112, 6]],
    "host_reserved_above_percent": 2.0,
    "host_reserved_min_percent": 0.0,
    "host_iscsi_min_paths": 2,  # live sessions per iSCSI target (Longhorn's own target excluded)
    "host_disk_io_error_lines_warn": 100,  # kernel I/O error lines from which HOST-DISK-ERRORS warns (info below)
    "host_disk_schedulers": ["none", "mq-deadline"],  # accepted on SSD, NVMe and device-mapper devices
    "host_nic_errors_per_second": 1.0,  # receive + transmit errors
    "host_nic_drops_per_second": 100.0,  # receive + transmit drops
    "host_ntp_max_offset_seconds": 0.1,
    "longhorn_disk_min_available_percentage": 25,  # used when the Longhorn setting is not read
    # 0.9.0 supportconfig data
    "host_storage_path_events_warn": 10,  # path down episodes + iSCSI error events (recent) from which a warning
    "host_storage_events_recent_days": 7,  # journal events older than this before the capture are graded lower
    "host_link_flaps_warn": 3,  # link downs of one interface in the logs read
    "host_fs_warn_percent": 85,  # space or inode usage of a host filesystem
    "host_fs_critical_percent": 95,
    "host_disk_wear_warn_percent": 80,  # SSD / NVMe endurance used
    "host_disk_reallocated_warn": 100,  # reallocated sectors (grown defects) from which a warning, info below
    "host_disk_temperature_warn_celsius": 65,
    "host_stuck_processes_warn": 3,  # processes in D state at capture from which a warning, info below
    # 0.11.0 load and snapshots (mpstat and iostat cover a few seconds of the collection: only extreme values)
    "host_load_per_thread_info": 1.0,  # 15-minute load average per host thread
    "host_load_per_thread_warn": 1.5,
    "host_cpu_snapshot_iowait_percent": 20,
    "host_cpu_snapshot_steal_percent": 5,
    "host_cpu_snapshot_irq_percent": 100,  # one CPU in %soft or %irq, rounded to the unit
    "host_disk_io_snapshot_util_percent": 90,  # a device above this %util and above the await below
    "host_disk_io_snapshot_await_ms": 20,
    "events_repeat_warn": 10,  # EVENTS-WARNINGS: an event repeated this many times makes its reason a warning
    # 0.13.0 Longhorn integrity rules
    "longhorn_detail_max_volumes": 10,  # volumes (or images, exports) named in one finding, the rest counted
    "longhorn_rebuild_stalled_hours": 6,  # LONGHORN-REBUILD-STALLED: an ERR rebuild not started for longer is stalled
    "longhorn_im_restart_recent_days": 7,  # LONGHORN-IM-RESTARTS: container restarts that ended this recently
    # 0.13.0 upgrade readiness
    "upgrade_stall_hours": 6,  # UPGRADE-STALLED: an upgrade in progress with no change for longer
    "upgrade_stall_hours_per_node": 2,  # while the nodes are upgraded: this many hours per node, if more
    "cert_expiry_warn_days": 30,  # CERT-EXPIRY: a certificate expiring within this many days is a warning
    "upgrade_cleanup_grace_hours": 24,  # UPGRADE-CLEANUP-PENDING: cleanup still Pending this long after the end
    # 0.13.0 host and VM rules (lot C)
    "host_fs_readonly_recent_days": 30,  # HOST-KERNEL-ERRORS: a host disk turned read-only this recently is critical
    "vm_qemu_oom_repeat": 2,  # VM-QEMU-OOM: OOM kills of one VM's qemu from which the finding is critical
    "host_pid1_rss_warn_mib": 2048,  # HOST-SYSTEMD-LEAK: PID 1 resident memory, with the mount table below
    "host_pid1_rss_critical_percent": 20,  # PID 1 resident memory as a share of the host memory: critical
    "host_mountinfo_lines_warn": 5000,  # HOST-SYSTEMD-LEAK: lines of the host mount table
    "host_systemd_units_critical_percent": 80,  # HOST-MULTIPATH-RISK: loaded units against systemd's 131072
    "vmi_desync_minutes": 10,  # VMI-STATE-DESYNC: age of a stuck deletion or an orphan launcher pod
    # 0.14.0
    "system_pods_min_age_minutes": 5,  # SYSTEM-PODS-UNHEALTHY: a younger pod without restart is left out (rollout)
    "longhorn_stray_engine_min_minutes": 10,  # LONGHORN-MULTIPLE-ACTIVE-ENGINES: a younger extra engine is not stray
    "longhorn_hotplug_pending_minutes": 10,  # LONGHORN-HOTPLUG-ORPHAN: Pending, or owner stopped, for longer: reported
}


# Fix round of 0.14.0: characters kept of a chosen VM annotation or label value (--vm-annotation, --vm-label),
# cut at read time with an ellipsis, so that a long value neither bloats report.json and the CSV files nor
# brings a whole object into them.
VM_METADATA_VALUE_MAX = 256
VM_METADATA_CUT = "\u2026"


def cut_metadata_value(value) -> str:
    """A chosen VM metadata value as text, at most VM_METADATA_VALUE_MAX characters plus an ellipsis."""
    text = "" if value is None else str(value)
    return text if len(text) <= VM_METADATA_VALUE_MAX else text[:VM_METADATA_VALUE_MAX] + VM_METADATA_CUT

def _check_value(key, value, origin):
    default = DEFAULTS[key]
    if isinstance(default, (int, float)):
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
    else:
        ok = isinstance(value, type(default))
    if not ok:
        raise ConfigError("%s: %s must be a %s, got %s"
                          % (origin, key, "number" if isinstance(default, (int, float)) else type(default).__name__,
                             type(value).__name__))
    if key == "host_reserved_tiers":
        for tier in value:
            if not (isinstance(tier, list) and len(tier) == 2
                    and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in tier)
                    and tier[0] > 0 and 0 <= tier[1] <= 100):
                raise ConfigError("%s: host_reserved_tiers must be a list of [GiB > 0, percent 0-100] pairs" % origin)
    if key == "dc_name_patterns":
        for pattern in value:
            try:
                re.compile(pattern)
            except (re.error, TypeError):
                raise ConfigError("%s: dc_name_patterns has an invalid regular expression" % origin)


def merge_config(data, origin: str = "config") -> dict:
    """Validate a mapping of overrides and merge it over DEFAULTS."""
    cfg = copy.deepcopy(DEFAULTS)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("%s: expected a mapping of thresholds, got %s" % (origin, type(data).__name__))
    unknown = sorted(str(k) for k in set(data) - set(DEFAULTS))
    if unknown:
        warnings.warn("%s: unknown config key(s): %s" % (origin, ", ".join(unknown)), UserWarning, stacklevel=2)
    for key, value in data.items():
        if key in DEFAULTS:
            _check_value(key, value, origin)
    cfg.update(copy.deepcopy(data))
    return cfg


def load_config(path: Optional[str]) -> dict:
    if not path:
        return copy.deepcopy(DEFAULTS)
    try:
        import yaml
    except ImportError:
        raise ImportError(YAML_REQUIRED)
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ConfigError("cannot read config %s: %s" % (path, read_error_reason(exc)))
    return merge_config(data, path)
