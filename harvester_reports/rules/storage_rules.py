"""0.4.0 storage, backup and Longhorn rules."""
import datetime

from harvester_reports.model import LONGHORN_DRIVER
from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import counts, evaluate, parse_json, parse_time, reference_time

KV_DISK = "https://kubevirt.io/user-guide/storage/disks_and_volumes/"
HV_BACKUP = "https://docs.harvesterhci.io/v1.8/vm/backup-restore"
HV_CSI = "https://docs.harvesterhci.io/v1.8/advanced/csidriver"
HV_STORAGE_NET = "https://docs.harvesterhci.io/v1.8/advanced/storagenetwork"
LH_SETTINGS = "https://longhorn.io/docs/latest/references/settings/"
LH_BEST = "https://longhorn.io/docs/latest/best-practices/"

STORAGE_KINDS = ("PersistentVolumeClaim", "StorageClass")
LONGHORN_KINDS = ("LonghornVolume", "LonghornSetting")
CLAIM_SOURCES = ("persistentVolumeClaim", "dataVolume")


def _data_disks(vm):
    """Disks backed by a claim, CD-ROMs excluded (an installation ISO needs no backup)."""
    return [d for d in vm.disks if d.get("kind") != "cdrom" and d.get("claim")]


def _storage_known(cluster):
    return all(k in cluster.collected for k in STORAGE_KINDS)


def _has_longhorn_disk(vms):
    return any(d.get("provisioner") == LONGHORN_DRIVER for vm in vms for d in _data_disks(vm))


def _backup_coverage(vms, cluster, cfg):
    now = reference_time(cluster)
    max_age = datetime.timedelta(days=cfg["backup_max_age_days"])

    def check(vm):
        disks = _data_disks(vm)
        if not disks:
            return ("pass", "")
        if not _storage_known(cluster):
            return ("na", "volume claims not collected")
        resolved = [d for d in disks if d.get("provisioner") is not None]
        if not resolved:
            return ("na", "volume claims not found")
        lh = [d for d in resolved if d["provisioner"] == LONGHORN_DRIVER]
        if not lh:
            return ("pass", "")
        if vm.backups is None:
            return ("na", "VM backups not collected")
        ready = [b for b in vm.backups if b.get("type") == "backup" and b.get("ready")]
        recent = [b for b in ready if parse_time(b.get("created")) and now - parse_time(b["created"]) <= max_age]
        if recent:
            return ("pass", "")
        last = max((b.get("created", "") for b in ready), default="")
        return ("finding", "no ready backup in the last %d days (last: %s)" % (cfg["backup_max_age_days"], last or "none"))
    findings, c = evaluate("BACKUP-COVERAGE", "warning", vms, check)
    # backup target
    if cluster.backup_target_set is None or not _storage_known(cluster):
        c["na"] += 1
    elif cluster.backup_target_set or not _has_longhorn_disk(vms):
        c["pass"] += 1
    else:
        c["finding"] += 1
        findings.append(Finding("BACKUP-COVERAGE", "warning", "settings/backup-target",
                                "no backup target while VMs have Longhorn volumes"))
    # disks on another CSI driver: one fleet-level finding instead of one per VM
    if not _storage_known(cluster):
        c["na"] += 1
    else:
        other_vms, provisioners = 0, set()
        for vm in vms:
            resolved = [d for d in _data_disks(vm) if d.get("provisioner") is not None]
            other = {d["provisioner"] for d in resolved if d["provisioner"] != LONGHORN_DRIVER}
            if other:
                other_vms += 1
                provisioners |= other
        if other_vms:
            c["finding"] += 1
            findings.append(Finding("BACKUP-COVERAGE", "info", "fleet/external-storage",
                                    "%d VM(s) have disks outside Longhorn (%s): VM backups do not copy them to the "
                                    "backup target, an external backup is needed"
                                    % (other_vms, ", ".join(sorted(provisioners)))))
        else:
            c["pass"] += 1
    # csi-driver-config must list every provisioner used by VM disks for snapshots and backups
    conf = parse_json(cluster.harvester_settings.get("csi-driver-config", ""))
    if not cluster.settings_read or not _storage_known(cluster) or not isinstance(conf, dict):
        c["na"] += 1
    else:
        used = {d["provisioner"] for vm in vms for d in _data_disks(vm) if d.get("provisioner")}
        missing = sorted(used - set(conf))
        if missing:
            c["finding"] += 1
            findings.append(Finding("BACKUP-COVERAGE", "warning", "settings/csi-driver-config",
                                    "no entry for %s: VM snapshots and backups of these disks fail" % ", ".join(missing)))
        else:
            c["pass"] += 1
    return findings, c


def _snapshots(vms, cluster, cfg):
    now = reference_time(cluster)
    max_age = datetime.timedelta(days=cfg["snapshot_max_age_days"])

    def check(vm):
        if vm.backups is None:
            return ("na", "VM snapshots not collected")
        snaps = [b for b in vm.backups if b.get("type") == "snapshot"]
        old = [b for b in snaps if parse_time(b.get("created")) and now - parse_time(b["created"]) > max_age]
        notes = []
        if len(snaps) > cfg["snapshot_max_count"]:
            notes.append("%d snapshots" % len(snaps))
        if old:
            notes.append("%d older than %d days (oldest %s)" % (len(old), cfg["snapshot_max_age_days"],
                                                               min(b["created"] for b in old)))
        return ("finding", ", ".join(notes)) if notes else ("pass", "")
    return evaluate("SNAPSHOT-ACCUMULATION", "info", vms, check)


def _root_disk(disks):
    booted = [d for d in disks if d.get("boot_order") == 1]
    return booted[0] if booted else (disks[0] if disks else None)


def _longhorn(vms, cluster, cfg):
    if not any(k in cluster.collected for k in LONGHORN_KINDS):
        return [], counts(n=len(vms) + 1)

    def check(vm):
        disks = _data_disks(vm)
        lh = [d for d in disks if d.get("provisioner") == LONGHORN_DRIVER]
        if disks and not _storage_known(cluster):
            return ("na", "volume claims not collected")
        if not lh:
            return ("pass", "")
        root = _root_disk([d for d in vm.disks if d.get("kind") != "cdrom"])
        notes, severity, only_single_replica = [], "warning", True
        unresolved = []
        for d in lh:
            if d.get("replicas") is None and d.get("robustness") is None:
                # the LonghornVolume object is missing and the storage class carries no
                # numberOfReplicas parameter: the replication level cannot be determined at all.
                unresolved.append(d["name"])
                continue
            if d.get("replicas") == 1:
                is_root = d is root
                notes.append("%s has a single replica%s" % (d["name"], " (root disk)" if is_root else ""))
                severity = "critical" if is_root else severity
            if d.get("robustness") in ("degraded", "faulted"):
                notes.append("%s is %s" % (d["name"], d["robustness"]))
                severity = "critical" if d["robustness"] == "faulted" else severity
                only_single_replica = False
        if not notes and unresolved:
            return ("na", "Longhorn volume data not found: %s" % ", ".join(unresolved))
        if not notes:
            return ("pass", "")
        if len(cluster.nodes) == 1 and only_single_replica:
            return ("finding", "; ".join(notes) + " (single-node cluster: a second replica needs a second node)",
                    "info")
        return ("finding", "; ".join(notes), severity)
    findings, c = evaluate("LONGHORN-REDUNDANCY", "warning", vms, check)
    s = cluster.longhorn_settings
    if "LonghornSetting" not in cluster.collected or not s:
        c["na"] += 1
        return findings, c
    extra = []
    if s.get("replica-soft-anti-affinity") == "true":
        extra.append(("replica-soft-anti-affinity", "warning", "true: replicas of a volume may share a node"))
    try:
        pct = float(s.get("storage-minimal-available-percentage", ""))
    except ValueError:
        pct = None
    if pct is not None and pct < cfg["longhorn_min_available_percentage"]:
        extra.append(("storage-minimal-available-percentage", "warning",
                      "%g%%: disks may fill up before Longhorn stops scheduling replicas" % pct))
    if s.get("replica-auto-balance") == "disabled":
        extra.append(("replica-auto-balance", "info", "disabled: replicas are not rebalanced after a node returns"))
    for name, severity, detail in extra:
        findings.append(Finding("LONGHORN-REDUNDANCY", severity, "longhorn/" + name, detail))
    c["finding" if extra else "pass"] += 1
    return findings, c


def _storage_network(vms, cluster, cfg):
    if not cluster.settings_read or not _storage_known(cluster):
        return [], counts(n=1)
    if not _has_longhorn_disk(vms):
        return [], counts(p=1)
    raw = cluster.harvester_settings.get("storage-network", "")
    conf = parse_json(raw)
    if (isinstance(conf, dict) and conf) or (conf is None and raw.strip()):
        return [], counts(p=1)
    return [Finding("NO-STORAGE-NETWORK", "warning", "settings/storage-network",
                    "storage-network is empty: Longhorn replication shares the management network")], counts(f=1)


def _filesystem_mode(vms, cluster, cfg):
    def check(vm):
        disks = _data_disks(vm)
        if not disks:
            return ("pass", "")
        if not _storage_known(cluster):
            return ("na", "volume claims not collected")
        fs = [d["name"] for d in disks if d.get("volume_mode") == "Filesystem"]
        if fs:
            return ("finding", "Filesystem volume mode: %s" % ", ".join(fs))
        unresolved = [d["name"] for d in disks if d.get("volume_mode") is None]
        if unresolved:
            return ("na", "volume claim not found: %s" % ", ".join(unresolved))
        return ("pass", "")
    return evaluate("DISK-FILESYSTEM-MODE", "info", vms, check)


STORAGE_RULES = [
    Rule("BACKUP-COVERAGE", "VM disks without a recent backup", "warning", "cluster and VMs with volumes",
         "A Longhorn volume is only recoverable after a node or disk loss if a backup reached the backup target; "
         "VM backups do not copy disks of other CSI drivers there, and a CSI driver missing from "
         "csi-driver-config makes VM snapshots and backups of its disks fail. Disks on another CSI driver are "
         "reported once for the whole fleet (how many VMs, which drivers), not one finding per VM.",
         "Configure a backup target and a recurring backup policy; cover non-Longhorn disks with the storage "
         "vendor's or a guest-level backup; add every CSI driver in use to csi-driver-config.",
         False, [HV_BACKUP, HV_CSI], check_fleet=_backup_coverage),
    Rule("SNAPSHOT-ACCUMULATION", "Old or numerous VM snapshots", "info", "all VMs",
         "Snapshots kept for months, or many of them, consume space and lengthen volume operations. Longhorn also "
         "caps the snapshots of a single volume (snapshot-max-count), but this rule does not check that: it would "
         "need each Longhorn volume's own snapshot count, which is not collected.",
         "Apply a retention: delete VM snapshots once the change they protect is validated.",
         False, [HV_BACKUP, LH_SETTINGS], check_fleet=_snapshots),
    Rule("LONGHORN-REDUNDANCY", "Longhorn volume or setting with weak redundancy", "warning",
         "VMs with Longhorn volumes, Longhorn settings",
         "A single-replica volume (critical for the root disk) is lost with its node and is not live migratable; "
         "a degraded or faulted volume has lost replicas now. On a single-node cluster a single replica is "
         "expected (there is no second node to host another one) and only info. replica-soft-anti-affinity lets "
         "replicas share a node, a low storage-minimal-available-percentage lets disks fill up, and without "
         "replica auto-balance replicas stay unbalanced after a node returns.",
         "Use a storage class with at least 2 replicas (3 recommended); changing the class requires migrating the "
         "volume. Repair degraded volumes; review the Longhorn settings.",
         False, [LH_SETTINGS, LH_BEST], check_fleet=_longhorn, upgrade_blocker=True),
    Rule("NO-STORAGE-NETWORK", "Longhorn without a dedicated storage network", "warning", "cluster",
         "Without the storage-network setting, Longhorn replication and rebuilds share the management network "
         "with the control plane and migrations. Not relevant for external storage (iSCSI, NVMe/TCP arrays).",
         "Configure storage-network on a dedicated cluster network and VLAN; the change requires every Longhorn "
         "volume to be detached (plan a maintenance window).",
         False, [HV_STORAGE_NET], check_fleet=_storage_network),
    Rule("DISK-FILESYSTEM-MODE", "VM disk on a Filesystem-mode volume", "info", "VMs with volumes",
         "With volumeMode Filesystem the disk is an image file on a file system: QEMU cannot use native AIO on "
         "sparse images and there is an extra layer, compared with a Block volume.",
         "Prefer storage classes and volumes in Block mode for VM disks; moving a disk means a storage migration "
         "or a copy to a new volume.",
         True, [KV_DISK], check_fleet=_filesystem_mode),
]
