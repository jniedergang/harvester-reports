"""0.13.0 lot C rules: finding, pass, not evaluable and false-positive guards for each rule, on model
objects built directly."""
import copy

from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord
from harvester_reports.rules.base import all_rules
from harvester_reports.snapshot import slim_items

CFG = copy.deepcopy(DEFAULTS)
NOW = "2026-11-30T09:00:00Z"
UID = "4e4b4577-c416-4b33-9550-cdd60acf7cbc"


def run(rule_id, vms=(), cluster=None):
    rule = next(r for r in all_rules() if r.id == rule_id)
    return rule.check_fleet(list(vms), cluster or ClusterFacts(), CFG)


def facts(version="v1.8.2", hosts=(), nodes=("node-a",), **kinds):
    c = ClusterFacts(version=version, collected_at=NOW, nodes=[{"name": n, "labels": {}} for n in nodes])
    c.hosts = list(hosts)
    for kind, items in kinds.items():
        c.set_kind(kind, slim_items(kind, items))
    return c


def kill(task="qemu-system-x86", constraint="none", pod=UID, time="2026-11-07T13:58:57Z", pid="1"):
    return {"time": time, "constraint": constraint, "pod_uid": pod, "task": task, "pid": pid}


# --- VM-QEMU-OOM ---------------------------------------------------------------------------------

def test_qemu_oom_traced_to_the_vm_through_its_current_pod():
    vm = VMRecord("ns", "vm1", running=True, launcher_pod_uids=[UID])
    host = HostRecord("node-a", kernel_oom_kills=[kill(constraint="memcg")])
    findings, counts = run("VM-QEMU-OOM", [vm], facts(hosts=[host]))
    assert [(f.target, f.severity) for f in findings] == [("ns/vm1", "warning")]
    assert "own memory limit" in findings[0].detail and "reserved memory" in findings[0].detail
    assert counts["finding"] == 1


def test_qemu_oom_through_the_containerd_sandbox_and_repeated_is_critical():
    vm = VMRecord("ns", "vm1", running=True, launcher_pod_uids=["other"])
    host = HostRecord("node-a", kernel_oom_kills=[kill(pid="1"), kill(pid="2", time="2026-11-07T14:50:11Z")],
                      launcher_sandboxes={UID: "ns/virt-launcher-vm1-abcde"})
    findings, _ = run("VM-QEMU-OOM", [vm], facts(hosts=[host]))
    assert [(f.target, f.severity) for f in findings] == [("ns/vm1", "critical")]
    assert "host out of memory" in findings[0].detail and "HOST-KERNEL-ERRORS" in findings[0].detail


def test_qemu_oom_of_an_unknown_vm_is_still_reported_on_its_pod_or_host():
    host = HostRecord("node-a", kernel_oom_kills=[kill(), kill(pod="", pid="9")],
                      launcher_sandboxes={UID: "ns/virt-launcher-gone-abcde"})
    findings, _ = run("VM-QEMU-OOM", [], facts(hosts=[host]))
    assert sorted(f.target for f in findings) == ["host/node-a", "pod/ns/virt-launcher-gone-abcde"]


def test_qemu_oom_ignores_other_tasks_and_a_kill_seen_twice():
    vm = VMRecord("ns", "vm1", running=True, launcher_pod_uids=[UID])
    host = HostRecord("node-a", kernel_oom_kills=[kill(task="prometheus", constraint="memcg"), kill(), kill()])
    findings, _ = run("VM-QEMU-OOM", [vm], facts(hosts=[host]))
    assert len(findings) == 1 and findings[0].severity == "warning"  # same pid and time: one kill


def test_qemu_oom_pass_and_na():
    vm = VMRecord("ns", "vm1", running=True)
    assert run("VM-QEMU-OOM", [vm], facts(hosts=[HostRecord("node-a", kernel_oom_kills=[])]))[1]["pass"] == 1
    assert run("VM-QEMU-OOM", [vm], facts(hosts=[HostRecord("node-a")]))[1] == {"pass": 0, "finding": 0, "na": 1}
    # a memory live-lock without any OOM killer line (the cold-boot lab case) is not an OOM kill
    host = HostRecord("node-a", kernel_oom_kills=[], kernel_events={"hung_task": {"count": 40}})
    assert run("VM-QEMU-OOM", [vm], facts(hosts=[host]))[0] == []


def test_qemu_oom_is_not_evaluable_when_the_cap_dropped_qemu_kills():
    vm = VMRecord("ns", "vm1", running=True, launcher_pod_uids=[UID])
    clean = HostRecord("node-a", kernel_oom_kills=[], kernel_qemu_oom_dropped=12)
    findings, counts = run("VM-QEMU-OOM", [vm], facts(hosts=[clean]))
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}
    host = HostRecord("node-a", kernel_oom_kills=[kill()], kernel_qemu_oom_dropped=12)
    findings, counts = run("VM-QEMU-OOM", [vm], facts(hosts=[host]))
    assert counts["na"] == 1 and "12 older qemu kill(s)" in findings[0].detail


def test_qemu_oom_unknown_pods_are_grouped_per_host_and_told_apart():
    other = "11111111-2222-3333-4444-555555555555"
    host = HostRecord("node-a", kernel_oom_kills=[kill(), kill(pod=other, pid="7"), kill(pod="", pid="9")],
                      launcher_sandboxes={})
    (f,), _ = run("VM-QEMU-OOM", [], facts(hosts=[host]))
    assert f.target == "host/node-a" and f.severity == "warning"  # one kill per VM: below vm_qemu_oom_repeat
    assert "2 pod(s) not found among the current virt-launcher pods or the containerd log" in f.detail
    assert UID in f.detail and other in f.detail and "1 kill line(s) carry no pod uid" in f.detail
    # two kills of the same unknown pod make it critical
    host.kernel_oom_kills.append(kill(pid="8", time="2026-11-08T00:00:00Z"))
    assert run("VM-QEMU-OOM", [], facts(hosts=[host]))[0][0].severity == "critical"


def test_host_kernel_errors_says_when_qemu_kills_were_dropped():
    host = HostRecord("node-a", kernel_events={"oom_kill": {"count": 5, "last": "2026-11-07T13:58:57Z"}},
                      kernel_oom_kills=[kill()], kernel_qemu_oom_dropped=3,
                      kernel_log_window=["2026-11-01T00:00:00Z", NOW])
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[host]))
    assert "4 OOM kill(s) chose a VM's qemu" in findings[0].detail


def test_host_kernel_errors_cross_links_the_qemu_kills():
    host = HostRecord("node-a", kernel_events={"oom_kill": {"count": 5, "last": "2026-11-07T13:58:57Z"}},
                      kernel_oom_kills=[kill()], kernel_log_window=["2026-11-01T00:00:00Z", NOW])
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[host]))
    assert "VM-QEMU-OOM" in findings[0].detail


# --- HOST-KERNEL-ERRORS: read-only filesystems ---------------------------------------------------

HOST_FS = [{"mount": "/run/initramfs/cos-state", "device": "/dev/sda4"}, {"mount": "/var/lib/harvester/defaultdisk",
                                                                          "device": "/dev/nvme0n1"}]


def ro_host(devices, filesystems=HOST_FS, **kw):
    """A host whose kernel log turned the given devices read-only {device: time}."""
    last = max(devices.values())
    return HostRecord("node-a", kernel_events={"fs_readonly": {"count": len(devices), "last": last,
                                                               "devices": {d: 1 for d in devices},
                                                               "device_last": dict(devices)}},
                      kernel_log_window=[], filesystems=filesystems, **kw)


def test_recent_read_only_remount_of_a_host_partition_is_critical():
    # sda5 is on sda, which holds the cos-state partition: a host disk, remounted 3 weeks ago (recent: 30 days)
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[ro_host({"sda5": "2026-11-09T10:00:00Z"})]))
    assert findings[0].severity == "critical" and "sda5" in findings[0].detail


def test_old_read_only_remount_of_a_host_disk_is_a_warning():
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[ro_host({"nvme0n1": "2026-07-01T10:00:00Z"})]))
    assert findings[0].severity == "warning" and "nvme0n1" in findings[0].detail
    assert "2026-07-01" in findings[0].detail


def test_read_only_remount_of_a_volume_device_is_context_at_most_a_warning():
    # sdzz is no host filesystem: a Longhorn volume (iSCSI) of a pod; even recent, never critical
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[ro_host({"sdzz": "2026-11-29T10:00:00Z"})]))
    assert findings[0].severity == "warning"
    assert "sdzz" in findings[0].detail and "not a host filesystem" in findings[0].detail
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[ro_host({"sdzz": "2026-07-15T10:00:00Z"})]))
    assert findings[0].severity == "warning"


def test_read_only_remount_with_unknown_host_filesystems_is_a_warning():
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[ro_host({"sdq": "2026-11-29T10:00:00Z"},
                                                                     filesystems=None)]))
    assert findings[0].severity == "warning" and "host filesystems unknown" in findings[0].detail


def test_read_only_remount_without_device_times_falls_back_to_the_last_event():
    host = HostRecord("node-a", kernel_events={"fs_readonly": {"count": 1, "last": "2026-11-29T10:00:00Z",
                                                               "devices": {"sda4": 1}}},
                      kernel_log_window=[], filesystems=HOST_FS)
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[host]))
    assert findings[0].severity == "critical"


def test_read_only_root_image_alone_is_never_flagged():
    host = HostRecord("node-a", kernel_events={"fs_readonly": {"count": 2, "last": "2026-11-09T10:00:00Z",
                                                               "devices": {"loop0": 2}}}, kernel_log_window=[])
    findings, counts = run("HOST-KERNEL-ERRORS", [], facts(hosts=[host]))
    assert findings == [] and counts["pass"] == 1


def test_runtime_erofs_is_critical_even_without_a_kernel_line():
    host = HostRecord("node-a", kernel_events={}, kernel_log_window=[],
                      runtime_erofs={"count": 3, "first": "", "last": "", "sample": "mkdir /var/lib/kubelet/x: "
                                                                                      "read-only file system"})
    findings, _ = run("HOST-KERNEL-ERRORS", [], facts(hosts=[host]))
    assert findings[0].severity == "critical" and "containerd or the kubelet" in findings[0].detail


# --- MIGRATION-FAILURE-HISTORY: convergence -------------------------------------------------------

def test_migration_failure_explains_missing_auto_converge_and_post_copy():
    base = dict(running=True, failed_migration_timestamps=["2026-11-29T10:00:00Z"])
    vm = VMRecord("ns", "vm1", migration_config={"allowAutoConverge": False, "allowPostCopy": False}, **base)
    findings, _ = run("MIGRATION-FAILURE-HISTORY", [vm], facts())
    assert "without auto-converge" in findings[0].detail
    tuned = VMRecord("ns", "vm2", migration_config={"allowAutoConverge": True, "allowPostCopy": False}, **base)
    unknown = VMRecord("ns", "vm3", **base)
    findings, _ = run("MIGRATION-FAILURE-HISTORY", [tuned, unknown], facts())
    assert len(findings) == 2 and not any("auto-converge" in f.detail for f in findings)


# --- PCIDEVICE-CLAIM-ORPHANED --------------------------------------------------------------------

def claim(name="node-a-000001000", node="node-a", user="admin"):
    return {"metadata": {"name": name}, "spec": {"nodeName": node, "userName": user, "address": "0000:01:00.0"},
            "status": {"passthroughEnabled": True}}


def test_pci_claim_on_a_removed_node_is_info():
    findings, _ = run("PCIDEVICE-CLAIM-ORPHANED", [], facts(PciDeviceClaim=[claim(node="node-gone")]))
    assert [(f.severity, f.target) for f in findings] == [("info", "pcideviceclaim/node-a-000001000")]


def test_pci_claim_without_user_before_1_3_is_a_warning_and_normal_after():
    findings, _ = run("PCIDEVICE-CLAIM-ORPHANED", [], facts(version="v1.2.1", PciDeviceClaim=[claim(user="")]))
    assert findings[0].severity == "warning"
    findings, counts = run("PCIDEVICE-CLAIM-ORPHANED", [], facts(version="v1.4.0", PciDeviceClaim=[claim(user="")]))
    assert findings == [] and counts["pass"] == 1


def test_pci_claim_without_vm_is_normal_and_na_cases():
    findings, counts = run("PCIDEVICE-CLAIM-ORPHANED", [], facts(PciDeviceClaim=[claim()]))
    assert findings == [] and counts["pass"] == 1  # passthrough enabled ahead of use: not flagged
    assert run("PCIDEVICE-CLAIM-ORPHANED", [], facts())[1]["na"] == 1  # kind not read
    assert run("PCIDEVICE-CLAIM-ORPHANED", [], facts(version="", PciDeviceClaim=[claim(user="")]))[1]["na"] == 1


# --- QUOTA-BLOCKS-MIGRATION ----------------------------------------------------------------------

def quota(hard_mem="64Gi", used_mem="40Gi", annotations=None, hard_cpu=None, used_cpu=None):
    hard, used = {"limits.memory": hard_mem}, {"limits.memory": used_mem}
    if hard_cpu:
        hard["limits.cpu"], used["limits.cpu"] = hard_cpu, used_cpu
    return {"metadata": {"name": "q", "namespace": "ns", "annotations": annotations or {}},
            "spec": {"hard": hard}, "status": {"used": used}}


def big_vm():
    return VMRecord("ns", "db", running=True, memory_limit_bytes=32 * 1024 ** 3, vmi_uid="vmi-db")


def test_quota_headroom_below_largest_vm_is_a_warning_before_1_2():
    findings, _ = run("QUOTA-BLOCKS-MIGRATION", [big_vm()], facts(version="v1.1.2", ResourceQuota=[quota()]))
    assert findings[0].severity == "warning" and "drains fail" in findings[0].detail


def test_quota_headroom_alone_is_info_since_1_2():
    findings, _ = run("QUOTA-BLOCKS-MIGRATION", [big_vm()], facts(version="v1.8.2", ResourceQuota=[quota()]))
    assert findings[0].severity == "info" and "raises the quota" in findings[0].detail


def test_quota_used_above_hard_and_stale_annotation_are_warnings():
    findings, _ = run("QUOTA-BLOCKS-MIGRATION", [big_vm()], facts(ResourceQuota=[quota(used_mem="70Gi")]))
    assert findings[0].severity == "warning" and "above the hard limit" in findings[0].detail
    q = quota(hard_mem="200Gi", annotations={"harvesterhci.io/migratingUID-vmi-gone": "x",
                                             "harvesterhci.io/migratingUID-vmi-db": "x"})
    findings, _ = run("QUOTA-BLOCKS-MIGRATION", [big_vm()], facts(ResourceQuota=[q]))
    assert findings[0].severity == "warning" and "vmi-gone" in findings[0].detail and "vmi-db" not in findings[0].detail


def test_quota_pass_and_na():
    findings, counts = run("QUOTA-BLOCKS-MIGRATION", [big_vm()], facts(ResourceQuota=[quota(hard_mem="200Gi")]))
    assert findings == [] and counts["pass"] == 1
    assert run("QUOTA-BLOCKS-MIGRATION", [big_vm()], facts())[1]["na"] == 1
    # a stopped VM does not need room to migrate
    stopped = VMRecord("ns", "db", running=False, memory_limit_bytes=32 * 1024 ** 3)
    assert run("QUOTA-BLOCKS-MIGRATION", [stopped], facts(version="v1.1.0", ResourceQuota=[quota()]))[0] == []


# --- HOST-MULTIPATH-RISK -------------------------------------------------------------------------

def mp_host(**kw):
    base = dict(cmdline="BOOT_IMAGE=/boot/vmlinuz root=LABEL=COS_STATE", multipathd_enabled=False, multipath_maps=0,
                iscsi_sessions={})
    base.update(kw)
    return HostRecord("node-a", **base)


def test_multipathd_without_san_is_a_warning():
    findings, _ = run("HOST-MULTIPATH-RISK", [], facts(hosts=[mp_host(multipathd_enabled=True)]))
    assert findings[0].severity == "warning" and "local disks at boot" in findings[0].detail


def test_multipathd_with_san_or_longhorn_target_only():
    findings, counts = run("HOST-MULTIPATH-RISK", [], facts(hosts=[mp_host(multipathd_enabled=True, multipath_maps=4)]))
    assert findings == [] and counts["pass"] == 1  # used on purpose
    lh = mp_host(multipathd_enabled=True, iscsi_sessions={"iqn.2019-10.io.longhorn:vol": 1})
    assert run("HOST-MULTIPATH-RISK", [], facts(hosts=[lh]))[0]  # Longhorn's own target is not a SAN


def test_multipath_off_with_maps_and_the_unit_count():
    h = mp_host(cmdline="root=x multipath=off", multipath_maps=12)
    findings, _ = run("HOST-MULTIPATH-RISK", [], facts(hosts=[h]))
    assert findings[0].severity == "warning" and "multipath=off" in findings[0].detail
    h = mp_host(cmdline="root=x multipath=off", multipath_maps=12, systemd_units=120000)
    assert run("HOST-MULTIPATH-RISK", [], facts(hosts=[h]))[0][0].severity == "critical"


def test_nompath_with_san_paths():
    h = mp_host(cmdline="root=x nompath", iscsi_sessions={"iqn.2010-06.com.purestorage:fa": 4})
    findings, _ = run("HOST-MULTIPATH-RISK", [], facts(hosts=[h]))
    assert "nompath" in findings[0].detail


def test_multipath_risk_na_when_data_missing():
    findings, counts = run("HOST-MULTIPATH-RISK", [], facts(hosts=[HostRecord("node-a")]))
    assert findings == [] and counts["na"] == 1
    assert run("HOST-MULTIPATH-RISK", [], facts(hosts=[mp_host(multipathd_enabled=None)]))[1]["na"] == 1


# --- HOST-MGMT-BRIDGE-MAC-DRIFT ------------------------------------------------------------------

def links(br="aa:00:00:00:00:01", bo="aa:00:00:00:00:01"):
    return [{"name": "mgmt-br", "mac": br, "kind": "bridge"}, {"name": "mgmt-bo", "mac": bo, "kind": "bond",
                                                              "master": "mgmt-br"}]


def test_bridge_mac_drift_on_1_7_is_critical():
    h = HostRecord("node-a", links=links(br="02:16:3e:00:00:01"))
    findings, _ = run("HOST-MGMT-BRIDGE-MAC-DRIFT", [], facts(version="v1.7.1", hosts=[h]))
    assert findings[0].severity == "critical" and "harvester#11260" in findings[0].detail


def test_bridge_mac_same_or_old_version_passes_and_missing_links_na():
    assert run("HOST-MGMT-BRIDGE-MAC-DRIFT", [], facts(version="v1.7.1", hosts=[HostRecord("node-a", links=links())]))[1][
        "pass"] == 1
    old = HostRecord("node-a", links=links(br="02:16:3e:00:00:01"))
    assert run("HOST-MGMT-BRIDGE-MAC-DRIFT", [], facts(version="v1.6.1", hosts=[old]))[0] == []
    assert run("HOST-MGMT-BRIDGE-MAC-DRIFT", [], facts(version="v1.8.0", hosts=[HostRecord("node-a")]))[1]["na"] == 1
    no_bond = HostRecord("node-a", links=[{"name": "mgmt-br", "mac": "aa:00:00:00:00:01"}])
    assert run("HOST-MGMT-BRIDGE-MAC-DRIFT", [], facts(version="v1.8.0", hosts=[no_bond]))[1]["na"] == 1


# --- HOST-SYSTEMD-LEAK ---------------------------------------------------------------------------

def test_systemd_leak_needs_both_signals():
    big = HostRecord("node-a", pid1_rss_kib=4 * 1024 * 1024, mountinfo_lines=9000, memory_gib=256)
    findings, _ = run("HOST-SYSTEMD-LEAK", [], facts(hosts=[big]))
    assert findings[0].severity == "warning" and "4.0 GiB" in findings[0].detail
    small_host = HostRecord("node-a", pid1_rss_kib=8 * 1024 * 1024, mountinfo_lines=9000, memory_gib=32)
    assert run("HOST-SYSTEMD-LEAK", [], facts(hosts=[small_host]))[0][0].severity == "critical"
    # many legitimate mounts (CSI, hotplug volumes) with a normal PID 1: not a leak
    mounts = HostRecord("node-a", pid1_rss_kib=60 * 1024, mountinfo_lines=12000)
    assert run("HOST-SYSTEMD-LEAK", [], facts(hosts=[mounts]))[1]["pass"] == 1
    assert run("HOST-SYSTEMD-LEAK", [], facts(hosts=[HostRecord("node-a", pid1_rss_kib=1)]))[1]["na"] == 1


# --- HOST-SLOW-DISK-ETCD -------------------------------------------------------------------------

def bd(drive="HDD", dev="/dev/sdb", node="node-a", provisioned=True):
    return {"metadata": {"name": "bd-" + dev[-3:], "namespace": "longhorn-system"},
            "spec": {"nodeName": node, "fileSystem": {"provisioned": provisioned}},
            "status": {"deviceStatus": {"devPath": dev, "details": {"driveType": drive}}}}


def test_rotational_longhorn_disk_is_a_warning():
    findings, _ = run("HOST-SLOW-DISK-ETCD", [], facts(BlockDevice=[bd()]))
    assert [(f.target, f.severity) for f in findings] == [("node-a", "warning")]


def test_rotational_raid_volume_is_info_and_ssd_or_unprovisioned_pass():
    host = HostRecord("node-a", disks=[{"model": "PERC H740P Mini", "names": ["sdb"], "rotational": True}])
    findings, _ = run("HOST-SLOW-DISK-ETCD", [], facts(hosts=[host], BlockDevice=[bd()]))
    assert findings[0].severity == "info" and "RAID" in findings[0].detail
    assert run("HOST-SLOW-DISK-ETCD", [], facts(BlockDevice=[bd(drive="SSD"), bd(provisioned=False)]))[1]["pass"] == 1
    assert run("HOST-SLOW-DISK-ETCD", [], facts())[1]["na"] == 1


# --- VMI-STATE-DESYNC ----------------------------------------------------------------------------

def test_vmi_stuck_deleting_with_finalizer():
    vm = VMRecord("ns", "vm1", vmi_deletion_timestamp="2026-11-30T08:00:00Z",
                  vmi_finalizers=["kubevirt.io/foregroundDeleteVirtualMachine"])
    c = facts()
    c.orphan_launcher_pods = []
    findings, _ = run("VMI-STATE-DESYNC", [vm], c)
    assert [f.target for f in findings] == ["ns/vm1"]
    recent = VMRecord("ns", "vm1", vmi_deletion_timestamp="2026-11-30T08:55:00Z",
                      vmi_finalizers=["kubevirt.io/foregroundDeleteVirtualMachine"])
    findings, counts = run("VMI-STATE-DESYNC", [recent], c)
    assert findings == [] and counts["pass"] == 1  # a normal stop in progress at capture time


def test_orphan_launcher_pod_old_enough_and_running():
    c = facts()
    c.orphan_launcher_pods = [
        {"namespace": "ns", "name": "virt-launcher-vm1-abcde", "vm": "vm1", "node": "node-a", "phase": "Running",
         "created": "2026-11-29T08:00:00Z", "deleting": ""},
        {"namespace": "ns", "name": "virt-launcher-vm2-abcde", "vm": "vm2", "node": "node-a", "phase": "Running",
         "created": "2026-11-30T08:58:00Z", "deleting": ""},
        {"namespace": "ns", "name": "virt-launcher-vm3-abcde", "vm": "vm3", "node": "node-a", "phase": "Running",
         "created": "2026-11-29T08:00:00Z", "deleting": "2026-11-30T08:58:00Z"}]
    findings, _ = run("VMI-STATE-DESYNC", [VMRecord("ns", "vm1")], c)
    assert [f.target for f in findings] == ["ns/vm1"]


def test_vmi_desync_na_when_not_read():
    c = facts()
    c.vmi_read = False
    assert run("VMI-STATE-DESYNC", [], c)[1]["na"] == 1
    assert run("VMI-STATE-DESYNC", [], facts())[1]["na"] == 1  # launcher pods not read


def test_lot_c_rules_are_registered_with_refs_fix_and_scope():
    ids = ("VM-QEMU-OOM", "PCIDEVICE-CLAIM-ORPHANED", "QUOTA-BLOCKS-MIGRATION", "HOST-MULTIPATH-RISK",
           "HOST-MGMT-BRIDGE-MAC-DRIFT", "HOST-SYSTEMD-LEAK", "HOST-SLOW-DISK-ETCD", "VMI-STATE-DESYNC")
    rules = {r.id: r for r in all_rules()}
    for rid in ids:
        r = rules[rid]
        assert r.references and r.fix and r.scope and r.rationale
        assert all(u.startswith("https://") for u in r.references)
    assert rules["QUOTA-BLOCKS-MIGRATION"].upgrade_blocker
