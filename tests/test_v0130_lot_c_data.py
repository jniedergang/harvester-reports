"""0.13.0 lot C host and VM data: OOM killer lines, read-only filesystems, EROFS and pod sandboxes of the
runtime logs, multipath state of the supportconfig, launcher pod uids and VMI fields."""
import os

from hostdata import kernel_log, section

from harvester_reports.snapshot import slim_launcher_pod
from harvester_reports.sources.nodes import (NodeTree, SupportConfig, parse_kernel_log, parse_multipath_state, parse_runtime_logs,
                                             read_node)

UID = "4e4b4577-c416-4b33-9550-cdd60acf7cbc"
OOM_GLOBAL = ("Nov 07 13:58:57.382584 node-a kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=cri-"
              "containerd-81.scope,mems_allowed=0-3,global_oom,task_memcg=/kubepods.slice/kubepods-burstable.slice/"
              "kubepods-burstable-pod%s.slice/cri-containerd-e3.scope,task=qemu-system-x86,pid=2372443,uid=107"
              % UID.replace("-", "_"))
OOM_MEMCG = ("Nov 08 10:00:00.000001 node-a kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,"
             "mems_allowed=0-3,oom_memcg=/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod9d8345d0_828f_"
             "4550_966c_49b67419960c.slice,task_memcg=/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"
             "9d8345d0_828f_4550_966c_49b67419960c.slice/cri-containerd-73.scope,task=prometheus,pid=42,uid=1000")


def _blocks(text):
    return [text.encode()]


def test_oom_kill_lines_give_constraint_pod_uid_and_task():
    out = parse_kernel_log(_blocks(kernel_log([OOM_GLOBAL, OOM_MEMCG])), "2026-11-26T07:07:50Z")
    kills = out["kernel_oom_kills"]
    assert [k["task"] for k in kills] == ["qemu-system-x86", "prometheus"]
    assert kills[0]["constraint"] == "none" and kills[0]["pod_uid"] == UID and kills[0]["pid"] == "2372443"
    assert kills[0]["time"] == "2026-11-07T13:58:57Z"
    assert kills[1]["constraint"] == "memcg" and kills[1]["pod_uid"] == "9d8345d0-828f-4550-966c-49b67419960c"


def test_no_oom_line_gives_an_empty_list_and_the_cap_keeps_the_most_recent():
    assert parse_kernel_log(_blocks(kernel_log([])))["kernel_oom_kills"] == []
    lines = [OOM_MEMCG.replace("pid=42", "pid=%d" % i) for i in range(250)]
    kills = parse_kernel_log(_blocks(kernel_log(lines)))["kernel_oom_kills"]
    assert len(kills) == 200 and kills[-1]["pid"] == "249" and kills[0]["pid"] == "50"


def test_qemu_kills_survive_the_cap_of_other_tasks():
    # one qemu kill, then 250 kills of a monitoring agent: the qemu kill must not be evicted
    lines = [OOM_GLOBAL] + [OOM_MEMCG.replace("pid=42", "pid=%d" % i) for i in range(250)]
    out = parse_kernel_log(_blocks(kernel_log(lines)), "2026-11-26T07:07:50Z")
    kills = out["kernel_oom_kills"]
    assert [k["task"] for k in kills].count("qemu-system-x86") == 1
    assert kills[0]["task"] == "qemu-system-x86"  # oldest first, in log order
    assert sum(1 for k in kills if k["task"] == "prometheus") == 200
    assert out["kernel_qemu_oom_dropped"] == 0


def test_qemu_kills_beyond_their_own_cap_are_counted_as_dropped():
    lines = [OOM_GLOBAL.replace("pid=2372443", "pid=%d" % i) for i in range(230)]
    out = parse_kernel_log(_blocks(kernel_log(lines)), "2026-11-26T07:07:50Z")
    assert len(out["kernel_oom_kills"]) == 200 and out["kernel_oom_kills"][-1]["pid"] == "229"
    assert out["kernel_qemu_oom_dropped"] == 30


def test_read_only_remounts_keep_the_partition_name():
    lines = ["Nov 09 10:00:00.000001 node-a kernel: EXT4-fs (sda5): Remounting filesystem read-only",
             "Nov 09 10:00:01.000001 node-a kernel: XFS (dm-3): Corruption of in-memory data detected.  Shutting down "
             "filesystem",
             "Nov 09 10:00:02.000001 node-a kernel: BTRFS: error (device sdb2) in btrfs_commit: forced readonly"]
    ev = parse_kernel_log(_blocks(kernel_log(lines)), "2026-11-26T07:07:50Z")["kernel_events"]["fs_readonly"]
    assert ev["count"] == 3
    assert ev["devices"] == {"sda5": 1, "dm-3": 1, "sdb2": 1}
    # the last time per device, to grade each remount by its age
    assert ev["device_last"] == {"sda5": "2026-11-09T10:00:00Z", "dm-3": "2026-11-09T10:00:01Z",
                                 "sdb2": "2026-11-09T10:00:02Z"}


def test_runtime_logs_count_erofs_on_host_paths_only_and_map_launcher_sandboxes():
    containerd = "\n".join([
        'time="2026-10-02T09:35:17.469Z" level=info msg="RunPodSandbox for name:\\"virt-launcher-vm1-grbp6\\"  '
        'uid:\\"%s\\"  namespace:\\"ns1\\""' % UID,
        'time="2026-10-02T09:35:18.000Z" level=info msg="RunPodSandbox for name:\\"other-pod-x\\"  '
        'uid:\\"11111111-2222-3333-4444-555555555555\\"  namespace:\\"ns1\\""',
        'time="2026-11-09T10:00:00.000Z" level=error msg="failed: mkdir /var/lib/rancher/rke2/agent/x: read-only '
        'file system"',
        'time="2026-11-09T10:00:01.000Z" level=error msg="app: open /data/out: read-only file system"']) + "\n"
    kubelet = ('E1109 10:00:02.000 123 kubelet.go:1] "Failed" err="mkdir /var/lib/kubelet/pods/abc: read-only file '
               'system"\n')
    out = parse_runtime_logs([("logs/containerd.log", [containerd.encode()]), ("logs/kubelet.log", [kubelet.encode()])])
    assert out["launcher_sandboxes"] == {UID: "ns1/virt-launcher-vm1-grbp6"}
    erofs = out["runtime_erofs"]
    assert erofs["count"] == 2  # the container's own /data is not a host path
    assert erofs["first"] == erofs["last"] == "2026-11-09T10:00:00Z"
    assert "/var/lib/kubelet" in erofs["sample"]


LS_SYSTEMD = ("/etc/systemd/system:\n-rw-r--r--   1 root root  732 Nov 10 12:22 multipathd.service\n\n"
              "/etc/systemd/system/sysinit.target.wants:\n"
              "lrwxrwxrwx   1 root root   38 Nov  9 15:35 multipathd.service -> /etc/systemd/system/multipathd.service\n")
MAPPER = ("total 0\nlrwxrwxrwx. 1 root root 9 2026-11-20 08:41 3624a9370bbb398d362c14a950001764f -> ../dm-202\n"
          "lrwxrwxrwx. 1 root root 9 2026-11-20 08:41 3624a9370bbb398d362c14a950001764f-part1 -> ../dm-250\n"
          "lrwxrwxrwx. 1 root root 9 2026-11-20 08:41 mpatha -> ../dm-3\n"
          "crw-------. 1 root root 10, 236 2026-11-20 08:41 control\n"
          "lrwxrwxrwx. 1 root root 9 2026-11-20 08:41 vg0-lv0 -> ../dm-1\n")


def _multipath_sc(listing=LS_SYSTEMD, mapper=MAPPER, units=None):
    systemd = section("/bin/ls -alR /etc/systemd/", listing) if listing is not None else ""
    if units is not None:
        systemd += section("/bin/systemctl --no-pager --all list-units", units)
    files = {"systemd.txt": systemd,
             "fs-diskio.txt": section("/bin/ls -l --time-style=long-iso /dev/mapper/", mapper) if mapper is not None
             else ""}
    return SupportConfig(files)


def test_multipath_state_reads_enablement_maps_and_units():
    out = parse_multipath_state(_multipath_sc(units="UNIT LOAD ACTIVE SUB\nx.service loaded active running\n\n"
                                                    "120345 loaded units listed.\n"))
    assert out == {"multipathd_enabled": True, "multipath_maps": 2, "systemd_units": 120345}


def test_multipath_state_disabled_and_absent_sections():
    listing = "/etc/systemd/system:\n-rw-r--r--   1 root root  732 Nov 10 12:22 multipathd.service\n"
    out = parse_multipath_state(_multipath_sc(listing=listing, mapper="total 0\n",
                                              units="Failed to connect to system scope bus via local transport"))
    assert out == {"multipathd_enabled": False, "multipath_maps": 0}  # no unit count without a system bus
    assert parse_multipath_state(_multipath_sc(listing=None, mapper=None)) == {}


def test_read_node_keeps_only_the_sandboxes_of_oom_killed_pods(tmp_path):
    base = tmp_path / "node-a"
    (base / "logs").mkdir(parents=True)
    (base / "logs" / "kernel.log").write_text(kernel_log([OOM_GLOBAL]))
    (base / "logs" / "containerd.log").write_text("\n".join(
        'time="2026-10-02T09:35:17Z" msg="RunPodSandbox for name:\\"virt-launcher-%s-abcde\\"  uid:\\"%s\\"  '
        'namespace:\\"ns1\\""' % (vm, uid) for vm, uid in (("vm1", UID), ("vm2", "0" * 8 + "-0000-0000-0000-" + "0" * 12))))
    tree = NodeTree("node-a")
    for rel in ("logs/kernel.log", "logs/containerd.log"):
        path = str(base / rel)
        tree.add(rel, os.path.getsize(path), lambda p=path: open(p, "rb"))
    facts, errors = read_node(tree, "2026-11-26T07:07:50Z")
    assert not errors
    assert facts["launcher_sandboxes"] == {UID: "ns1/virt-launcher-vm1-abcde"}
    assert facts["runtime_erofs"]["count"] == 0
    assert facts["kernel_oom_kills"][0]["pod_uid"] == UID


def test_slim_launcher_pod_keeps_uid_and_times_when_present():
    pod = {"metadata": {"name": "virt-launcher-vm1-abcde", "namespace": "ns", "uid": UID,
                        "creationTimestamp": "2026-11-30T08:00:00Z", "labels": {"kubevirt.io": "virt-launcher"}},
           "spec": {}, "status": {"phase": "Running"}}
    meta = slim_launcher_pod(pod)["metadata"]
    assert meta["uid"] == UID and meta["creationTimestamp"] == "2026-11-30T08:00:00Z"
    assert "deletionTimestamp" not in meta


def _vm(name, ns="ns"):
    return {"metadata": {"name": name, "namespace": ns}, "spec": {"runStrategy": "Always", "template": {"spec": {
        "domain": {"cpu": {"cores": 1}, "memory": {"guest": "1Gi"}, "devices": {}}}}},
            "status": {"printableStatus": "Running"}}


def _vmi(name, uid, ns="ns", **meta):
    m = {"name": name, "namespace": ns, "uid": uid}
    m.update(meta)
    return {"metadata": m, "spec": {"domain": {}}, "status": {"phase": "Running", "nodeName": "node-a",
                                                             "migrationState": {"migrationConfiguration": {
                                                                 "allowAutoConverge": False, "allowPostCopy": False}}}}


def _pod(name, uid, vmi_uid, vm, ns="ns"):
    return slim_launcher_pod({"metadata": {"name": name, "namespace": ns, "uid": uid,
                                           "creationTimestamp": "2026-11-30T08:00:00Z",
                                           "labels": {"kubevirt.io/created-by": vmi_uid, "vm.kubevirt.io/name": vm}},
                              "spec": {"nodeName": "node-a"}, "status": {"phase": "Running"}})


def test_model_carries_launcher_pod_uids_vmi_fields_and_orphan_pods():
    from harvester_reports.config import DEFAULTS
    from harvester_reports.model import build_model
    from harvester_reports.snapshot import Snapshot
    snap = Snapshot(source="bundle")
    snap.add("VirtualMachine", [_vm("vm1"), _vm("vm2")])
    snap.add("VirtualMachineInstance", [_vmi("vm1", "vmi-1"), _vmi("vm2", "vmi-2", deletionTimestamp="2026-11-30T07:00:00Z",
                                                                   finalizers=["kubevirt.io/foregroundDeleteVirtualMachine"])])
    snap.add("LauncherPod", [_pod("virt-launcher-vm1-abcde", "pod-1", "vmi-1", "vm1"),
                             _pod("virt-launcher-vm3-fghij", "pod-3", "vmi-gone", "vm3")])
    vms, facts = build_model(snap, DEFAULTS)
    by = {vm.name: vm for vm in vms}
    assert by["vm1"].vmi_uid == "vmi-1" and by["vm1"].launcher_pod_uids == ["pod-1"]
    assert by["vm1"].migration_config == {"allowAutoConverge": False, "allowPostCopy": False}
    assert by["vm2"].vmi_deletion_timestamp == "2026-11-30T07:00:00Z"
    assert by["vm2"].vmi_finalizers == ["kubevirt.io/foregroundDeleteVirtualMachine"]
    assert [p["name"] for p in facts.orphan_launcher_pods] == ["virt-launcher-vm3-fghij"]


def test_orphan_launcher_pods_unknown_without_vmis():
    from harvester_reports.config import DEFAULTS
    from harvester_reports.model import build_model
    from harvester_reports.snapshot import Snapshot
    snap = Snapshot(source="bundle")
    snap.add("VirtualMachine", [_vm("vm1")])
    snap.add("LauncherPod", [_pod("virt-launcher-vm1-abcde", "pod-1", "vmi-1", "vm1")])
    _, facts = build_model(snap, DEFAULTS)
    assert facts.orphan_launcher_pods is None
