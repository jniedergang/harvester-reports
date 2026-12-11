"""0.14.0 lot S: LONGHORN-HOTPLUG-ORPHAN, from the KubeVirt hotplug attachment pods (hp-volume-*, label
kubevirt.io=hotplug-disk) of the VM namespaces, a new optional kind read from the pods already listed."""
import copy

from bundle_ext import HEALTHY, extended_bundle, live_responses, obj
from harvester_reports import audit
from harvester_reports.config import DEFAULTS, merge_config
from harvester_reports.model import ClusterFacts
from harvester_reports.rules.longhorn_rules import LONGHORN_RULES
from harvester_reports.snapshot import slim_items, slim_launcher_pod
from harvester_reports.sources.bundle import load_bundle
from harvester_reports.sources.live import load_live
from test_live import fake_runner_factory

RULE = next(r for r in LONGHORN_RULES if r.id == "LONGHORN-HOTPLUG-ORPHAN")
REF = "2026-11-30T09:15:00Z"
LAUNCHER = "virt-launcher-linux-app-bbbbb"


def hp(name="hp-volume-abcde", ns="demo", owner=LAUNCHER, phase="Running", created="2026-11-30T08:00:00Z",
       claims=("vol-a",), unschedulable=False):
    p = copy.deepcopy(obj("HotplugPod"))
    p["metadata"].update(name=name, namespace=ns, creationTimestamp=created)
    p["metadata"]["ownerReferences"] = [{"kind": "Pod", "name": owner, "uid": "u-" + owner}] if owner else []
    p["spec"]["volumes"] = [{"name": c, "persistentVolumeClaim": {"claimName": c}} for c in claims] + [
        {"name": "hotplug-disks", "emptyDir": {}}]
    p["status"]["phase"] = phase
    if unschedulable:
        p["status"]["conditions"] = [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]
    return p


def launcher(name=LAUNCHER, ns="demo"):
    return slim_launcher_pod({"metadata": {"name": name, "namespace": ns, "labels": {"kubevirt.io": "virt-launcher"}},
                              "spec": {"nodeName": "node-a"}, "status": {"phase": "Running"}})


def facts(pods, launchers=(launcher(),), pvcs=("vol-a",), pvc_read=True):
    f = ClusterFacts(collected_at=REF)
    f.set_kind("HotplugPod", slim_items("HotplugPod", pods))
    if launchers is not None:
        f.set_kind("LauncherPod", list(launchers))
    if pvc_read:
        f.set_kind("PersistentVolumeClaim", [{"metadata": {"namespace": "demo", "name": c}} for c in pvcs])
    return f


def run(f, cfg=DEFAULTS):
    return RULE.check_fleet([], f, cfg)


def test_healthy_hotplug_pod_passes():
    assert run(facts([hp()])) == ([], {"pass": 1, "finding": 0, "na": 0})
    assert run(facts([])) == ([], {"pass": 1, "finding": 0, "na": 0})


def test_owner_launcher_pod_gone_is_an_orphan():
    (f,), c = run(facts([hp(owner="virt-launcher-gone-zzzzz")]))
    assert f.severity == "warning" and f.target == "longhorn/hotplug-pods" and c["finding"] == 1
    assert "demo/hp-volume-abcde" in f.detail and "owner virt-launcher pod virt-launcher-gone-zzzzz not running" \
        in f.detail
    (f,), _ = run(facts([hp(owner=None)]))
    assert "no owner" in f.detail


def test_long_pending_or_failed_hotplug_pod_with_a_running_owner():
    (f,), _ = run(facts([hp(phase="Pending", unschedulable=True)]))  # 75 minutes before the capture
    assert "Pending for 1 hours (Unschedulable)" in f.detail
    (f,), _ = run(facts([hp(phase="Failed")]))
    assert "Failed" in f.detail


def test_a_young_pending_pod_is_left_out_and_the_gate_is_configurable():
    young = hp(phase="Pending", created="2026-11-30T09:10:00Z")
    assert run(facts([young]))[0] == []
    assert run(facts([young]), merge_config({"longhorn_hotplug_pending_minutes": 1}))[0]


def test_a_finished_pod_of_a_gone_owner_is_harmless():
    assert run(facts([hp(owner="virt-launcher-gone-zzzzz", phase="Succeeded"),
                      hp(name="hp-volume-x", owner="virt-launcher-gone-zzzzz", phase="Failed")]))[0] == []


def test_missing_claim():
    (f,), _ = run(facts([hp(claims=("vol-a", "vol-gone"))]))
    assert "claim vol-gone missing" in f.detail
    # claims not read: that check is skipped, never a finding
    assert run(facts([hp(claims=("vol-gone",))], pvc_read=False))[0] == []


def test_na_when_hotplug_or_launcher_pods_were_not_read():
    assert run(ClusterFacts(collected_at=REF))[1]["na"] == 1
    assert run(facts([hp()], launchers=None))[1]["na"] == 1


def test_detail_is_bounded():
    pods = [hp(name="hp-volume-%03d" % i, owner="virt-launcher-gone-%03d" % i) for i in range(40)]
    (f,), _ = run(facts(pods))
    assert "40 hotplug" in f.detail and "and 30 more" in f.detail


def test_bundle_reads_hotplug_pods_from_the_vm_namespace_pods_file(tmp_path):
    root = extended_bundle(tmp_path)
    snap = load_bundle(root, host_files=False)
    assert [p["metadata"]["name"] for p in snap.objects["HotplugPod"]] == [HEALTHY["HotplugPod"][1][0]["metadata"]["name"]]
    assert snap.objects["LauncherPod"]  # the launcher pods of the same file are still read
    pod = snap.objects["HotplugPod"][0]
    assert pod["spec"]["claims"] == ["win-sql-data"] and "containers" not in pod["spec"]
    result = audit(bundle=root)
    c = result.clusters[0]
    assert c.counts["LONGHORN-HOTPLUG-ORPHAN"] == {"pass": 1, "finding": 0, "na": 0}
    orphan = audit(bundle=extended_bundle(tmp_path / "b", overrides={"HotplugPod": [hp(owner="virt-launcher-gone-zzzzz",
                                                                                      claims=("win-sql-data",))]}))
    assert [f.rule_id for f in orphan.clusters[0].findings if f.rule_id == "LONGHORN-HOTPLUG-ORPHAN"]


def test_live_lists_hotplug_pods_with_a_label_selector():
    calls = []
    snap = load_live(guest=False, runner=fake_runner_factory(dict(live_responses(), **{"get nodes ": {"items": []}}),
                                                             calls))
    assert ["get", "pods", "-l", "kubevirt.io=hotplug-disk", "-A", "-o", "json"] in calls
    assert len(snap.objects["HotplugPod"]) == 1
