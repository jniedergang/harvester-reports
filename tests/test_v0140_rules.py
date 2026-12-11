"""0.14.0 lot S: rule changes (Longhorn CSI as a core component and the age gate of SYSTEM-PODS-UNHEALTHY,
the per-node detail of LONGHORN-REBUILD-STALLED, the OOM pods of HOST-KERNEL-ERRORS, nits N3 and N4)."""
import copy

from bundle_ext import extended_bundle, obj
from harvester_reports import audit
from harvester_reports.config import DEFAULTS, merge_config
from harvester_reports.model import ClusterFacts
from harvester_reports.rules.upgrade_rules import UPGRADE_RULES
from harvester_reports.snapshot import slim_items

RULES = {r.id: r for r in UPGRADE_RULES}
REF = "2026-12-07T08:00:00Z"


def run(rule_id, facts, cfg=None, rules=RULES):
    return rules[rule_id].check_fleet([], facts, cfg or DEFAULTS)


def facts(**kinds):
    f = ClusterFacts(version="v1.9.1", collected_at=REF)
    for kind, items in kinds.items():
        f.set_kind(kind, slim_items(kind, items))
    return f


# --- SYSTEM-PODS-UNHEALTHY: Longhorn CSI, age gate (N5) ------------------------------------------

def _pod(name, app=None, ns="longhorn-system", created="2026-12-07T07:00:00Z", restarts=0, ready="False"):
    p = copy.deepcopy(obj("SystemPod"))
    p["metadata"].update(name=name, namespace=ns, labels={"app": app} if app else {},
                         ownerReferences=[{"kind": "ReplicaSet", "name": "x-0123456789", "uid": "u"}])
    if created is None:
        p["metadata"].pop("creationTimestamp", None)
    else:
        p["metadata"]["creationTimestamp"] = created
    p["status"]["conditions"] = [{"type": "Ready", "status": ready, "reason": "ContainersNotReady"}]
    p["status"]["containerStatuses"][0]["restartCount"] = restarts
    return p


CSI = ("csi-attacher", "csi-provisioner", "csi-resizer", "csi-snapshotter", "longhorn-csi-plugin",
       "longhorn-driver-deployer")


def test_longhorn_csi_pods_are_core_components():
    for app in CSI:
        (f,), _ = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[_pod(app + "-abc", app, restarts=5)]))
        assert f.severity == "critical" and ", core" in f.detail, app


def test_a_non_core_longhorn_pod_stays_a_warning():
    (f,), _ = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[_pod("longhorn-ui-abc", "longhorn-ui", restarts=2)]))
    assert f.severity == "warning"


def test_csi_name_in_another_namespace_is_not_core():
    (f,), _ = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[_pod("csi-attacher-x", "csi-attacher",
                                                                  ns="cattle-system", restarts=1)]))
    assert f.severity == "warning"


def test_a_young_pod_without_restart_is_not_counted():
    young = _pod("csi-attacher-new", "csi-attacher", created="2026-12-07T07:58:00Z")  # 2 minutes old
    assert run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[young])) == ([], {"pass": 1, "finding": 0, "na": 0})


def test_a_young_pod_that_already_restarted_is_counted():
    young = _pod("csi-attacher-new", "csi-attacher", created="2026-12-07T07:58:00Z", restarts=1)
    (f,), _ = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[young]))
    assert f.severity == "critical"


def test_age_gate_threshold_is_configurable_and_unknown_age_counts():
    pod = _pod("csi-attacher-new", "csi-attacher", created="2026-12-07T07:50:00Z")  # 10 minutes old
    assert run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[pod]))[0]  # past the default 5 minutes
    cfg = merge_config({"system_pods_min_age_minutes": 15})
    assert run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[pod]), cfg)[0] == []
    nodate = _pod("csi-attacher-new", "csi-attacher", created=None)
    assert run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[nodate]), cfg)[0]


def test_bundle_keeps_the_pod_creation_time(tmp_path):
    pods = [_pod("csi-provisioner-abc", "csi-provisioner", restarts=5)]
    result = audit(bundle=extended_bundle(tmp_path, overrides={"SystemPod": pods}))
    c = result.clusters[0]
    f = [x for x in c.findings if x.rule_id == "SYSTEM-PODS-UNHEALTHY"]
    assert [x.severity for x in f] == ["critical"]
    young = [_pod("csi-provisioner-abc", "csi-provisioner", created="2026-11-30T09:14:00Z")]  # capture 09:15
    result = audit(bundle=extended_bundle(tmp_path / "b", overrides={"SystemPod": young}))
    assert not [x for x in result.clusters[0].findings if x.rule_id == "SYSTEM-PODS-UNHEALTHY"]


# --- LONGHORN-REBUILD-STALLED: replicas stopped while desired running, per node ------------------

def _lh():
    import test_v0130_longhorn_rules as lh
    return lh


def _stopped(name, node, desire="running", failed="2026-11-29T00:00:00Z"):
    r = _lh().replica(name, "vx", "stopped", failed=failed)
    r["spec"].update(nodeID=node, desireState=desire)
    return r


def test_rebuild_detail_counts_replicas_stopped_while_desired_running_per_node():
    lh = _lh()
    e = lh.engine("v1-e-0", "v1", amap=["v1-r-a", "v1-r-x"], modes={"v1-r-a": "RW", "v1-r-x": "ERR"})
    reps = [lh.replica("v1-r-a", "v1"), lh.replica("v1-r-n", "v1", "stopped", created=lh.OLD_REPLACEMENT)]
    reps += [_stopped("a%d" % i, "node-a") for i in range(7)] + [_stopped("b%d" % i, "node-b") for i in range(3)]
    reps += [_stopped("c0", "node-c", desire="stopped")]  # a detached replica: stopped and desired stopped
    f = lh.facts(LonghornEngine=[e], LonghornReplica=reps)
    (finding,), _ = lh.run("LONGHORN-REBUILD-STALLED", f)
    assert "replicas stopped while desired running: 10 on 2 node(s), node-a 7, node-b 3" in finding.detail


def test_rebuild_detail_per_node_is_bounded():
    lh = _lh()
    e = lh.engine("v1-e-0", "v1", amap=["v1-r-a"], modes={"v1-r-a": "RW", "v1-r-x": "ERR"})
    reps = [lh.replica("v1-r-a", "v1"), lh.replica("v1-r-b", "v1"), lh.replica("v1-r-n", "v1", "stopped")]
    reps += [_stopped("n%d-%d" % (n, i), "node-%02d" % n) for n in range(12) for i in range(n + 1)]
    f = lh.facts(LonghornEngine=[e], LonghornReplica=reps)
    (finding,), _ = lh.run("LONGHORN-REBUILD-STALLED", f)
    assert "78 on 12 node(s), node-11 12, node-10 11, node-09 10, node-08 9, node-07 8 and 7 more node(s)" \
        in finding.detail


def test_rebuild_pass_has_no_per_node_detail_and_no_finding_from_it_alone():
    lh = _lh()
    f = lh.facts(LonghornEngine=[], LonghornReplica=[_stopped("a0", "node-a")])
    assert lh.state("LONGHORN-REBUILD-STALLED", f) == "pass"


def test_replica_keeps_its_desired_state():
    r = slim_items("LonghornReplica", [_stopped("a0", "node-a")])[0]
    assert r["spec"]["desireState"] == "running"
