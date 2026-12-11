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
