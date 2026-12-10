"""0.13.0 lot A: upgrade readiness rules. Each rule: finding, pass, na (kind not read) and at least one
false-positive guard taken from the upstream notes."""
import copy

import pytest

from bundle_ext import extended_bundle, obj
from harvester_reports import audit
from harvester_reports.config import DEFAULTS, merge_config
from harvester_reports.model import ClusterFacts
from harvester_reports.rules.base import all_rules
from harvester_reports.rules.upgrade_rules import UPGRADE_RULES, is_dev_version
from harvester_reports.snapshot import slim_items

RULES = {r.id: r for r in UPGRADE_RULES}
REF = "2026-12-07T08:00:00Z"
RECENT = "2026-12-07T07:00:00Z"  # 1 hour before the capture
OLD = "2026-12-04T08:00:00Z"  # 3 days before


def run(rule_id, facts, cfg=None):
    return RULES[rule_id].check_fleet([], facts, cfg or DEFAULTS)


def facts(version="v1.9.1", **kinds):
    f = ClusterFacts(version=version, collected_at=REF)
    for kind, items in kinds.items():
        f.set_kind(kind, slim_items(kind, items))
    return f


def upgrade(state="UpgradingNodes", nodes=None, updated=OLD, cleanup=None, version="v1.9.1", completed=None,
            name="hvst-upgrade-x"):
    u = obj("HarvesterUpgrade")
    labels = {"harvesterhci.io/latestUpgrade": "true", "harvesterhci.io/upgradeState": state}
    if cleanup is not None:
        labels["harvesterhci.io/upgradeCleanup"] = cleanup
    u["metadata"].update(name=name, labels=labels, creationTimestamp="2026-12-01T00:00:00Z")
    u["spec"]["version"] = version
    conds = [{"type": "Completed", "status": completed or "Unknown"}]
    if updated:
        conds.append({"type": "SystemServicesUpgraded", "status": "True", "lastUpdateTime": updated})
        if completed:
            conds[0]["lastUpdateTime"] = updated
    u["status"]["conditions"] = conds
    u["status"]["nodeStatuses"] = nodes if nodes is not None else {"a": {"state": "Succeeded"},
                                                                    "b": {"state": "Pre-draining"}}
    return u


def statuses(result):
    f, c = result
    return [x.severity for x in f], c


def test_every_lot_a_rule_is_registered_and_an_upgrade_blocker():
    ids = {r.id for r in all_rules()}
    assert set(RULES) <= ids
    assert all(r.upgrade_blocker and r.scope == "cluster" and r.references and r.fix for r in UPGRADE_RULES)
    assert "HOST-NIC-NAME-UNPINNED" not in ids  # left out of 0.13.0, see the CHANGELOG


def test_config_keys_have_defaults_and_validate():
    for key in ("upgrade_stall_hours", "upgrade_stall_hours_per_node", "cert_expiry_warn_days",
                "upgrade_cleanup_grace_hours"):
        assert isinstance(DEFAULTS[key], (int, float))
    assert merge_config({"cert_expiry_warn_days": 10})["cert_expiry_warn_days"] == 10


def test_healthy_fixture_bundle_gives_no_lot_a_finding(tmp_path):
    result = audit(bundle=extended_bundle(tmp_path), cluster_name="demo")
    c = result.clusters[0]
    assert not [f for f in c.findings if f.rule_id in RULES]
    for rid in RULES:
        assert sum(c.counts[rid].values()) >= 1, rid


def test_every_rule_is_na_when_nothing_was_read():
    f = ClusterFacts(collected_at=REF)  # no kind, no setting, no version, no events
    for rid in RULES:
        findings, c = run(rid, f)
        assert not findings and not c["pass"] and c["na"] >= 1, rid


# --- UPGRADE-STALLED ---------------------------------------------------------------------------

def test_stalled_upgrade_names_the_phase_and_the_node():
    (sev,), c = statuses(run("UPGRADE-STALLED", facts(HarvesterUpgrade=[upgrade()])))
    assert sev == "critical" and c["finding"] == 1
    detail = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[upgrade()]))[0][0].detail
    assert "UpgradingNodes" in detail and "b (Pre-draining)" in detail and "3 days" in detail


def test_upgrade_moving_or_finished_passes_and_not_read_is_na():
    assert statuses(run("UPGRADE-STALLED", facts(HarvesterUpgrade=[upgrade(updated=RECENT)])))[0] == []
    done = upgrade(state="Succeeded", completed="True", nodes={"a": {"state": "Succeeded"}})
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[done]))[1]["pass"] == 1
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[]))[1]["pass"] == 1
    assert run("UPGRADE-STALLED", facts())[1]["na"] == 1


def test_large_cluster_gets_time_per_node():
    nodes = {"n%d" % i: {"state": "Succeeded"} for i in range(9)}
    nodes["n9"] = {"state": "Pre-draining"}
    u = upgrade(nodes=nodes, updated="2026-12-06T17:00:00Z")  # 15 hours, 10 nodes x 2 h allowed
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u]))[1]["pass"] == 1
    u = upgrade(nodes=nodes, updated="2026-12-06T07:00:00Z")  # 25 hours
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u]))[1]["finding"] == 1


PAUSED = {"state": "Node-upgrade paused", "reason": "AdministrativelyPaused"}
PAUSE_KEY = "harvesterhci.io/node-upgrade-pause-map"


def paused_upgrade(nodes, changed=None, **kw):
    """An upgrade with a node pause map, written by kubectl patch at `changed` (managedFields)."""
    u = upgrade(nodes=nodes, **kw)
    u["metadata"]["annotations"] = {PAUSE_KEY: '{"b": "pause", "a": "unpause"}'}
    if changed:
        u["metadata"]["managedFields"] = [
            {"manager": "kubectl-annotate", "operation": "Update", "time": "2026-12-01T00:10:00Z",
             "fieldsV1": {"f:metadata": {"f:annotations": {"f:other": {}}}}},
            {"manager": "kubectl-patch", "operation": "Update", "time": changed,
             "fieldsV1": {"f:metadata": {"f:annotations": {"f:" + PAUSE_KEY: {}}}}}]
    return u


def test_paused_only_upgrade_is_critical_and_names_the_pause_age():
    nodes = {"a": {"state": "Succeeded"}, "b": dict(PAUSED)}
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[paused_upgrade(nodes, changed="2026-12-03T08:00:00Z")]))
    assert f.severity == "critical" and "not done" not in f.detail
    assert "paused" in f.detail and "b" in f.detail and "4 days" in f.detail and "2026-12-03 08:00" in f.detail


def test_paused_upgrade_is_critical_whatever_the_age_and_without_timestamp():
    nodes = {"a": {"state": "Succeeded"}, "b": dict(PAUSED)}
    # a lower bound is rounded down: 4.6 days paused reads "at least 4 days"
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[paused_upgrade(nodes, changed="2026-12-02T18:00:00Z")]))
    assert "at least 4 days" in f.detail
    # paused one hour ago, the upgrade moved 1 hour ago: still critical (a pause during an upgrade is abnormal)
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[paused_upgrade(nodes, changed=RECENT, updated=RECENT)]))
    assert f.severity == "critical" and "1 hours" in f.detail
    # no pause timestamp (live mode drops managedFields): the age is unknown, still critical
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[paused_upgrade(nodes, updated=RECENT)]))
    assert f.severity == "critical" and "pause age unknown" in f.detail
    # a paused node next to a really stuck one: critical, both named
    nodes["c"] = {"state": "Post-draining"}
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[paused_upgrade(nodes)]))
    assert f.severity == "critical" and "c (Post-draining)" in f.detail and "b" in f.detail


def test_paused_upgrade_without_any_other_timestamp_is_still_critical():
    u = paused_upgrade({"b": dict(PAUSED)}, updated=None)
    u["metadata"]["creationTimestamp"] = ""
    (f,), c = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u]))
    assert f.severity == "critical" and c["finding"] == 1


def _plan(name, conditions, applying=()):
    plan = obj("UpgradePlan")
    plan["metadata"]["name"] = name
    plan["metadata"]["namespace"] = "cattle-system"
    plan["metadata"]["labels"] = {"harvesterhci.io/upgrade": "hvst-upgrade-x"}
    plan["status"]["conditions"] = conditions
    plan["status"]["applying"] = list(applying)
    return plan


def test_progressing_multi_node_upgrade_uses_the_per_node_allowance_for_plans():
    # 8 nodes, 7 h in, 3 done, one draining: per-node budget 16 h. The prepare plan resolved at the start and
    # has no Complete condition (older system-upgrade-controller) and applies to no node any more.
    nodes = {"n%d" % i: {"state": "Succeeded" if i < 3 else ("Pre-draining" if i == 3 else "")} for i in range(8)}
    u = upgrade(nodes=nodes, updated="2026-12-07T03:00:00Z")
    u["metadata"]["creationTimestamp"] = "2026-12-07T01:00:00Z"
    p = _plan("hvst-upgrade-x-prepare", [{"type": "LatestResolved", "status": "True",
                                          "lastUpdateTime": "2026-12-07T01:05:00Z"}])
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u], UpgradePlan=[p])) == ([], {"pass": 1, "finding": 0, "na": 0})
    # an incomplete plan with a Complete condition, 7 h old, is within the 16 h per-node allowance too
    p2 = _plan("hvst-upgrade-x-node", [{"type": "Complete", "status": "False",
                                        "lastUpdateTime": "2026-12-07T01:00:00Z"}], applying=["n3"])
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u], UpgradePlan=[p2]))[0] == []
    # a plan without a Complete condition still applying to a node, beyond the allowance, is stuck
    u_old = upgrade(nodes=nodes, updated="2026-12-06T13:00:00Z")
    p3 = _plan("hvst-upgrade-x-node", [{"type": "LatestResolved", "status": "True",
                                        "lastUpdateTime": "2026-12-06T13:00:00Z"}], applying=["n3"])
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u_old], UpgradePlan=[p3]))
    assert "hvst-upgrade-x-node" in f.detail


def test_plan_without_progress_is_reported():
    plan = obj("UpgradePlan")
    plan["metadata"]["name"] = "hvst-upgrade-x-prepare"
    plan["metadata"]["labels"] = {"harvesterhci.io/upgrade": "hvst-upgrade-x", "harvesterhci.io/upgradeComponent": "node"}
    plan["status"]["conditions"] = [{"type": "Complete", "status": "False", "lastUpdateTime": "2026-12-06T20:00:00Z"}]
    u = upgrade(state="PreparingNodes", updated="2026-12-06T20:00:00Z", nodes={})  # 12 h > 6 h
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u], UpgradePlan=[plan]))
    assert f.severity == "critical" and "hvst-upgrade-x-prepare" in f.detail
    # a completed plan of another upgrade does not count
    plan["metadata"]["labels"]["harvesterhci.io/upgrade"] = "other"
    (f,), _ = run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u], UpgradePlan=[plan]))
    assert "plans" not in f.detail


def test_upgrade_without_any_timestamp_is_na():
    u = upgrade(updated=None)
    u["metadata"]["creationTimestamp"] = ""
    assert run("UPGRADE-STALLED", facts(HarvesterUpgrade=[u]))[1]["na"] == 1


# --- CLUSTER-RECONCILE-PAUSED ------------------------------------------------------------------

def _capi(paused, name="local", ns="fleet-local"):
    x = obj("CapiCluster", spec={"paused": paused})
    x["metadata"].update(name=name, namespace=ns)
    return x


def test_paused_local_cluster_is_a_warning_and_critical_during_an_upgrade():
    f = facts(CapiCluster=[_capi(True)], FleetCluster=[obj("FleetCluster")])
    (finding,), c = run("CLUSTER-RECONCILE-PAUSED", f)
    assert finding.severity == "warning" and c == {"pass": 1, "finding": 1, "na": 0}
    f = facts(CapiCluster=[_capi(True)], HarvesterUpgrade=[upgrade()])
    assert run("CLUSTER-RECONCILE-PAUSED", f)[0][0].severity == "critical"


def test_unpaused_passes_other_clusters_ignored_and_not_read_is_na():
    f = facts(CapiCluster=[_capi(False), _capi(True, "guest", "fleet-default")], FleetCluster=[obj("FleetCluster")])
    assert run("CLUSTER-RECONCILE-PAUSED", f) == ([], {"pass": 2, "finding": 0, "na": 0})
    assert run("CLUSTER-RECONCILE-PAUSED", facts())[1]["na"] == 2


# --- CERT-EXPIRY -------------------------------------------------------------------------------

def _cert_event(message, node="node-a", reason="CertificateExpirationWarning"):
    return {"namespace": "default", "reason": reason, "kind": "Node", "name": node, "count": 1,
            "first": RECENT, "last": RECENT, "message": message, "component": "certmonitor"}


MSG = ("Node certificates require attention - restart rke2 on this node to trigger automatic rotation: "
       "kube-apiserver/client-kube-apiserver.crt: certificate CN=system:kube-apiserver %s")


def _cert_facts(events, ssl=None, namespaces=None):
    f = facts()
    f.warning_events = events
    f.event_namespaces = namespaces
    f.ssl_certificate = ssl if ssl is not None else {"set": False, "readable": False, "not_after": ""}
    return f


def test_expired_and_close_certificates():
    f = _cert_facts([_cert_event(MSG % "expired at 2026-12-03T10:00:00Z"),
                     _cert_event(MSG % "will expire within 120 days at 2026-12-17T10:00:00Z", node="node-b")])
    findings, c = run("CERT-EXPIRY", f)
    assert [(x.target, x.severity) for x in findings] == [("node/node-a", "critical"), ("node/node-b", "warning")]
    assert "expired at 2026-12-03" in findings[0].detail and c["pass"] == 1  # no custom ssl certificate


def test_certificate_far_from_expiry_passes():
    # the certmonitor warns 120 days ahead and RKE2 renews at the next restart: 90 days is not a problem
    f = _cert_facts([_cert_event(MSG % "will expire within 120 days at 2027-03-07T10:00:00+01:00")])
    assert run("CERT-EXPIRY", f) == ([], {"pass": 2, "finding": 0, "na": 0})


def test_unreadable_event_is_a_warning_and_ca_events_count():
    f = _cert_facts([_cert_event("Certificate Authority certificates require attention", reason="CACertificateExpirationWarning")])
    (x,), _ = run("CERT-EXPIRY", f)
    assert x.severity == "warning" and "not readable" in x.detail


def test_no_certificate_event_proves_nothing():
    assert run("CERT-EXPIRY", _cert_facts([]))[1] == {"pass": 1, "finding": 0, "na": 1}
    # the default namespace, where the certmonitor writes, was not collected by the bundle
    f = _cert_facts([_cert_event(MSG % "expired at 2026-12-03T10:00:00Z")], namespaces=["harvester-system"])
    assert run("CERT-EXPIRY", f) == ([], {"pass": 1, "finding": 0, "na": 1})
    assert run("CERT-EXPIRY", facts())[1] == {"pass": 0, "finding": 0, "na": 2}


@pytest.mark.parametrize("not_after,expected", [("2026-12-01T00:00:00Z", "critical"), ("2026-12-20T00:00:00Z", "warning"),
                                                ("2027-06-01T00:00:00Z", None)])
def test_ssl_certificate_expiry(not_after, expected):
    f = _cert_facts([], ssl={"set": True, "readable": True, "not_after": not_after})
    findings, c = run("CERT-EXPIRY", f)
    assert [x.severity for x in findings] == ([expected] if expected else [])
    if expected:
        assert findings[0].target == "settings/ssl-certificates"


def test_ssl_certificate_set_but_unreadable_is_na():
    f = _cert_facts([], ssl={"set": True, "readable": False, "not_after": ""})
    assert run("CERT-EXPIRY", f)[1] == {"pass": 0, "finding": 0, "na": 2}


def test_threshold_is_configurable():
    f = _cert_facts([], ssl={"set": True, "readable": True, "not_after": "2026-12-20T00:00:00Z"})
    assert run("CERT-EXPIRY", f, merge_config({"cert_expiry_warn_days": 7}))[0] == []


# --- MANAGEDCHART-NOT-READY --------------------------------------------------------------------

def _bundle(name, summary, helm=True):
    b = obj("FleetBundle")
    b["metadata"]["name"] = name
    b["status"]["summary"] = summary
    if not helm:
        b["spec"].pop("helm")
    return b


def test_modified_harvester_bundle_and_helm_bundle_not_ready():
    mcc = _bundle("mcc-harvester", {"desiredReady": 1, "ready": 0, "modified": 1,
                                    "nonReadyResources": [{"name": "fleet-local/local", "bundleState": "Modified"}]})
    findings, c = run("MANAGEDCHART-NOT-READY", facts(FleetBundle=[mcc, _bundle("mcc-x", {"desiredReady": 1, "ready": 0})]))
    assert [(x.target, x.severity) for x in findings] == [("bundle/fleet-local/mcc-harvester", "warning"),
                                                          ("bundle/fleet-local/mcc-x", "warning")]
    assert "modified 1" in findings[0].detail and "fleet-local/local Modified" in findings[0].detail
    f = facts(FleetBundle=[mcc], HarvesterUpgrade=[upgrade()])
    assert run("MANAGEDCHART-NOT-READY", f)[0][0].severity == "critical"


def test_ready_bundles_pass_and_not_read_is_na():
    ok = facts(FleetBundle=[obj("FleetBundle"), _bundle("fleet-agent-local", {"desiredReady": 1, "ready": 0}, helm=False),
                            _bundle("mcc-y", {})])  # no ready counter written: not the pre-check's ready == 0
    assert run("MANAGEDCHART-NOT-READY", ok) == ([], {"pass": 2, "finding": 0, "na": 0})
    assert run("MANAGEDCHART-NOT-READY", facts())[1]["na"] == 1
    assert run("MANAGEDCHART-NOT-READY", facts(FleetBundle=[]))[1]["na"] == 1  # no mcc-harvester to judge


def test_helm_bundle_that_targets_no_cluster_passes():
    # desiredReady 0, ready 0: the bundle has no target, nothing is not ready ("ready 0 of 0")
    f = facts(FleetBundle=[_bundle("mcc-harvester", {"desiredReady": 1, "ready": 1}),
                           _bundle("some-helm", {"desiredReady": 0, "ready": 0})])
    assert run("MANAGEDCHART-NOT-READY", f) == ([], {"pass": 2, "finding": 0, "na": 0})


# --- LONGHORN-EXPANSION-ERROR ------------------------------------------------------------------

def _engine(name="pvc-0001-e-0", error="", size="10737418240", current="10737418240", failed=""):
    return obj("LonghornEngine", metadata=dict(obj("LonghornEngine")["metadata"], name=name),
               spec=dict(obj("LonghornEngine")["spec"], volumeSize=size),
               status={"lastExpansionError": error, "currentSize": current, "lastExpansionFailedAt": failed})


def test_expansion_error_is_reported_once_per_volume():
    e1 = _engine(error="cannot expand", failed="2026-12-01T10:00:00Z")
    e2 = _engine(name="pvc-0001-e-1", error="older", failed="2026-11-01T10:00:00Z")
    (f,), c = run("LONGHORN-EXPANSION-ERROR", facts(LonghornEngine=[e1, e2]))
    assert f.target == "volume/pvc-0001" and f.severity == "warning" and "cannot expand" in f.detail
    assert c["finding"] == 1


def test_shrink_or_upgrade_makes_it_critical():
    e = _engine(error="the expected size 5 of engine x should not be smaller than the current size 10",
                size="5368709120")
    assert run("LONGHORN-EXPANSION-ERROR", facts(LonghornEngine=[e]))[0][0].severity == "critical"
    f = facts(LonghornEngine=[_engine(error="boom")], HarvesterUpgrade=[upgrade()])
    assert run("LONGHORN-EXPANSION-ERROR", f)[0][0].severity == "critical"


def test_empty_or_null_error_passes_and_not_read_is_na():
    # real bundles write the absent error as the string "null"
    assert run("LONGHORN-EXPANSION-ERROR", facts(LonghornEngine=[_engine(error="null"), _engine(name="b", error="")])) \
        == ([], {"pass": 1, "finding": 0, "na": 0})
    assert run("LONGHORN-EXPANSION-ERROR", facts())[1]["na"] == 1
    assert run("LONGHORN-EXPANSION-ERROR", facts(LonghornEngine=[]))[1]["pass"] == 1  # no volume at all
    # one cluster-level pass, like the other cluster rules, however many volumes
    many = [obj("LonghornEngine", spec=dict(obj("LonghornEngine")["spec"], volumeName="v%d" % i)) for i in range(5)]
    assert run("LONGHORN-EXPANSION-ERROR", facts(LonghornEngine=many))[1] == {"pass": 1, "finding": 0, "na": 0}


# --- CRD-ORPHANED-KNOWN ------------------------------------------------------------------------

def _crd(name="volumeremotebackups.harvesterhci.io", owned=True):
    c = obj("CustomResourceDefinition")
    c["metadata"]["name"] = name
    if not owned:
        c["metadata"]["labels"], c["metadata"]["annotations"] = {}, {}
    return c


def test_known_crd_before_its_version_or_without_owner():
    (f,), _ = run("CRD-ORPHANED-KNOWN", facts("v1.7.2", CustomResourceDefinition=[_crd()]))
    assert f.severity == "warning" and "before v1.8.0" in f.detail
    (f,), _ = run("CRD-ORPHANED-KNOWN", facts("v1.9.1", CustomResourceDefinition=[_crd(owned=False)]))
    assert "not owned" in f.detail


def test_known_crd_owned_on_a_recent_version_passes():
    crds = [_crd(), _crd("volumeremoterestores.harvesterhci.io"), obj("CustomResourceDefinition")]
    assert run("CRD-ORPHANED-KNOWN", facts("v1.9.1", CustomResourceDefinition=crds)) == ([], {"pass": 2, "finding": 0, "na": 0})
    assert run("CRD-ORPHANED-KNOWN", facts("v1.7.2", CustomResourceDefinition=[]))[1]["pass"] == 2
    assert run("CRD-ORPHANED-KNOWN", facts())[1]["na"] == 1


def test_crd_created_by_an_upgrade_in_progress_is_expected():
    # the harvester-crd chart is upgraded first (PR 8567): during an upgrade to 1.8 the CRDs appear early
    f = facts("v1.7.2", CustomResourceDefinition=[_crd()], HarvesterUpgrade=[upgrade(version="v1.8.0")])
    assert run("CRD-ORPHANED-KNOWN", f)[0] == []
    assert run("CRD-ORPHANED-KNOWN", facts(None, CustomResourceDefinition=[_crd()]))[1]["na"] == 1


# --- HARVESTER-DEV-BUILD -----------------------------------------------------------------------

@pytest.mark.parametrize("version,dev", [("v1.2-head", True), ("f024f49a", True), ("v1.8.0-abc1234-head", False),
                                         ("v01.2.3", True), ("v1.9.0-rc3", False), ("v1.8.2", False), ("1.8.2", False),
                                         ("v1.8.2+build.1", False)])
def test_dev_version_follows_strict_semver(version, dev):
    assert is_dev_version(version) is dev


def test_dev_build_finding_pass_na():
    (f,), _ = run("HARVESTER-DEV-BUILD", facts("v1.8-head"))
    assert f.severity == "warning" and "v1.8-head" in f.detail
    assert run("HARVESTER-DEV-BUILD", facts("v1.9.0-rc3"))[1]["pass"] == 1  # a pre-release is not a dev build
    assert run("HARVESTER-DEV-BUILD", facts(None))[1]["na"] == 1


# --- SYSTEM-PODS-UNHEALTHY ---------------------------------------------------------------------

def _pod(name, ns="cattle-system", reason="ContainersNotReady", status="False", labels=None, owner="x-0123456789",
         phase="Running"):
    p = copy.deepcopy(obj("SystemPod"))
    p["metadata"].update(name=name, namespace=ns, labels=labels or {},
                         ownerReferences=[{"kind": "ReplicaSet", "name": owner, "uid": "u"}])
    p["status"]["phase"] = phase
    p["status"]["conditions"] = [{"type": "Ready", "status": status, "reason": reason}]
    p["status"]["containerStatuses"][0]["restartCount"] = 4
    return p


def test_not_ready_pods_grouped_per_namespace():
    pods = [_pod("agent-1"), _pod("agent-2"), obj("SystemPod")]
    (f,), c = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=pods))
    assert f.target == "namespace/cattle-system" and f.severity == "warning"
    assert f.detail.startswith("2 pod(s) not Ready: agent-1 (ContainersNotReady, 4 restarts)")
    assert c == {"pass": 1, "finding": 1, "na": 0}


def test_core_components_are_critical():
    for pod in (_pod("instance-manager-1", "longhorn-system", labels={"longhorn.io/component": "instance-manager"}),
                _pod("virt-handler-x", "harvester-system", labels={"kubevirt.io": "virt-handler"}),
                _pod("harvester-0123456789-abcde", "harvester-system", owner="harvester-0123456789"),
                _pod("longhorn-manager-x", "longhorn-system", labels={"app": "longhorn-manager"})):
        (f,), _ = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[pod]))
        assert f.severity == "critical" and ", core" in f.detail, pod["metadata"]["name"]


def test_completed_and_pending_pods_pass_and_not_read_is_na():
    pods = [_pod("helm-install-x", "kube-system", reason="PodCompleted", phase="Succeeded"),
            _pod("pending", "kube-system", status="True")]
    pods[1]["status"]["conditions"] = [{"type": "PodScheduled", "status": "False"}]  # no Ready condition yet
    assert run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=pods)) == ([], {"pass": 1, "finding": 0, "na": 0})
    assert run("SYSTEM-PODS-UNHEALTHY", facts())[1]["na"] == 1
    # a bundle whose pod files were not collected reads as an empty list: never "all pods Ready"
    assert run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=[]))[1]["na"] == 1


def test_detail_stays_short_on_many_pods():
    pods = [_pod("p-%02d" % i) for i in range(30)]
    (f,), _ = run("SYSTEM-PODS-UNHEALTHY", facts(SystemPod=pods))
    assert "30 pod(s)" in f.detail and "and 25 more" in f.detail and len(f.detail) < 400


# --- INGRESS-NGINX-LEFTOVER --------------------------------------------------------------------

def _chart(name):
    c = obj("HelmChart")
    c["metadata"]["name"] = name
    return c


def _class(name):
    c = obj("IngressClass")
    c["metadata"]["name"] = name
    return c


def test_nginx_next_to_traefik_on_19():
    f = facts("v1.9.1", HelmChart=[_chart("rke2-ingress-nginx"), _chart("rke2-traefik")], IngressClass=[_class("traefik")])
    (x,), _ = run("INGRESS-NGINX-LEFTOVER", f)
    assert x.severity == "critical" and "HelmChart rke2-ingress-nginx" in x.detail
    f = facts("v1.9.0", HelmChart=[_chart("rke2-traefik")], IngressClass=[_class("nginx"), _class("traefik")],
              HarvesterUpgrade=[upgrade(version="v1.9.0")])
    assert run("INGRESS-NGINX-LEFTOVER", f)[0][0].severity == "warning"  # the upgrade may still remove it


def test_nginx_before_19_or_alone_passes_and_unknown_is_na():
    both = dict(HelmChart=[_chart("rke2-ingress-nginx"), _chart("rke2-traefik")], IngressClass=[_class("nginx")])
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.8.2", **both))[1]["pass"] == 1
    # an upgrade-toolkit upgrade keeps nginx without Traefik (issue 12363): not a leftover
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.9.1", IngressClass=[_class("nginx")], HelmChart=[]))[1]["pass"] == 1
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.9.1", HelmChart=[_chart("rke2-traefik")], IngressClass=[]))[1]["pass"] == 1
    # one side not read and the other shows no leftover: the unread side could hold it, not a pass
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.9.1", IngressClass=[_class("nginx")]))[1]["na"] == 1
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.9.1", HelmChart=[_chart("rke2-traefik")]))[1]["na"] == 1
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.9-head", **both))[1]["na"] == 1
    assert run("INGRESS-NGINX-LEFTOVER", facts("v1.9.1"))[1]["na"] == 1


# --- UPGRADE-CLEANUP-PENDING -------------------------------------------------------------------

def test_cleanup_pending_long_after_the_end():
    u = upgrade(state="Succeeded", completed="True", cleanup="Pending", updated=OLD)
    (f,), _ = run("UPGRADE-CLEANUP-PENDING", facts(HarvesterUpgrade=[u]))
    assert f.severity == "warning" and "Pending" in f.detail and "3 days" in f.detail


def test_cleanup_recent_or_done_passes():
    recent = upgrade(state="Succeeded", completed="True", cleanup="Pending", updated=RECENT)
    assert run("UPGRADE-CLEANUP-PENDING", facts(HarvesterUpgrade=[recent]))[1]["pass"] == 1
    done = upgrade(state="Succeeded", completed="True", cleanup="Succeeded", updated=OLD)
    assert run("UPGRADE-CLEANUP-PENDING", facts(HarvesterUpgrade=[done]))[1]["pass"] == 1
    assert run("UPGRADE-CLEANUP-PENDING", facts(HarvesterUpgrade=[upgrade()]))[1]["pass"] == 1  # still running


def test_cleanup_label_absent_or_no_time_is_na():
    # versions that predate the label: unknown, never a finding
    old = upgrade(state="Succeeded", completed="True", updated=OLD)
    assert run("UPGRADE-CLEANUP-PENDING", facts(HarvesterUpgrade=[old]))[1]["na"] == 1
    no_time = upgrade(state="Succeeded", completed="True", cleanup="Pending", updated=None)
    assert run("UPGRADE-CLEANUP-PENDING", facts(HarvesterUpgrade=[no_time]))[1]["na"] == 1
    assert run("UPGRADE-CLEANUP-PENDING", facts())[1]["na"] == 1


def test_slim_upgrade_and_plan_keep_the_update_time():
    (u,) = slim_items("HarvesterUpgrade", [upgrade()])
    assert u["status"]["conditions"][1]["lastUpdateTime"] == OLD
    (p,) = slim_items("UpgradePlan", [obj("UpgradePlan", metadata=dict(obj("UpgradePlan")["metadata"],
                                                                       labels={"harvesterhci.io/upgrade": "u", "x": "y"}))])
    assert p["metadata"]["labels"] == {"harvesterhci.io/upgrade": "u"}
    assert p["status"]["conditions"][0]["lastUpdateTime"]
