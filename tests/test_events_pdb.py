"""0.9.0 Kubernetes Warning events and PodDisruptionBudgets: collection (live and bundle), RBAC,
attachment to VMs and hosts, rules EVENTS-WARNINGS and PDB-BLOCKS-DRAIN, report."""
import json
import os
import re
import shutil

import pytest

from conftest import FIXTURE
from harvester_reports import audit, render_html
from harvester_reports.access import check_items, readonly_manifests
from harvester_reports.config import merge_config
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord, _attach_events
from harvester_reports.rules.base import all_rules
from harvester_reports.snapshot import slim_event, slim_pdb
from harvester_reports.sources.live import load_live
from test_live import fake_runner_factory

RULES = {r.id: r for r in all_rules()}
CFG = merge_config({})


def core_event(reason, kind, name, ns="demo", count=1, type_="Warning", last="2026-11-30T09:00:00Z", message="m"):
    return {"apiVersion": "v1", "kind": "Event", "type": type_, "reason": reason, "count": count, "message": message,
            "firstTimestamp": "2026-11-30T08:00:00Z", "lastTimestamp": last, "source": {"component": "kubelet"},
            "involvedObject": {"kind": kind, "name": name, "namespace": ns},
            "metadata": {"namespace": ns, "name": "%s.%x" % (name, count), "managedFields": [{"x": 1}]}}


def pdb(name, ns="demo", allowed=0, expected=1, owners=(), selector=None, min_available=1):
    return {"metadata": {"namespace": ns, "name": name, "ownerReferences": [{"kind": k, "name": "x"} for k in owners],
                         "labels": {"a": "b"}},
            "spec": {"minAvailable": min_available, "selector": {"matchLabels": selector or {"app": name}}},
            "status": {"disruptionsAllowed": allowed, "expectedPods": expected, "currentHealthy": expected,
                       "desiredHealthy": expected, "conditions": [{"type": "DisruptionAllowed"}]}}


def test_slim_event_keeps_only_what_the_report_needs():
    ev = slim_event(dict(core_event("FailedMount", "Pod", "virt-launcher-vm1-abcde", message="x" * 1000)))
    assert set(ev) == {"metadata", "type", "reason", "message", "count", "firstTimestamp", "lastTimestamp",
                       "involvedObject", "source"}
    assert len(ev["message"]) == 300 and "managedFields" not in ev["metadata"]
    # an events.k8s.io shaped event (series, eventTime, regarding, note)
    new = slim_event({"type": "Warning", "reason": "FailedMigration", "note": "boom", "eventTime": "2026-11-30T10:00:00Z",
                      "series": {"count": 7, "lastObservedTime": "2026-11-30T10:05:00Z"},
                      "regarding": {"kind": "VirtualMachineInstance", "name": "vm1", "namespace": "demo"},
                      "metadata": {"namespace": "demo", "name": "e"}})
    assert (new["count"], new["lastTimestamp"], new["message"], new["involvedObject"]["kind"]) == (
        7, "2026-11-30T10:05:00Z", "boom", "VirtualMachineInstance")


def test_slim_pdb():
    p = slim_pdb(pdb("db", owners=("VirtualMachineInstance",)))
    assert p["metadata"] == {"namespace": "demo", "name": "db", "ownerReferences": [{"kind": "VirtualMachineInstance",
                                                                                  "name": "x"}]}
    assert p["status"] == {"disruptionsAllowed": 0, "expectedPods": 1, "currentHealthy": 1, "desiredHealthy": 1}


def test_live_lists_warning_events_only_and_pdbs():
    calls = []
    responses = {"get events --field-selector type=Warning": {"items": [
        core_event("FailedMount", "Pod", "p"), core_event("Scheduled", "Pod", "p", type_="Normal")]},
        "get poddisruptionbudgets.policy": {"items": [pdb("db")]}, "get nodes": {"items": []}}
    snap = load_live(guest=False, runner=fake_runner_factory(responses, calls))
    assert [e["reason"] for e in snap.objects["Event"]] == ["FailedMount"]
    assert snap.objects["PodDisruptionBudget"][0]["metadata"]["name"] == "db"
    assert ["get", "events", "--field-selector", "type=Warning", "-A", "-o", "json"] in calls
    assert all(c[0] == "get" for c in calls)


def test_rbac_role_and_access_check_cover_events_and_pdbs():
    rules = readonly_manifests()[1]["rules"]
    assert {"apiGroups": [""], "resources": ["nodes", "persistentvolumeclaims", "pods", "events"],
            "verbs": ["get", "list"]} in rules
    # events.k8s.io is never read (the core copies are): not granted
    assert not any("events.k8s.io" in r["apiGroups"] for r in rules)
    assert {"apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": ["get", "list"]} in rules
    resources = [i[1] for i in check_items(False, [])]
    assert "events" in resources and "poddisruptionbudgets.policy" in resources


def _yaml_list(items):
    return json.dumps({"apiVersion": "v1", "items": items, "kind": "List"})  # JSON is valid YAML


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "supportbundle_demo_2026-11-30T09-15-00Z"
    shutil.copytree(FIXTURE, str(root))
    ns = root / "yamls" / "namespaced"
    for path, items in (
            (ns / "demo" / "v1" / "events.yaml", [
                core_event("FailedMigration", "VirtualMachineInstance", "win-dc01", count=12),
                core_event("FailedMount", "Pod", "virt-launcher-win-legacy-x7k2p"),
                core_event("FailedAttachVolume", "PersistentVolumeClaim", "win-sql-data"),
                core_event("Started", "Pod", "virt-launcher-win-legacy-x7k2p", type_="Normal")]),
            (ns / "demo" / "events.k8s.io" / "v1" / "events.yaml", [core_event("Duplicate", "Pod", "x")]),
            (ns / "default" / "v1" / "events.yaml", [core_event("NodeNotReady", "Node", "node-b", ns="default")]),
            (ns / "demo" / "policy" / "v1" / "poddisruptionbudgets.yaml", [
                pdb("single-db"), pdb("kubevirt-disruption-budget-abcde", owners=("VirtualMachineInstance",)),
                pdb("web", allowed=1, expected=3)]),
            (ns / "longhorn-system" / "policy" / "v1" / "poddisruptionbudgets.yaml", [
                pdb("instance-manager-0001", ns="longhorn-system",
                    selector={"longhorn.io/component": "instance-manager"})])):
        os.makedirs(str(path.parent), exist_ok=True)
        path.write_text(_yaml_list(items))
    return str(root)


def test_bundle_events_attach_to_vms_and_hosts_and_feed_the_rules(bundle):
    result = audit(bundle=bundle, cluster_name="demo")
    c = result.clusters[0]
    facts = c.cluster
    assert facts.event_namespaces == ["default", "demo"]
    assert sorted(e["reason"] for e in facts.warning_events) == ["FailedAttachVolume", "FailedMigration", "FailedMount",
                                                               "NodeNotReady"]  # Normal and events.k8s.io copies left out
    vms = {vm.name: vm for vm in c.vms}
    assert [e["reason"] for e in vms["win-dc01"].warning_events] == ["FailedMigration"]
    assert [e["reason"] for e in vms["win-legacy"].warning_events] == ["FailedMount"]
    assert [e["reason"] for e in vms["win-sql"].warning_events] == ["FailedAttachVolume"]
    assert vms["linux-app"].warning_events == []
    hosts = {h.name: h for h in facts.hosts}
    assert [e["reason"] for e in hosts["node-b"].warning_events] == ["NodeNotReady"] and hosts["node-a"].warning_events == []
    assert hosts["node-b"].data_sources["warning_events"][0] == "api"
    events = {f.target: f for f in c.findings if f.rule_id == "EVENTS-WARNINGS"}
    assert set(events) == {"events/FailedMigration", "events/FailedMount", "events/FailedAttachVolume",
                           "events/NodeNotReady"}
    assert events["events/FailedMigration"].severity == "warning" and events["events/FailedMount"].severity == "info"
    assert "most repeated: VirtualMachineInstance demo/win-dc01 x12" in events["events/FailedMigration"].detail
    pdbs = [f for f in c.findings if f.rule_id == "PDB-BLOCKS-DRAIN"]
    assert [f.target for f in pdbs] == ["pdb/demo/single-db"]
    assert "minAvailable 1 with 1 of 1 pod(s) healthy" in pdbs[0].detail
    html = render_html(result)
    data = json.loads(re.search(r"id='hr-data'>(.*?)</script>", html, re.S).group(1))
    panel = {v["n"]: v for v in data["vms"]}
    assert panel["win-dc01"]["ev"][0][:2] == ["FailedMigration", 12] and panel["linux-app"]["ev"] == []
    host_b = next(h for h in data["hosts"] if h["n"] == "node-b")
    assert any(t[0] == "Recent warnings" and "NodeNotReady x1" in t[1][0][1] for t in host_b["t"])
    assert "Warning events in the support bundle: <code>default</code>, <code>demo</code>" in html
    assert "<td>PodDisruptionBudget</td><td><code>poddisruptionbudgets.policy</code></td>" in html


def test_a_namespace_without_events_in_the_bundle_is_unknown_not_empty(bundle):
    os.remove(os.path.join(bundle, "yamls", "namespaced", "demo", "v1", "events.yaml"))
    c = audit(bundle=bundle, cluster_name="demo").clusters[0]
    assert all(vm.warning_events is None for vm in c.vms)
    assert c.cluster.event_namespaces == ["default"]


def test_attach_events_matches_short_node_names_and_caps_per_target():
    vm = VMRecord(namespace="ns", name="vm1", disks=[{"name": "d", "claim": "vm1-root"}])
    h = HostRecord(name="node-a.example.test", sources={"api": {"status": "ok"}})
    events = [{"namespace": "ns", "reason": "R%d" % i, "kind": "DataVolume", "name": "vm1-root", "count": 1,
               "first": "", "last": "", "message": "", "component": ""} for i in range(30)]
    events.append({"namespace": "default", "reason": "NodeNotReady", "kind": "Node", "name": "node-a", "count": 1,
                   "first": "", "last": "", "message": "", "component": ""})
    facts = ClusterFacts(hosts=[h], warning_events=events, event_namespaces=None)
    _attach_events([vm], facts)
    assert len(vm.warning_events) == 20 and [e["reason"] for e in h.warning_events] == ["NodeNotReady"]


def test_rules_not_evaluable_without_the_kinds_and_pass_when_empty():
    for rule_id in ("EVENTS-WARNINGS", "PDB-BLOCKS-DRAIN"):
        assert RULES[rule_id].check_fleet([], ClusterFacts(), CFG) == ([], {"pass": 0, "finding": 0, "na": 1})
    assert RULES["EVENTS-WARNINGS"].check_fleet([], ClusterFacts(warning_events=[]), CFG)[1]["pass"] == 1
    lh = {"namespace": "longhorn-system", "name": "instance-manager-1", "owners": [], "selector": {},
          "disruptions_allowed": 0, "expected_pods": 1}
    assert RULES["PDB-BLOCKS-DRAIN"].check_fleet([], ClusterFacts(pdbs=[lh]), CFG) == ([], {"pass": 1, "finding": 0,
                                                                                          "na": 0})


def test_events_warnings_not_evaluable_when_the_bundle_holds_no_events_file():
    assert RULES["EVENTS-WARNINGS"].check_fleet([], ClusterFacts(warning_events=[], event_namespaces=[]), CFG) == (
        [], {"pass": 0, "finding": 0, "na": 1})
    # a live read lists every namespace's events: empty is a pass
    assert RULES["EVENTS-WARNINGS"].check_fleet([], ClusterFacts(warning_events=[], event_namespaces=None), CFG)[1][
        "pass"] == 1


def test_bundle_without_any_events_file_makes_events_warnings_not_evaluable(bundle):
    ns = os.path.join(bundle, "yamls", "namespaced")
    for sub in ("demo/v1", "demo/events.k8s.io/v1", "default/v1"):
        path = os.path.join(ns, sub, "events.yaml")
        if os.path.exists(path):
            os.remove(path)
    c = audit(bundle=bundle, cluster_name="demo").clusters[0]
    assert c.cluster.event_namespaces == [] and c.counts["EVENTS-WARNINGS"] == {"pass": 0, "finding": 0, "na": 1}


def _pdb_facts(pdbs, namespaces):
    from harvester_reports.model import _pdb
    return ClusterFacts(pdbs=[_pdb(p) for p in pdbs], pdb_namespaces=namespaces)


def test_pdb_blocks_drain_not_evaluable_when_a_vm_namespace_was_not_read():
    vms = [VMRecord(namespace="demo", name="vm1"), VMRecord(namespace="other", name="vm2")]
    fine = pdb("web", allowed=1, expected=3)
    assert RULES["PDB-BLOCKS-DRAIN"].check_fleet(vms, _pdb_facts([fine], ["demo"]), CFG) == (
        [], {"pass": 0, "finding": 0, "na": 1})
    assert RULES["PDB-BLOCKS-DRAIN"].check_fleet(vms, _pdb_facts([fine], ["demo", "other"]), CFG) == (
        [], {"pass": 1, "finding": 0, "na": 0})
    # a live read lists every namespace (None)
    assert RULES["PDB-BLOCKS-DRAIN"].check_fleet(vms, _pdb_facts([fine], None), CFG)[1]["pass"] == 1
    # a blocking budget read is reported even when another namespace is unknown
    found, c = RULES["PDB-BLOCKS-DRAIN"].check_fleet(vms, _pdb_facts([pdb("single-db")], ["demo"]), CFG)
    assert [f.target for f in found] == ["pdb/demo/single-db"] and c == {"pass": 0, "finding": 1, "na": 1}


def test_pdb_without_status_is_not_evaluable_not_ok():
    no_status = pdb("db")
    del no_status["status"]
    vms = [VMRecord(namespace="demo", name="vm1")]
    assert RULES["PDB-BLOCKS-DRAIN"].check_fleet(vms, _pdb_facts([no_status], ["demo"]), CFG) == (
        [], {"pass": 0, "finding": 0, "na": 1})


def test_bundle_records_the_namespaces_whose_pdbs_were_read(bundle):
    # a bundle omits empty lists: a namespace collected (its directory is there) without a
    # poddisruptionbudgets file has none; a listing error of the bundle makes it unknown
    c = audit(bundle=bundle, cluster_name="demo").clusters[0]
    assert {"demo", "longhorn-system", "default"} <= set(c.cluster.pdb_namespaces)
    html = render_html(audit(bundle=bundle, cluster_name="demo"))
    assert "PodDisruptionBudgets in the support bundle:" in html
    os.remove(os.path.join(bundle, "yamls", "namespaced", "demo", "policy", "v1", "poddisruptionbudgets.yaml"))
    with open(os.path.join(bundle, "bundleGenerationError.log"), "w") as fh:
        fh.write("Failed to get /apis/policy/v1/namespaces/demo/poddisruptionbudgets: the server has asked for the "
                 "client to provide credentials\n")
    c = audit(bundle=bundle, cluster_name="demo").clusters[0]
    assert "demo" not in c.cluster.pdb_namespaces and "longhorn-system" in c.cluster.pdb_namespaces
    assert c.counts["PDB-BLOCKS-DRAIN"] == {"pass": 0, "finding": 0, "na": 1}


def test_zipped_bundle_records_the_pdb_namespaces(bundle, tmp_path):
    archive = shutil.make_archive(str(tmp_path / "zipped" / os.path.basename(bundle)), "zip",
                                  os.path.dirname(bundle), os.path.basename(bundle))
    c = audit(bundle=archive, cluster_name="demo").clusters[0]
    assert {"demo", "longhorn-system", "default"} <= set(c.cluster.pdb_namespaces)
