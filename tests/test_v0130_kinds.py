"""0.13.0 kinds: read from a bundle and live, optional, trimmed at read time, exposed on the model."""
import json

import pytest

from bundle_ext import HEALTHY, KINDS, extended_bundle, live_responses, obj, write_kind
from conftest import FIXTURE
from harvester_reports import audit, render_json
from harvester_reports.config import merge_config
from harvester_reports.model import ClusterFacts, build_model
from harvester_reports.snapshot import SLIM_KINDS, SLIMMERS, slim_items, url_scheme
from harvester_reports.sources.bundle import load_bundle
from harvester_reports.sources.live import RESOURCES, KubectlError, load_live
from test_live import fake_runner_factory


def test_the_fixture_extension_covers_every_new_kind():
    assert set(KINDS) == set(SLIM_KINDS) == set(SLIMMERS)
    assert all(k in RESOURCES for k in SLIM_KINDS)


def test_bundle_reads_every_new_kind(tmp_path):
    snap = load_bundle(extended_bundle(tmp_path), host_files=False)
    for kind, (_, items) in HEALTHY.items():
        assert kind in snap.collected, kind
        assert len(snap.objects.get(kind, [])) == len(items), kind
    assert not snap.errors
    # the virt-launcher pods are still read from the same pods files, and never become system pods
    assert all(p["metadata"]["namespace"] != "demo" for p in snap.objects["SystemPod"])
    assert snap.objects["LauncherPod"]


def test_block_style_and_flow_style_files_give_the_same_slim_objects(tmp_path):
    block = load_bundle(extended_bundle(tmp_path / "a"), host_files=False)
    root = extended_bundle(tmp_path / "b")
    for kind, (_, items) in HEALTHY.items():
        if kind == "SystemPod":  # the harvester-system file only; the longhorn-system one has its own path
            items = [p for p in items if p["metadata"]["namespace"] == "harvester-system"]
        write_kind(root, kind, items, json_style=True)
    flow = load_bundle(root, host_files=False)

    def by_name(items):
        return sorted(items, key=lambda x: (x["metadata"].get("namespace", ""), x["metadata"]["name"]))
    for kind in SLIM_KINDS:
        assert by_name(block.objects.get(kind, [])) == by_name(flow.objects.get(kind, [])), kind
        assert by_name(block.objects.get(kind, [])) == by_name(slim_items(kind, HEALTHY[kind][1])), kind


def test_objects_are_trimmed_to_the_listed_fields(tmp_path):
    snap = load_bundle(extended_bundle(tmp_path), host_files=False)
    text = json.dumps({k: snap.objects.get(k) for k in SLIM_KINDS})
    for dropped in ("managedFields", "secret", "valuesContent", "openAPIV3Schema", "10.52.0.10", "backups@",
                    "s3-secret", "resourcesSha256Sum", "TOKEN", "upgradeLog", "pod-template-hash", "meta.helm.sh/release-namespace"):
        assert dropped not in text, dropped
    engine = snap.objects["LonghornEngine"][0]
    assert engine["spec"]["replicaAddressMap"] == ["pvc-0001-r-a", "pvc-0001-r-b"]
    assert snap.objects["LonghornBackupTarget"][0]["spec"] == {"backupTargetScheme": "s3", "backupTargetSet": True}
    assert snap.objects["LonghornInstanceManager"][0]["status"]["instanceEngines"] == 1
    assert snap.objects["FleetBundle"][0]["spec"] == {"helm": True}
    assert snap.objects["ResourceQuota"][0]["metadata"]["annotations"] == {"harvesterhci.io/migrating-vm1": "{}"}
    assert snap.objects["ResourceQuota"][0]["spec"]["hard"] == {"limits.cpu": "64", "limits.memory": "256Gi"}
    pod = next(p for p in snap.objects["SystemPod"] if p["metadata"]["namespace"] == "harvester-system")
    assert pod["metadata"]["labels"] == {"app": "harvester"} and pod["status"]["ready"]["status"] == "True"
    assert pod["metadata"]["ownerReferences"] == [{"kind": "ReplicaSet", "name": "harvester-0123456789"}]


def test_helm_charts_outside_kube_system_and_launcher_pods_are_not_kept():
    other = obj("HelmChart")
    other["metadata"]["namespace"] = "harvester-system"
    assert slim_items("HelmChart", [obj("HelmChart"), other]) == slim_items("HelmChart", [obj("HelmChart")])
    launcher = obj("SystemPod")
    launcher["metadata"]["labels"] = {"kubevirt.io": "virt-launcher"}
    user = obj("SystemPod")
    user["metadata"]["namespace"] = "demo"
    assert slim_items("SystemPod", [launcher, user]) == []
    fleet = obj("SystemPod")
    fleet["metadata"]["namespace"] = "cattle-fleet-system"
    assert len(slim_items("SystemPod", [fleet, "not a mapping"])) == 1


def test_url_scheme_never_keeps_the_rest():
    assert url_scheme("nfs://10.0.0.5:/volume1/backup") == "nfs"
    assert url_scheme("s3://user:pw@bucket@region/") == "s3"
    assert url_scheme("") == url_scheme(None) == url_scheme("not a url") == ""


def test_a_bundle_without_the_files_has_empty_kinds_when_the_group_was_collected(tmp_path):
    snap = load_bundle(extended_bundle(tmp_path, drop=("LonghornEngine", "CapiMachine")), host_files=False)
    assert "LonghornEngine" in snap.collected and not snap.objects.get("LonghornEngine")  # longhorn.io collected
    assert "CapiMachine" in snap.collected  # cluster.x-k8s.io collected (the clusters file)
    snap = load_bundle(extended_bundle(tmp_path / "x", drop=("CapiMachine", "CapiCluster")), host_files=False)
    assert "CapiMachine" not in snap.collected and "CapiCluster" not in snap.collected  # group never collected


def test_the_plain_fixture_bundle_does_not_invent_kinds():
    snap = load_bundle(FIXTURE, host_files=False)
    assert "CapiMachine" not in snap.collected and "UpgradePlan" not in snap.collected
    _, facts = build_model(snap, merge_config({}))
    assert facts.kind_items("CapiMachine") is None and facts.kind_items("LonghornEngine") == []


def test_live_reads_every_new_kind_with_selectors():
    calls = []
    snap = load_live(guest=False, runner=fake_runner_factory(dict(live_responses(), **{"get nodes ": {"items": []}}), calls))
    for kind, (_, items) in HEALTHY.items():
        assert len(snap.objects.get(kind, [])) == len(items), kind
    # 0.14.0: per system namespace (nit N1)
    assert ["get", "pods", "-n", "harvester-system", "-l", "kubevirt.io!=virt-launcher", "-o", "json"] in calls
    assert ["get", "helmcharts.helm.cattle.io", "-n", "kube-system", "-o", "json"] in calls
    assert all(c[0] == "get" for c in calls)
    assert not any("secret" in " ".join(c) or "configmap" in " ".join(c) for c in calls)


def test_live_missing_api_is_silent_and_forbidden_is_recorded_per_kind():
    responses = {"get nodes ": {"items": []},
                 "get engines.longhorn.io": KubectlError("error: the server doesn't have a resource type \"engines\""),
                 "get upgrades.harvesterhci.io": KubectlError("Error from server (Forbidden): upgrades is forbidden")}
    snap = load_live(guest=False, runner=fake_runner_factory(responses, []))
    kinds = {e.get("kind") for e in snap.errors}
    assert "HarvesterUpgrade" in kinds and "LonghornEngine" not in kinds
    assert "LonghornEngine" not in snap.collected


def test_model_exposes_the_slim_kinds_and_report_json_keeps_counts_only(tmp_path):
    result = audit(bundle=extended_bundle(tmp_path), cluster_name="demo")
    facts = result.clusters[0].cluster
    assert facts.kind_items("LonghornReplica")[0]["spec"]["nodeID"] == "node-a"
    assert facts.kind_collected("LonghornOrphan") and facts.kind_items("LonghornOrphan") == []
    assert facts.kinds_count["LonghornReplica"] == 2
    data = json.loads(render_json(result))["clusters"][0]["cluster"]
    assert data["kinds_count"]["SystemPod"] == 2 and "_kinds" not in data
    assert "pvc-0001-r-a" not in json.dumps(data)


def test_set_kind_for_rule_tests():
    facts = ClusterFacts()
    assert facts.kind_items("Addon") is None and not facts.kind_collected("Addon")
    facts.set_kind("Addon", slim_items("Addon", [obj("Addon", spec={"enabled": True})]))
    assert facts.kind_items("Addon")[0]["spec"]["enabled"] is True and facts.kinds_count == {"Addon": 1}


@pytest.mark.parametrize("kind", SLIM_KINDS)
def test_every_slimmer_survives_an_empty_or_odd_object(kind):
    for odd in ({}, {"metadata": None, "spec": "x", "status": []}, {"status": {"conditions": "x"}}):
        assert isinstance(SLIMMERS[kind](odd), dict)


def test_the_read_only_role_and_access_check_cover_every_kind_read_live():
    from harvester_reports.access import check_items, readonly_manifests
    granted = set()
    for rule in readonly_manifests()[1]["rules"]:
        assert set(rule["verbs"]) <= {"get", "list"}
        for group in rule["apiGroups"]:
            granted.update(r if not group else "%s.%s" % (r, group) for r in rule["resources"])
    checked = {i[1] for i in check_items(False, []) if i[0] == "list"}
    for resource in RESOURCES.values():
        assert resource in granted and resource in checked, resource
    assert not any(r.startswith(("secrets", "configmaps")) for r in granted)


def test_the_collection_tab_lists_the_new_kinds_with_their_counts(tmp_path):
    from harvester_reports import render_html
    html = render_html(audit(bundle=extended_bundle(tmp_path), cluster_name="demo"))
    assert "<td>LonghornReplica</td><td><code>replicas.longhorn.io</code></td><td><span class='st read'>read</span></td>" \
           "<td>2 objects</td>" in html


def test_upgrade_keeps_the_pause_map_and_its_last_write_time_from_managed_fields(tmp_path):
    import copy
    key = "harvesterhci.io/node-upgrade-pause-map"
    u = copy.deepcopy(HEALTHY["HarvesterUpgrade"][1][0])
    u["metadata"]["annotations"] = {key: '{"node-b": "pause"}', "other": "x"}
    u["metadata"]["managedFields"] = [
        {"manager": "kubectl-annotate", "operation": "Update", "time": "2026-10-21T15:45:52Z",
         "fieldsV1": {"f:metadata": {"f:annotations": {"f:" + key: {}}}}},
        {"manager": "kubectl-patch", "operation": "Update", "time": "2026-12-02T18:14:30Z",
         "fieldsV1": {"f:metadata": {"f:annotations": {"f:" + key: {}}}}},
        {"manager": "harvester", "operation": "Update", "time": "2026-12-02T21:18:13Z",
         "fieldsV1": {"f:status": {"f:nodeStatuses": {}}}}]
    for json_style in (False, True):
        root = extended_bundle(tmp_path / str(json_style))
        write_kind(root, "HarvesterUpgrade", [u], json_style=json_style)
        got = load_bundle(root, host_files=False).objects["HarvesterUpgrade"][0]["metadata"]
        assert got["annotations"] == {key: '{"node-b": "pause"}'}
        assert got["pauseMapChanged"] == "2026-12-02T18:14:30Z"
        assert "managedFields" not in got
