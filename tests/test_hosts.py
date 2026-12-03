"""HostRecord building (API + bundle host files), node-exporter mapping and the combined mode."""
import json

import pytest

from harvester_reports import AuditResult, audit
from harvester_reports.config import merge_config
from harvester_reports.errors import ConfigError
from harvester_reports.metrics import collect_host_metrics
from harvester_reports.model import HostRecord, build_model
from harvester_reports.snapshot import Snapshot
from harvester_reports.sources.nodes import parse_supportconfig, read_supportconfig
from hostdata import supportconfig_files, txz

NOW = "2026-11-26T07:07:50Z"


def node(name, cpu="32", mem="256Gi", alloc_mem="250Gi", labels=None, ip="192.0.2.1"):
    return {"metadata": {"name": name, "labels": labels or {"node-role.kubernetes.io/control-plane": "true"}},
            "status": {"capacity": {"cpu": cpu, "memory": mem}, "allocatable": {"cpu": cpu, "memory": alloc_mem},
                       "conditions": [{"type": "Ready", "status": "True"}],
                       "addresses": [{"type": "InternalIP", "address": ip}, {"type": "Hostname", "address": name}],
                       "nodeInfo": {"kernelVersion": "6.12.0-1-default", "osImage": "Harvester v1.8.2",
                                    "kubeletVersion": "v1.35.7+rke2r1", "containerRuntimeVersion": "containerd://2.1"}}}


def vm(name, node_name, vcpu=4, mem="16Gi"):
    spec = {"template": {"spec": {"domain": {"cpu": {"cores": vcpu}, "memory": {"guest": mem}}}}}
    return ({"metadata": {"namespace": "ns", "name": name}, "spec": spec},
            {"metadata": {"namespace": "ns", "name": name}, "status": {"phase": "Running", "nodeName": node_name}})


def snapshot(source="bundle", host_files=None):
    snap = Snapshot(source=source, collected_at=NOW)
    snap.add("Node", [node("node-a.example.test", ip="192.0.2.1"), node("node-b", ip="192.0.2.2")])
    v1, i1 = vm("big", "node-a.example.test", vcpu=8, mem="32Gi")
    snap.add("VirtualMachine", [v1])
    snap.add("VirtualMachineInstance", [i1])
    snap.add("LonghornNode", [{"metadata": {"name": "node-b"}, "spec": {"disks": {"d1": {
        "path": "/var/lib/harvester/defaultdisk", "allowScheduling": True, "storageReserved": 10 * 1024 ** 3}}},
        "status": {"diskStatus": {"d1": {"storageMaximum": 100 * 1024 ** 3, "storageAvailable": 5 * 1024 ** 3,
                                         "storageScheduled": 80 * 1024 ** 3,
                                         "conditions": [{"type": "Ready", "status": "True"},
                                                        {"type": "Schedulable", "status": "False"}]}}}}])
    if host_files is not None:
        snap.host_files, snap.host_files_at, snap.host_files_read = host_files, NOW, True
    return snap


def bundle_facts(**kw):
    f = parse_supportconfig(read_supportconfig(txz(supportconfig_files(**kw))))
    f["bundle_parts"] = ["supportconfig"]
    return f


def hosts_of(snap):
    return {h.name: h for h in build_model(snap, merge_config({}))[1].hosts}


def test_hosts_from_the_api_only():
    hosts = hosts_of(snapshot())
    a, b = hosts["node-a.example.test"], hosts["node-b"]
    assert a.roles == ["control-plane"] and a.ready is True and a.schedulable is True
    assert a.threads == 32 and a.memory_gib == 256 and a.reserved_memory_gib == 6
    assert a.kubelet_version == "v1.35.7+rke2r1" and a.addresses == ["192.0.2.1"]
    assert (a.vms_running, a.vcpu_running, a.memory_running_gib) == (1, 8, 32)
    assert (b.vms_running, b.vcpu_running) == (0, 0)
    assert a.data_sources["threads"] == ["api", NOW]
    assert a.sources["api"]["status"] == "ok"
    assert a.sources["bundle"]["status"] == "missing" and "no support bundle" in a.sources["bundle"]["detail"]
    assert a.sources["prometheus"]["detail"].startswith("Prometheus not configured")
    assert a.cpu_model == "" and a.numa_nodes is None and a.iscsi_initiator is None
    disk = b.longhorn_disks[0]
    assert (disk["maximum_gib"], disk["available_gib"], disk["reserved_gib"], disk["schedulable"]) == (100, 5, 10, False)
    assert a.longhorn_disks == []


def test_bundle_host_files_matched_by_short_name_and_dated():
    snap = snapshot(host_files={"node-a": bundle_facts(numa=4), "node-z": bundle_facts()})
    hosts = hosts_of(snap)
    a = hosts["node-a.example.test"]
    assert a.numa_nodes == 4 and a.numa_memory_gib == 64 and a.cpu_model.startswith("Intel")
    assert a.data_sources["numa_nodes"] == ["bundle", NOW] and a.data_sources["threads"] == ["api", NOW]
    assert a.multipath_read and a.multipath["devices"][0]["vendor"] == "PURE"
    assert a.sources["bundle"] == {"status": "ok", "detail": "supportconfig", "captured_at": NOW}
    assert hosts["node-b"].sources["bundle"]["detail"] == "this node was not collected in the support bundle"
    z = hosts["node-z"]  # in the bundle only
    assert z.sources["api"]["status"] == "missing" and z.threads == 32 and z.vms_running is None


def test_hosts_json_round_trip_and_older_reports():
    from harvester_reports.api import ClusterAudit, rules_catalog
    vms, facts = build_model(snapshot(host_files={"node-a": bundle_facts()}), merge_config({}))
    result = AuditResult("0.8.0", NOW, rules_catalog(), [ClusterAudit("c", "bundle", None, vms, facts)])
    doc = json.loads(json.dumps(result.to_dict()))
    back = AuditResult.from_dict(doc)
    assert isinstance(back.clusters[0].hosts[0], HostRecord)
    assert back.clusters[0].hosts == facts.hosts
    del doc["clusters"][0]["cluster"]["hosts"]
    assert AuditResult.from_dict(doc).clusters[0].hosts == []


def fake_fetch(responses):
    def fetch(url, params):
        for key, value in responses.items():
            if params["query"].startswith(key):
                return {"status": "success", "data": {"result": value}}
        return {"status": "success", "data": {"result": []}}
    return fetch


def test_node_exporter_series_are_mapped_by_nodename_or_ip():
    hosts = [HostRecord(name="node-a.example.test", addresses=["192.0.2.1"]),
             HostRecord(name="node-b", addresses=["192.0.2.2"]), HostRecord(name="node-c")]
    responses = {
        "node_uname_info": [{"metric": {"instance": "192.0.2.1:9100", "nodename": "node-a"}, "value": [0, "1"]}],
        "node_network_mtu_bytes": [
            {"metric": {"instance": "192.0.2.1:9100", "device": "mgmt-br"}, "value": [0, "1500"]},
            {"metric": {"instance": "192.0.2.2:9100", "device": "mgmt-br"}, "value": [0, "1499"]}],
        "node_network_speed_bytes": [
            {"metric": {"instance": "192.0.2.1:9100", "device": "eno1"}, "value": [0, "1250000000"]}],
        "node_bonding_active": [{"metric": {"instance": "192.0.2.1:9100", "master": "mgmt-bo"}, "value": [0, "1"]}],
        "node_bonding_slaves": [{"metric": {"instance": "192.0.2.1:9100", "master": "mgmt-bo"}, "value": [0, "2"]}],
        "node_timex_sync_status": [{"metric": {"instance": "192.0.2.2:9100"}, "value": [0, "0"]}],
        "node_timex_offset_seconds": [{"metric": {"instance": "192.0.2.2:9100"}, "value": [0, "0.25"]}],
        "count by (instance, governor)": [
            {"metric": {"instance": "192.0.2.2:9100", "governor": "powersave"}, "value": [0, "32"]}],
        "node_memory_SwapTotal_bytes": [{"metric": {"instance": "192.0.2.2:9100"}, "value": [0, "2147483648"]}],
        "rate(node_network_receive_errs_total": [
            {"metric": {"instance": "192.0.2.1:9100", "device": "mgmt-br"}, "value": [0, "NaN"]}],
    }
    errors = collect_host_metrics(hosts, "http://prom", None, "24h", fetch=fake_fetch(responses))
    a, b, c = hosts
    assert errors == []
    assert {n["name"]: n for n in a.nics}["mgmt-br"] == {"name": "mgmt-br", "mtu": 1500, "rx_errors": None}
    assert {n["name"]: n for n in a.nics}["eno1"]["speed_mbps"] == 10000
    assert a.bonds == [{"name": "mgmt-bo", "active": 1, "slaves": 2}]
    assert b.nics == [{"name": "mgmt-br", "mtu": 1499}] and b.ntp_synchronized is False
    assert b.ntp_offset_seconds == 0.25 and b.governor == "powersave" and b.swap_total_gib == 2
    assert b.data_sources["swap_total_gib"][0] == "prometheus"
    assert a.sources["prometheus"]["status"] == "ok"
    assert c.sources["prometheus"]["detail"] == "no node-exporter series for this node"


def test_node_exporter_failures_are_partial_errors():
    def fetch(url, params):
        raise OSError("connection refused")
    hosts = [HostRecord(name="n1")]
    errors = collect_host_metrics(hosts, "http://prom", None, "24h", fetch=fetch)
    assert errors and {e["code"] for e in errors} == {"metrics_failed"}
    assert hosts[0].sources["prometheus"]["detail"] == "every Prometheus query failed"


def test_audit_needs_a_source_and_drivers_need_a_kubeconfig(tmp_path):
    with pytest.raises(ConfigError, match="kubeconfig, a bundle, or both"):
        audit()
    with pytest.raises(ConfigError, match="live cluster"):
        audit(bundle=str(tmp_path), collect_guest_drivers=True)


def _bundle_dir(root, host):
    import os
    scc = os.path.join(root, "nodes", host, "scc")
    os.makedirs(scc)
    with open(os.path.join(scc, "scc_supportconfig_%s-x.txz" % host), "wb") as fh:
        fh.write(txz(supportconfig_files(numa=4)))
    os.makedirs(os.path.join(root, "yamls", "cluster"))
    with open(os.path.join(root, "metadata.yaml"), "w") as fh:
        fh.write('bundlecreatedat: "2026-11-20T10:00:00Z"\n')
    return root


def test_combined_mode_reads_the_api_and_the_host_files_of_a_bundle(monkeypatch, tmp_path):
    from harvester_reports.sources import live
    kubeconfig = tmp_path / "audit.yaml"
    kubeconfig.write_text("fake")
    bundle = _bundle_dir(str(tmp_path / "sb"), "node-a")
    seen = {}

    def fake_live(kc, context=None, **kw):
        seen["kubeconfig"] = kc
        snap = Snapshot(source="live", collected_at=NOW)
        snap.add("Node", [node("node-a")])
        return snap
    monkeypatch.setattr(live, "load_live", fake_live)
    result = audit(kubeconfig=str(kubeconfig), bundle=bundle)
    c = result.clusters[0]
    h = c.hosts[0]
    assert seen["kubeconfig"] == str(kubeconfig) and c.source == "live"
    assert h.numa_nodes == 4 and h.data_sources["numa_nodes"] == ["bundle", "2026-11-20T10:00:00Z"]
    assert h.data_sources["threads"] == ["api", NOW]
    assert not [e for e in c.errors if e["code"] == "host_files_no_match"]

    def other_live(kc, context=None, **kw):
        snap = Snapshot(source="live", collected_at=NOW)
        snap.add("Node", [node("other")])
        return snap
    monkeypatch.setattr(live, "load_live", other_live)
    c = audit(kubeconfig=str(kubeconfig), bundle=bundle).clusters[0]
    assert [e["code"] for e in c.errors if e["code"].startswith("host_files")] == ["host_files_no_match"]


def test_kubevirt_schedulable_label_is_kept():
    snap = Snapshot(source="bundle", collected_at=NOW)
    snap.add("Node", [node("vm-node", labels={"kubevirt.io/schedulable": "true"}), node("witness", ip="192.0.2.9")])
    hosts = hosts_of(snap)
    assert hosts["vm-node"].kubevirt_schedulable is True and hosts["witness"].kubevirt_schedulable is False


@pytest.mark.parametrize("source,where", [("live", "the live cluster"), ("bundle", "the bundle")])
def test_bundle_hosts_without_a_node_are_left_out_of_comparisons(source, where):
    hosts = hosts_of(snapshot(source=source, host_files={"node-a": bundle_facts(), "node-z": bundle_facts()}))
    z = hosts["node-z"]
    assert z.in_cluster is False and hosts["node-a.example.test"].in_cluster is True
    assert where in z.sources["api"]["detail"] and "left out of the comparisons" in z.sources["api"]["detail"]
    snap = Snapshot(source=source, collected_at=NOW)  # nodes not read: the bundle hosts are the cluster
    snap.host_files, snap.host_files_at, snap.host_files_read = {"node-z": bundle_facts()}, NOW, True
    assert hosts_of(snap)["node-z"].in_cluster is True
