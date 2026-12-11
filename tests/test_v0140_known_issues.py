"""0.14.0 known issues table changes (re-check against upstream): a finding, a pass and a not evaluable case each."""
from bundle_ext import obj
from harvester_reports.known_issues import check_entry, load_table
from harvester_reports.model import ClusterFacts
from harvester_reports.rules.base import all_rules
from harvester_reports.snapshot import slim_items

ENTRIES = {e["id"]: e for e in load_table().entries}


def facts(version="v1.7.1", longhorn=None, **kinds):
    f = ClusterFacts(version=version, nodes=[{"name": "n0", "labels": {"kubernetes.io/arch": "amd64"}}])
    if longhorn is not None:
        f.set_settings("longhorn", longhorn)
    for kind, items in kinds.items():
        f.set_kind(kind, slim_items(kind, items))
    return f


def state(entry_id, f):
    findings, counts = check_entry(ENTRIES[entry_id], [], f)
    return next(k for k in ("finding", "pass", "na") if counts.get(k))


def ingress_chart():
    hc = obj("HelmChart")
    hc["metadata"]["name"] = "rke2-ingress-nginx"
    return hc


def claim(enabled=True):
    return {"metadata": {"name": "n0-000001000"}, "spec": {"nodeName": "n0", "userName": "admin"},
            "status": {"passthroughEnabled": enabled}}


def test_ingress_nginx_cve_fixed_in_1_4_3():
    eid = "KI-CVE-2025-1974-INGRESS-NGINX"
    e = ENTRIES[eid]
    assert e["fixed_in"] == "v1.4.3 or v1.5.0"
    assert "https://github.com/harvester/harvester/issues/7948" in e["refs"]
    assert "https://github.com/harvester/harvester/issues/7956" in e["refs"]
    assert state(eid, facts("v1.4.2", HelmChart=[ingress_chart()], IngressClass=[])) == "finding"
    assert state(eid, facts("v1.4.3", HelmChart=[ingress_chart()], IngressClass=[])) == "pass"
    assert state(eid, facts("v1.5.0", HelmChart=[ingress_chart()], IngressClass=[])) == "pass"
    assert state(eid, facts("v1.4.2", HelmChart=[obj("HelmChart")])) == "na"  # IngressClass not read


def test_pci_passthrough_hotplug_also_on_1_8_0():
    eid = "KI-PCIDEVICE-HOTPLUG-LIBVIRT55"
    e = ENTRIES[eid]
    assert e["fixed_in"] == "v1.7.2 or v1.8.1"
    assert "https://github.com/harvester/harvester/issues/10371" in e["refs"]
    assert "1.8.0" in e["title"]
    for affected in ("v1.7.0", "v1.7.1", "v1.8.0"):
        assert state(eid, facts(affected, PciDeviceClaim=[claim()])) == "finding", affected
    for fixed in ("v1.7.2", "v1.8.1", "v1.9.0"):
        assert state(eid, facts(fixed, PciDeviceClaim=[claim()])) == "pass", fixed
    assert state(eid, facts("v1.8.0", PciDeviceClaim=[claim(enabled=False)])) == "pass"
    assert state(eid, facts("v1.8.0")) == "na"  # claims not read


def test_runc_cve_2024_21626_before_1_2_2():
    eid = "KI-CVE-2024-21626-RUNC"
    e = ENTRIES[eid]
    assert e["fixed_in"] == "v1.2.2 or v1.3.0" and e.get("fix") and e["severity"] == "critical"
    assert all(r.startswith("https://github.com/") for r in e["refs"])
    assert state(eid, facts("v1.2.1")) == "finding"
    assert state(eid, facts("v1.1.2")) == "finding"
    assert state(eid, facts("v1.2.2")) == "pass"
    assert state(eid, facts("v1.3.0")) == "pass"
    assert state(eid, facts(None)) == "na"
    assert state(eid, facts("v1.2-head")) == "na"


def test_longhorn_v2_workqueue_lockup_open():
    eid = "KI-LONGHORN-V2-WORKQUEUE"
    e = ENTRIES[eid]
    assert "fixed_in" not in e and e.get("fix")
    assert "https://github.com/harvester/harvester/issues/11030" in e["refs"]
    assert state(eid, facts("v1.9.1", longhorn={"v2-data-engine": "true"})) == "finding"
    assert state(eid, facts("v1.9.1", longhorn={"v2-data-engine": "false"})) == "pass"
    assert state(eid, facts("v1.9.1")) == "na"  # Longhorn settings not read


def test_mgmt_bridge_mac_drift_names_the_planned_fix():
    rule = next(r for r in all_rules() if r.id == "HOST-MGMT-BRIDGE-MAC-DRIFT")
    assert "v1.11.0" in rule.rationale and "1.10" not in rule.rationale
