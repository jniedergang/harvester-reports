"""Guest network adapter settings from the guest collector (--guest-nics-csv, 0.10.0)."""
import os

import pytest

from harvester_reports.guest_network import (GUEST_NICS_NO_ROW, GUEST_NICS_NOT_GIVEN, apply_guest_nics,
                                             load_guest_nics_csv, receive_buffers)
from harvester_reports.model import VMRecord

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "guest-nics.csv")
HEADER = "namespace,vm,adapter,mac,model,driver_name,driver_version,keyword,display_name,value,default,min,max\n"


def test_load_the_fixture_groups_rows_per_vm_and_adapter():
    out = load_guest_nics_csv(FIXTURE)
    assert set(out) == {("demo", "win-dc01"), ("demo", "win-sql"), ("demo", "win-legacy")}
    (adapter,) = out[("demo", "win-dc01")]
    assert adapter["adapter"] == "Ethernet" and adapter["mac"] == "52:54:00:10:00:01"
    assert adapter["model"] == "virtio" and adapter["driver_name"] == "SUSE Network Driver for Windows"
    assert adapter["driver_version"] == "2.6.1.51"
    assert list(adapter["properties"]) == ["NumRcb", "LinkSpeed", "*RSS", "*NumRssQueues", "*NdisPoll", "MTU"]
    assert adapter["properties"]["NumRcb"] == {"display_name": "Receive Buffers", "value": 4096, "default": 256,
                                               "min": 256, "max": 4096}
    assert adapter["properties"]["LinkSpeed"] == {"display_name": "Link Speed", "value": 10000, "default": 1000,
                                                  "min": None, "max": None}


def test_two_adapters_and_non_integer_values_kept_as_text(tmp_path):
    f = tmp_path / "n.csv"
    f.write_text(HEADER + "ns,a,Ethernet,,virtio,D,1,NumRcb,Receive Buffers,1024,256,256,4096\n"
                 "ns,a,Ethernet 2,,virtio,D,1,*NewKeyword,Something,auto,1.5,,\n")
    adapters = load_guest_nics_csv(str(f))[("ns", "a")]
    assert [a["adapter"] for a in adapters] == ["Ethernet", "Ethernet 2"]
    # an unknown keyword is kept raw, never guessed
    assert adapters[1]["properties"]["*NewKeyword"] == {"display_name": "Something", "value": "auto",
                                                        "default": "1.5", "min": None, "max": None}
    assert adapters[1]["mac"] == ""


def test_optional_columns_may_be_absent(tmp_path):
    f = tmp_path / "n.csv"
    f.write_text("namespace,vm,adapter,keyword,value\nns,a,Ethernet,NumRcb,256\n")
    (adapter,) = load_guest_nics_csv(str(f))[("ns", "a")]
    assert adapter == {"adapter": "Ethernet", "mac": "", "model": "", "driver_name": "", "driver_version": "",
                       "properties": {"NumRcb": {"display_name": "", "value": 256, "default": None, "min": None,
                                                 "max": None}}}


def test_missing_required_columns_are_named(tmp_path):
    f = tmp_path / "n.csv"
    f.write_text("namespace,vm,adapter\nns,a,Ethernet\n")
    with pytest.raises(ValueError, match="keyword, value"):
        load_guest_nics_csv(str(f))


def test_formula_prefix_is_undone(tmp_path):
    f = tmp_path / "n.csv"
    f.write_text(HEADER + "ns,a,'=Eth,,virtio,'+D,1,NumRcb,'-x,'-1,256,256,4096\n")
    (adapter,) = load_guest_nics_csv(str(f))[("ns", "a")]
    assert adapter["adapter"] == "=Eth" and adapter["driver_name"] == "+D"
    assert adapter["properties"]["NumRcb"]["display_name"] == "-x"
    assert adapter["properties"]["NumRcb"]["value"] == -1


def test_cluster_column_filters_like_the_drivers_csv(tmp_path):
    f = tmp_path / "n.csv"
    f.write_text("cluster," + HEADER.replace("\n", "") + "\n"
                 "prod,ns,a,Ethernet,,virtio,D,1,NumRcb,Receive Buffers,4096,256,256,4096\n"
                 "dr,ns,a,Ethernet,,virtio,D,1,NumRcb,Receive Buffers,256,256,256,4096\n")
    assert load_guest_nics_csv(str(f), cluster_name="dr")[("ns", "a")][0]["properties"]["NumRcb"]["value"] == 256
    assert load_guest_nics_csv(str(f), cluster_name="other") == {}
    # without a cluster name every row is used: the first row of an adapter property wins
    assert load_guest_nics_csv(str(f))[("ns", "a")][0]["properties"]["NumRcb"]["value"] == 4096


def test_bom_is_accepted(tmp_path):
    f = tmp_path / "n.csv"
    f.write_bytes(b"\xef\xbb\xbf" + (HEADER + "ns,a,Ethernet,,virtio,D,1,NumRcb,R,256,256,256,4096\n").encode())
    assert ("ns", "a") in load_guest_nics_csv(str(f))


def test_apply_sets_the_data_or_the_reason():
    vms = [VMRecord(namespace="demo", name="win-sql", os_family="windows"),
           VMRecord(namespace="demo", name="other", os_family="windows")]
    apply_guest_nics(vms, None)
    assert [(v.guest_nics, v.guest_nics_reason) for v in vms] == [(None, GUEST_NICS_NOT_GIVEN)] * 2
    apply_guest_nics(vms, load_guest_nics_csv(FIXTURE))
    assert vms[0].guest_nics[0]["adapter"] == "Ethernet" and vms[0].guest_nics_reason == ""
    assert vms[1].guest_nics is None and vms[1].guest_nics_reason == GUEST_NICS_NO_ROW
    assert GUEST_NICS_NOT_GIVEN == "guest network settings come from the guest collector (--guest-nics-csv)"
    assert GUEST_NICS_NO_ROW == "no row for this VM in the guest NIC CSV"


def test_receive_buffers_keyword_order():
    numrcb = {"value": 256, "max": 4096}
    e1000 = {"value": 256, "max": 2048}
    assert receive_buffers({"properties": {"NumRcb": numrcb, "*ReceiveBuffers": e1000}}) == ("NumRcb", numrcb)
    assert receive_buffers({"properties": {"*ReceiveBuffers": e1000}}) == ("*ReceiveBuffers", e1000)
    assert receive_buffers({"properties": {"Init.MaxRxBuffers": e1000, "MaxRxBuffers": numrcb}}) == \
        ("MaxRxBuffers", numrcb)
    assert receive_buffers({"properties": {"Init.MaxRxBuffers": e1000}}) == ("Init.MaxRxBuffers", e1000)
    assert receive_buffers({"properties": {"*RSS": {"value": 1}}}) == (None, None)
    assert receive_buffers({}) == (None, None)


# ---- API, CLI, report.json ---------------------------------------------------------------------

BUNDLE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def test_audit_without_the_csv_gives_the_reason():
    from harvester_reports import audit
    for vm in audit(bundle=BUNDLE).clusters[0].vms:
        assert vm.guest_nics is None and vm.guest_nics_reason == GUEST_NICS_NOT_GIVEN


def test_audit_with_the_csv_and_round_trip_through_json():
    from harvester_reports import AuditResult, audit, merge
    result = audit(bundle=BUNDLE, cluster_name="demo", guest_nics_csv=FIXTURE)
    vms = {v.name: v for v in result.clusters[0].vms}
    assert vms["win-sql"].guest_nics[0]["properties"]["NumRcb"]["value"] == 256
    assert vms["win-modern"].guest_nics is None and vms["win-modern"].guest_nics_reason == GUEST_NICS_NO_ROW
    doc = result.to_dict()
    back = AuditResult.from_dict(doc)
    assert {v.name: v.guest_nics for v in back.clusters[0].vms} == {v.name: v.guest_nics for v in vms.values()}
    other = audit(bundle=BUNDLE, cluster_name="other")
    merged = merge([back, other])
    assert next(v for v in merged.clusters[0].vms if v.name == "win-sql").guest_nics == vms["win-sql"].guest_nics
    assert all(v.guest_nics is None for v in merged.clusters[1].vms)


def test_a_report_written_before_0_10_loads_with_none():
    from harvester_reports import AuditResult, audit
    doc = audit(bundle=BUNDLE).to_dict()
    for vm in doc["clusters"][0]["vms"]:
        del vm["guest_nics"], vm["guest_nics_reason"]
    for vm in AuditResult.from_dict(doc).clusters[0].vms:
        assert vm.guest_nics is None and vm.guest_nics_reason == ""


def test_bad_guest_nics_csv_is_a_config_error(tmp_path):
    from harvester_reports import ConfigError, audit
    with pytest.raises(ConfigError, match="guest NIC CSV"):
        audit(bundle=BUNDLE, guest_nics_csv=str(tmp_path / "missing.csv"))
    bad = tmp_path / "bad.csv"
    bad.write_text("namespace,vm\nns,a\n")
    with pytest.raises(ConfigError, match="adapter, keyword, value"):
        audit(bundle=BUNDLE, guest_nics_csv=str(bad))


def test_cli_option(tmp_path):
    import json
    from harvester_reports.cli import main
    assert main(["audit", "--bundle", BUNDLE, "--guest-nics-csv", FIXTURE, "--out", str(tmp_path)]) == 0
    with open(tmp_path / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    vm = next(v for v in doc["clusters"][0]["vms"] if v["name"] == "win-dc01")
    assert vm["guest_nics"][0]["properties"]["NumRcb"]["value"] == 4096


def test_empty_keyword_row_lists_an_adapter_without_properties(tmp_path):
    # the collector writes it first for every adapter, and alone when the properties cannot be read
    f = tmp_path / "n.csv"
    f.write_text(HEADER + "ns,a,Broken,52-54-00-00-00-04,virtio,D,1,,,,,,\n"
                 "ns,a,Ethernet,,virtio,D,1,,,,,,\nns,a,Ethernet,,virtio,D,1,NumRcb,R,256,256,256,4096\n")
    broken, eth = load_guest_nics_csv(str(f))[("ns", "a")]
    assert broken["adapter"] == "Broken" and broken["properties"] == {}
    assert list(eth["properties"]) == ["NumRcb"]


def test_receive_buffer_keywords_match_in_any_case():
    prop = {"value": 256, "max": 4096}
    assert receive_buffers({"properties": {"numrcb": prop}}) == ("numrcb", prop)
    assert receive_buffers({"properties": {"*RECEIVEBUFFERS": prop}}) == ("*RECEIVEBUFFERS", prop)
    # the order of the table still wins over the order of the adapter's properties
    other = {"value": 1, "max": 2}
    assert receive_buffers({"properties": {"init.maxrxbuffers": other, "NUMRCB": prop}}) == ("NUMRCB", prop)
