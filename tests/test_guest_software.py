"""Guest software leftovers from the guest collector (--guest-software-csv, 0.15.0)."""
import os

import pytest

from harvester_reports.guest_software import (GUEST_SOFTWARE_NO_ROW, GUEST_SOFTWARE_NOT_GIVEN, apply_guest_software,
                                              load_guest_software_csv)
from harvester_reports.model import VMRecord

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
FIXTURE = os.path.join(FIXTURES, "guest-software.csv")
EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "guest-software.csv")
BUNDLE = os.path.join(FIXTURES, "bundle")
HEADER = "namespace,vm,kind,name,version,state,detail\n"


def entry(kind, name, version="", state="", detail=""):
    return {"kind": kind, "name": name, "version": version, "state": state, "detail": detail}


def test_load_the_fixture_groups_rows_per_vm_in_file_order():
    out = load_guest_software_csv(FIXTURE)
    assert set(out) == {("demo", "win-dc01"), ("demo", "win-sql"), ("demo", "win-legacy")}
    assert out[("demo", "win-dc01")][:2] == [entry("program", "VMware Tools", "12.1.5.20735119"),
                                             entry("service", "VMTools", state="Running", detail="Automatic")]
    assert [e["kind"] for e in out[("demo", "win-dc01")]] == ["program", "service", "ghost_device", "ghost_device"]
    # the empty-kind row only says the VM was collected: nothing found is an empty list, not None
    assert out[("demo", "win-legacy")] == []


def test_the_example_file_loads():
    out = load_guest_software_csv(EXAMPLE)
    assert set(out) == {("demo", "app01"), ("demo", "app02"), ("demo", "app03")}
    assert out[("demo", "app03")][2]["detail"].count(",") == 1


def test_optional_columns_may_be_absent_and_kind_is_lower_case(tmp_path):
    f = tmp_path / "s.csv"
    f.write_text("namespace,vm,kind,name\nns,a,Program,VMware Tools\n")
    assert load_guest_software_csv(str(f)) == {("ns", "a"): [entry("program", "VMware Tools")]}


def test_missing_required_columns_are_named(tmp_path):
    f = tmp_path / "s.csv"
    f.write_text("namespace,vm\nns,a\n")
    with pytest.raises(ValueError, match="kind, name"):
        load_guest_software_csv(str(f))


def test_duplicate_rows_are_kept_once_and_formula_prefix_is_undone(tmp_path):
    f = tmp_path / "s.csv"
    f.write_text(HEADER + "ns,a,program,VMware Tools,12,,\nns,a,program,VMware Tools,12,,\n"
                 "ns,a,ghost_device,'=x,,Net,'-y\n")
    assert load_guest_software_csv(str(f))[("ns", "a")] == [entry("program", "VMware Tools", "12"),
                                                            entry("ghost_device", "=x", state="Net", detail="-y")]


def test_cluster_column_filters_like_the_drivers_csv(tmp_path):
    f = tmp_path / "s.csv"
    f.write_text("cluster," + HEADER + "prod,ns,a,program,VMware Tools,12,,\ndr,ns,a,,,,,\n")
    assert load_guest_software_csv(str(f), cluster_name="dr") == {("ns", "a"): []}
    assert load_guest_software_csv(str(f), cluster_name="other") == {}
    assert load_guest_software_csv(str(f)) == {("ns", "a"): [entry("program", "VMware Tools", "12")]}


def test_bom_is_accepted(tmp_path):
    f = tmp_path / "s.csv"
    f.write_bytes(b"\xef\xbb\xbf" + (HEADER + "ns,a,,,,,\n").encode())
    assert load_guest_software_csv(str(f)) == {("ns", "a"): []}


def test_apply_sets_the_data_or_the_reason():
    vms = [VMRecord(namespace="demo", name="win-dc01", os_family="windows"),
           VMRecord(namespace="demo", name="other", os_family="windows")]
    apply_guest_software(vms, None)
    assert [(v.guest_software, v.guest_software_reason) for v in vms] == [(None, GUEST_SOFTWARE_NOT_GIVEN)] * 2
    apply_guest_software(vms, load_guest_software_csv(FIXTURE))
    assert vms[0].guest_software[0]["name"] == "VMware Tools" and vms[0].guest_software_reason == ""
    assert vms[1].guest_software is None and vms[1].guest_software_reason == GUEST_SOFTWARE_NO_ROW
    assert GUEST_SOFTWARE_NOT_GIVEN == "guest software comes from the guest collector (--guest-software-csv)"
    assert GUEST_SOFTWARE_NO_ROW == "no row for this VM in the guest software CSV"


# ---- API, CLI, report.json ---------------------------------------------------------------------

def test_audit_without_the_csv_gives_the_reason_and_na():
    from harvester_reports import audit
    cluster = audit(bundle=BUNDLE).clusters[0]
    for vm in cluster.vms:
        assert vm.guest_software is None and vm.guest_software_reason == GUEST_SOFTWARE_NOT_GIVEN
    for rid in ("GUEST-VMWARE-TOOLS-LEFTOVER", "GUEST-CLOUDBASE-INIT", "GUEST-VMWARE-GHOST-DEVICES"):
        assert cluster.counts[rid]["pass"] + cluster.counts[rid]["finding"] == 1, rid  # the Linux VM only


def test_audit_with_the_csv_and_round_trip_through_json():
    from harvester_reports import AuditResult, audit, merge
    result = audit(bundle=BUNDLE, cluster_name="demo", guest_software_csv=FIXTURE)
    c = result.clusters[0]
    vms = {v.name: v for v in c.vms}
    assert vms["win-legacy"].guest_software == []
    assert vms["win-modern"].guest_software is None and vms["win-modern"].guest_software_reason == GUEST_SOFTWARE_NO_ROW
    by_rule = {}
    for f in c.findings:
        by_rule.setdefault(f.rule_id, []).append(f.target)
    assert by_rule["GUEST-VMWARE-TOOLS-LEFTOVER"] == ["demo/win-dc01"]
    assert by_rule["GUEST-CLOUDBASE-INIT"] == ["demo/win-sql"]
    assert by_rule["GUEST-VMWARE-GHOST-DEVICES"] == ["demo/win-dc01"]
    back = AuditResult.from_dict(result.to_dict())
    assert {v.name: v.guest_software for v in back.clusters[0].vms} == {n: v.guest_software for n, v in vms.items()}
    merged = merge([back, audit(bundle=BUNDLE, cluster_name="other")])
    assert all(v.guest_software is None for v in merged.clusters[1].vms)


def test_a_report_written_before_0_15_loads_with_none():
    from harvester_reports import AuditResult, audit
    doc = audit(bundle=BUNDLE).to_dict()
    for vm in doc["clusters"][0]["vms"]:
        del vm["guest_software"], vm["guest_software_reason"]
    for vm in AuditResult.from_dict(doc).clusters[0].vms:
        assert vm.guest_software is None and vm.guest_software_reason == ""


def test_bad_guest_software_csv_is_a_config_error(tmp_path):
    from harvester_reports import ConfigError, audit
    with pytest.raises(ConfigError, match="guest software CSV"):
        audit(bundle=BUNDLE, guest_software_csv=str(tmp_path / "missing.csv"))
    bad = tmp_path / "bad.csv"
    bad.write_text("namespace,vm\nns,a\n")
    with pytest.raises(ConfigError, match="kind, name"):
        audit(bundle=BUNDLE, guest_software_csv=str(bad))


def test_cli_option(tmp_path):
    import json
    from harvester_reports.cli import main
    assert main(["audit", "--bundle", BUNDLE, "--guest-software-csv", FIXTURE, "--out", str(tmp_path)]) == 0
    with open(tmp_path / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    vm = next(v for v in doc["clusters"][0]["vms"] if v["name"] == "win-dc01")
    assert vm["guest_software"][0]["name"] == "VMware Tools"
