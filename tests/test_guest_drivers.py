"""Guest driver data: model attachment, reasons, CSV precedence and report compatibility."""
import json
import os

import pytest

from harvester_reports import AuditResult, ConfigError, audit
from harvester_reports.config import DEFAULTS
from harvester_reports.drivers import apply_drivers
from harvester_reports.model import build_model
from harvester_reports.snapshot import Snapshot

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
BLOCK = {"name": "SUSE Block Driver for Windows", "version": "2.6.0.24", "date": "2026-10-19",
         "vendor_id": 0x1af4, "device_id": 0x1042, "source": "agent", "signature": ""}


def _snap(source="live", running=("a", "b"), stopped=("c",)):
    snap = Snapshot(source=source)
    names = list(running) + list(stopped)
    snap.add("VirtualMachine", [{"metadata": {"name": n, "namespace": "ns"}} for n in names])
    snap.add("VirtualMachineInstance", [{"metadata": {"name": n, "namespace": "ns"}, "status": {"phase": "Running"}}
                                        for n in running])
    return snap


def test_model_attaches_collected_drivers_and_reasons():
    snap = _snap()
    snap.drivers_collection = True
    snap.drivers[("ns", "a")] = [dict(BLOCK)]
    snap.drivers_reason[("ns", "b")] = "exec forbidden"
    vms, facts = build_model(snap, DEFAULTS)
    by = {v.name: v for v in vms}
    assert by["a"].drivers == [BLOCK] and by["a"].drivers_reason == ""
    assert by["b"].drivers == [] and by["b"].drivers_reason == "exec forbidden"
    assert by["c"].drivers_reason == "VM not running"
    assert facts.vmdp_latest == DEFAULTS["vmdp_latest"]


def test_model_reason_when_collection_is_off_or_from_a_bundle():
    vms, _ = build_model(_snap(), DEFAULTS)
    assert {v.drivers_reason for v in vms} == {"collection not enabled (--collect-guest-drivers)"}
    vms, _ = build_model(_snap(source="bundle"), DEFAULTS)
    assert {v.drivers_reason for v in vms} == {"bundle mode (no guest agent query)"}


def test_csv_wins_over_the_agent_for_its_vms():
    snap = _snap()
    snap.drivers_collection = True
    snap.drivers[("ns", "a")] = [dict(BLOCK)]
    snap.drivers_reason[("ns", "b")] = "guest agent not connected"
    vms, _ = build_model(snap, DEFAULTS)
    csv_entry = dict(BLOCK, version="2.6.0.20", source="csv")
    apply_drivers(vms, {("ns", "a"): [csv_entry], ("ns", "b"): [csv_entry]})
    by = {v.name: v for v in vms}
    assert by["a"].drivers == [csv_entry] and by["b"].drivers == [csv_entry]
    assert by["b"].drivers_reason == ""


def test_audit_refuses_driver_collection_from_a_bundle():
    with pytest.raises(ConfigError, match="live"):
        audit(bundle=FIXTURE, collect_guest_drivers=True)


def test_bundle_audit_explains_the_missing_driver_data():
    result = audit(bundle=FIXTURE)
    assert {v.drivers_reason for v in result.clusters[0].vms} == {"bundle mode (no guest agent query)"}


def test_bundle_audit_with_a_csv_records_the_source(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version,driver_date\n"
                 "demo,win-legacy,SUSE Block Driver for Windows,2.6.0.20,2025-01-02\n")
    result = audit(bundle=FIXTURE, drivers_csv=str(f))
    vm = next(v for v in result.clusters[0].vms if v.name == "win-legacy")
    assert vm.drivers == [{"name": "SUSE Block Driver for Windows", "version": "2.6.0.20", "date": "2025-01-02",
                           "vendor_id": None, "device_id": None, "source": "csv", "signature": ""}]
    assert vm.drivers_reason == ""


def test_older_report_driver_entries_get_defaults():
    d = audit(bundle=FIXTURE).to_dict()
    vm = d["clusters"][0]["vms"][0]
    vm["drivers"] = [{"name": "SUSE Network Driver for Windows", "version": "2.6.1.44"}]
    del vm["drivers_reason"]
    del d["clusters"][0]["cluster"]["vmdp_latest"]
    again = AuditResult.from_dict(json.loads(json.dumps(d)))
    loaded = again.clusters[0].vms[0]
    assert loaded.drivers == [{"name": "SUSE Network Driver for Windows", "version": "2.6.1.44", "date": "",
                               "vendor_id": None, "device_id": None, "source": "csv", "signature": ""}]
    assert loaded.drivers_reason == ""
    assert again.clusters[0].cluster.vmdp_latest == {}


def test_round_trip_keeps_driver_entries():
    result = audit(bundle=FIXTURE)
    result.clusters[0].vms[0].drivers = [dict(BLOCK)]
    again = AuditResult.from_dict(json.loads(json.dumps(result.to_dict())))
    assert again == result
