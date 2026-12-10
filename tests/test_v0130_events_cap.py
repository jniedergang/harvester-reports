"""0.13.0: Warning events are aggregated and capped in report.json; the rules still read every event."""
import json

from harvester_reports import AuditResult, ClusterAudit, render_json
from harvester_reports.config import merge_config
from harvester_reports.model import WARNING_EVENTS_KEPT, ClusterFacts, aggregate_events, build_model
from harvester_reports.rules.base import all_rules
from harvester_reports.snapshot import Snapshot, slim_event

RULES = {r.id: r for r in all_rules()}


def _event(i, reason="FailedMount", name=None, count=1, last=None):
    name = name or "virt-launcher-vm%d-abcde" % i
    return slim_event({"type": "Warning", "reason": reason, "count": count, "message": "m" * 300,
                       "firstTimestamp": "2026-11-30T08:00:00Z",
                       "lastTimestamp": last or "2026-11-30T%02d:%02d:%02dZ" % (9 + i // 3600 % 10, i // 60 % 60, i % 60),
                       "involvedObject": {"kind": "Pod", "name": name, "namespace": "demo"},
                       "metadata": {"namespace": "demo", "name": "e%d" % i}})


def _facts(events):
    snap = Snapshot(source="live")
    snap.add("Event", events)
    _, facts = build_model(snap, merge_config({}))
    return facts


def test_aggregate_merges_one_object_and_reason():
    evs = [{"namespace": "a", "kind": "Pod", "reason": "R", "name": "p", "count": 2, "first": "2026-01-02",
            "last": "2026-01-03", "message": "old", "component": "x"},
           {"namespace": "a", "kind": "Pod", "reason": "R", "name": "p", "count": 3, "first": "2026-01-01",
            "last": "2026-01-05", "message": "new", "component": "y"},
           {"namespace": "a", "kind": "Pod", "reason": "Other", "name": "p", "count": 1, "first": "", "last": "2026-01-04",
            "message": "", "component": ""}]
    out, dropped = aggregate_events(evs)
    assert dropped == 0 and [(e["reason"], e["count"], e["events"]) for e in out] == [("R", 5, 2), ("Other", 1, 1)]
    assert (out[0]["first"], out[0]["last"], out[0]["message"], out[0]["component"]) == (
        "2026-01-01", "2026-01-05", "new", "y")


def test_cap_keeps_the_most_recent_and_records_the_total_and_dropped():
    events = [_event(i) for i in range(WARNING_EVENTS_KEPT + 500)]
    facts = _facts(events)
    assert facts.warning_events_total == WARNING_EVENTS_KEPT + 500
    assert len(facts.warning_events) == WARNING_EVENTS_KEPT and facts.warning_events_dropped == 500
    lasts = [e["last"] for e in facts.warning_events]
    assert lasts == sorted(lasts, reverse=True)
    assert min(lasts) >= max(e["lastTimestamp"] for e in events[:500])  # the oldest ones were dropped
    # the rules still see every event, not the capped list
    assert len(facts.all_warning_events()) == WARNING_EVENTS_KEPT + 500
    findings, _ = RULES["EVENTS-WARNINGS"].check_fleet([], facts, merge_config({}))
    assert "%d event(s)" % (WARNING_EVENTS_KEPT + 500) in findings[0].detail


def test_report_json_stays_bounded():
    """5,141 events of a cold-boot bundle gave 2.7 MB of report.json before 0.13.0."""
    facts = _facts([_event(i) for i in range(6000)])
    result = AuditResult("t", "t", [], [ClusterAudit(name="c", source="live", harvester_version=None, cluster=facts)])
    text = render_json(result)
    cluster = json.loads(text)["clusters"][0]["cluster"]
    assert len(cluster["warning_events"]) == WARNING_EVENTS_KEPT
    assert cluster["warning_events_total"] == 6000 and cluster["warning_events_dropped"] == 5000
    assert "_raw_warning_events" not in text
    assert len(text.encode()) < 800 * 1024


def test_a_report_read_back_gives_the_aggregated_list_to_readers():
    facts = _facts([_event(1), _event(2)])
    result = AuditResult("t", "t", [], [ClusterAudit(name="c", source="live", harvester_version=None, cluster=facts)])
    back = AuditResult.from_dict(json.loads(render_json(result)))
    f = back.clusters[0].cluster
    assert f.all_warning_events() == f.warning_events and len(f.warning_events) == 2
    assert ClusterFacts().all_warning_events() is None
