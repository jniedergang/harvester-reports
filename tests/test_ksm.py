"""0.12.0 KSM per node: the Ksmtuned objects (ksmtuneds.node.harvesterhci.io) read in bundle and live
modes, the host fields, the Hosts table and panel, and rule HOST-KSM-OFF-OVERCOMMIT."""
import pytest

from harvester_reports import render_html
from harvester_reports.access import readonly_manifests
from harvester_reports.config import merge_config
from harvester_reports.model import ClusterFacts, HostRecord
from harvester_reports.report.tabular import HOST_COLUMNS, host_row
from harvester_reports.rules.host_rules import HOST_RULES
from harvester_reports.sources.bundle import load_bundle
from harvester_reports.sources.live import OPTIONAL, RESOURCES, KubectlError, load_live
from demo_report import BUNDLE, demo_result
from test_live import fake_runner_factory

RULE = next(r for r in HOST_RULES if r.id == "HOST-KSM-OFF-OVERCOMMIT")
CFG = merge_config({})


@pytest.fixture(scope="module")
def demo():
    return demo_result()


def _host(name="h1", run="stop", alloc=100.0, guest=50.0, **kw):
    h = HostRecord(name=name, alloc_memory_gib=alloc, memory_running_gib=guest, ksm_run=run, **kw)
    h.sources = {"api": {"status": "ok", "detail": "", "captured_at": ""}}
    return h


def _check(hosts, overcommit=None, collected=("Ksmtuned",)):
    facts = ClusterFacts(hosts=hosts, overcommit={"memory": 100} if overcommit is None else overcommit,
                         collected=list(collected))
    return RULE.check_fleet([], facts, CFG)


def test_the_bundle_reads_the_ksmtuned_objects():
    snap = load_bundle(BUNDLE, host_files=False)
    assert "Ksmtuned" in snap.collected
    assert sorted(o["metadata"]["name"] for o in snap.objects["Ksmtuned"]) == ["node-a", "node-b", "node-c"]


def test_live_reads_the_kind_as_optional_and_records_a_forbidden():
    assert RESOURCES["Ksmtuned"] == "ksmtuneds.node.harvesterhci.io" and "Ksmtuned" in OPTIONAL
    ksm = {"metadata": {"name": "n1"}, "spec": {"run": "run"}, "status": {"sharing": 10}}
    snap = load_live(guest=False, runner=fake_runner_factory({"get ksmtuneds.node.harvesterhci.io": {"items": [ksm]},
                                                              "get nodes": {"items": []}}, []))
    assert snap.objects["Ksmtuned"] == [ksm]
    missing = KubectlError('error: the server doesn\'t have a resource type "ksmtuneds"')
    snap = load_live(guest=False, runner=fake_runner_factory({"get ksmtuneds": missing, "get nodes": {"items": []}}, []))
    assert "Ksmtuned" not in snap.collected and not [e for e in snap.errors if e.get("kind") == "Ksmtuned"]
    forbidden = KubectlError('Error from server (Forbidden): ksmtuneds.node.harvesterhci.io is forbidden')
    snap = load_live(guest=False, runner=fake_runner_factory({"get ksmtuneds": forbidden, "get nodes": {"items": []}}, []))
    assert [e for e in snap.errors if e.get("kind") == "Ksmtuned" and "Forbidden" in e["message"]]


def test_the_readonly_role_grants_the_kind():
    rules = readonly_manifests()[1]["rules"]
    assert {"apiGroups": ["node.harvesterhci.io"], "resources": ["ksmtuneds"], "verbs": ["get", "list"]} in rules


def test_hosts_carry_the_ksm_state_and_the_memory_saved(demo):
    hosts = {h.name: h for h in demo.clusters[0].cluster.hosts}
    b = hosts["node-b"]
    assert (b.ksm_run, b.ksm_mode, b.ksm_phase, b.ksm_shared, b.ksm_sharing, b.ksm_unshared, b.ksm_full_scans) == (
        "run", "standard", "Running", 21000, 120000, 340000, 42)
    assert b.data_sources["ksm_run"][0] == "api"
    assert hosts["node-a"].ksm_run == "stop" and hosts["node-d"].ksm_run is None
    row = host_row(b)
    assert row["ksm"] == "run (Running)" and row["ksm_saved_mib"] == 469
    assert HOST_COLUMNS[-2:] == ["ksm", "ksm_saved_mib"]
    assert host_row(hosts["node-d"])["ksm"] == "" and host_row(hosts["node-d"])["ksm_saved_mib"] == ""


def test_the_hosts_table_and_panel_show_ksm(demo):
    page = render_html(demo)
    table = page[page.index("<table id='hosts'"):]
    table = table[:table.index("</table>")]
    assert ">KSM</th>" in table and ">KSM saved MiB</th>" in table and "<td>run (Running)</td><td>469</td>" in table
    assert '"KSM"' in page and "469 MiB saved" in page


@pytest.mark.parametrize("host,overcommit,status", [
    (_host(run="run"), 150, "pass"),
    (_host(run="stop"), 100, "pass"),
    (_host(run="stop"), 150, "finding"),
    (_host(run="prune", guest=120.0), 100, "finding"),
    (_host(run=None), 150, "na"),
    # missing data gives na, never pass (the overcommit setting or the guest memory unknown)
    (_host(run="stop"), None, "na"),
    (_host(run="stop", guest=None), None, "na"),
    (_host(run="stop", guest=None), 100, "na"),
    (_host(run="stop", alloc=None), 100, "na"),
    # what is known still proves a finding
    (_host(run="stop", guest=120.0), None, "finding"),
    (_host(run="stop", guest=None), 150, "finding"),
])
def test_the_rule_flags_ksm_stopped_under_memory_overcommit(host, overcommit, status):
    findings, counts = _check([host], {} if overcommit is None else {"memory": overcommit})
    assert counts[status] == 1 and len(findings) == (status == "finding")
    if findings:
        assert findings[0].severity == "info" and "KSM" in findings[0].detail


def test_the_rule_is_na_when_the_kind_was_not_read():
    findings, counts = _check([_host(run=None)], {"memory": 150}, collected=())
    assert counts["na"] == 1 and not findings


def test_the_demo_flags_the_overcommitted_host_only(demo):
    c = demo.clusters[0]
    found = [f.target for f in c.findings if f.rule_id == "HOST-KSM-OFF-OVERCOMMIT"]
    assert found == ["node-a"]
    assert c.counts["HOST-KSM-OFF-OVERCOMMIT"]["na"] >= 1  # node-d has no Ksmtuned object


def test_the_forbidden_demo_is_not_evaluable_where_the_ratio_is_unknown():
    """Settings Forbidden: the overcommit ratio is unknown, so a stopped KSM host without a proven
    overcommit is na, not pass."""
    c = demo_result(forbidden=True).clusters[0]
    assert c.cluster.overcommit == {}
    findings = {f.target for f in c.findings if f.rule_id == "HOST-KSM-OFF-OVERCOMMIT"}
    assert findings == {"node-a"}  # guest memory above allocatable is still a proof
    assert c.counts["HOST-KSM-OFF-OVERCOMMIT"]["pass"] == 1  # node-b, ksmtuned running
