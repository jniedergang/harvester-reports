"""0.14.0: the VM state (printableStatus) of a finding's target in the Problems tab, the affected-targets
tables of the Findings tab and findings.csv; empty for a target that is not a VM."""
import csv
import io
import re

import pytest

from harvester_reports import AuditResult, ClusterAudit, audit, merge, render_csv, render_html
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord
from harvester_reports.rules.base import Finding
from demo_report import BUNDLE

RULES = [{"id": "R-VM", "severity": "warning", "title": "a VM rule", "scope": "vm"},
         {"id": "R-HOST", "severity": "critical", "title": "a host rule", "scope": "host"}]


def _result(name="demo"):
    vms = [VMRecord(namespace="ns", name="up", running=True, printable_status="Running"),
           VMRecord(namespace="ns", name="down", printable_status="Stopped"),
           VMRecord(namespace="ns", name="old")]  # a report written before 0.4.0: state unknown
    facts = ClusterFacts(hosts=[HostRecord(name="node-1")])
    findings = [Finding("R-VM", "warning", "ns/up", "d1"), Finding("R-VM", "warning", "ns/down", "d2"),
                Finding("R-VM", "warning", "ns/old", "d3"), Finding("R-HOST", "critical", "node-1", "d4"),
                Finding("R-VM", "warning", "cluster", "d5")]
    c = ClusterAudit(name=name, source="bundle", harvester_version=None, vms=vms, cluster=facts, findings=findings,
                     counts={}, errors=[])
    return AuditResult("0.14.0", "2026-12-11T00:00:00Z", RULES, [c])


def _rows(text):
    return list(csv.reader(io.StringIO(text)))


def test_findings_csv_appends_the_vm_state_column():
    rows = _rows(render_csv(_result())["findings.csv"])
    assert rows[0][:6] == ["cluster", "rule_id", "severity", "target", "detail", "vm_state"]
    state = {r[3]: r[5] for r in rows[1:]}
    assert state == {"ns/up": "Running", "ns/down": "Stopped", "ns/old": "", "node-1": "", "cluster": ""}


def _section(html, tab):
    start = html.index("<section class='panel' id='p-%s'" % tab)
    return html[start:html.index("<!--/p-%s-->" % tab, start)]


def _headers(fragment):
    return [re.sub("<[^>]+>", "", h) for h in re.findall(r"<th\b[^>]*>(.*?)</th>", fragment)]


def test_problems_tab_has_a_vm_state_column_after_target():
    page = _section(render_html(_result()), "problems")
    heads = _headers(page[:page.index("</thead>")])
    assert heads[heads.index("Target") + 1] == "VM state"
    assert re.search(r"<th[^>]*data-tip='VM state\n[^']+'[^>]*>VM state</th>", page)
    rows = re.findall(r"<tr data-c='0'[^>]*>.*?</tr>", page, re.S)
    by_target = {}
    for row in rows:
        cells = [re.sub("<[^>]+>", "", c) for c in re.findall(r"<td\b[^>]*>(.*?)</td>", row, re.S)]
        by_target[cells[heads.index("Target")]] = cells[heads.index("VM state")]
        attr = re.search(r"data-vmstate='([^']*)'", row)
        assert attr and attr.group(1) == cells[heads.index("VM state")]
    assert by_target == {"ns/up": "Running", "ns/down": "Stopped", "ns/old": "", "node-1": "", "cluster": ""}


def test_affected_targets_tables_have_the_vm_state_before_the_detail():
    page = _section(render_html(_result()), "findings")
    table = re.search(r"<tbody class='rule' id='rule-R-VM'.*?<table class='targets'>(.*?)</table>", page, re.S).group(1)
    assert _headers(table) == ["Target", "VM state", "Detail"]  # the side panel reads the detail in the last cell
    cells = [re.sub("<[^>]+>", "", c) for c in re.findall(r"<td\b[^>]*>(.*?)</td>", table, re.S)]
    assert cells[:6] == ["ns/up", "Running", "d1", "ns/down", "Stopped", "d2"]


def test_vm_state_is_escaped():
    r = _result()
    r.clusters[0].vms[0].printable_status = "<img src=x onerror=alert(1)>"
    page = render_html(r)
    assert "<img src=x" not in page and "&lt;img src=x onerror=alert(1)&gt;" in page


def test_merged_reports_keep_the_state_per_cluster():
    both = merge([_result("alpha"), _result("beta")])
    rows = _rows(render_csv(both)["findings.csv"])
    assert {(r[0], r[3], r[5]) for r in rows[1:] if r[3] == "ns/up"} == {("alpha", "ns/up", "Running"),
                                                                      ("beta", "ns/up", "Running")}
    page = _section(render_html(both), "problems")
    heads = _headers(page[:page.index("</thead>")])
    assert heads[0] == "cluster" and heads[heads.index("Target") + 1] == "VM state"


@pytest.fixture(scope="module")
def fixture_result():
    return audit(bundle=BUNDLE, cluster_name="demo")


def test_fixture_bundle_states_reach_findings_csv(fixture_result):
    rows = _rows(render_csv(fixture_result)["findings.csv"])
    states = {r[3]: r[5] for r in rows[1:]}
    assert states.get("demo/win-legacy") == "Paused" and states.get("demo/win-sql") == "Stopped"
