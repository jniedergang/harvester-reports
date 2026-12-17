"""0.7.0 report structure: tabs as panels, sortable tables, per-VM data, Collection tab, escaping."""
import json
import re

import pytest

from conftest import EVIL, FIXTURE, H, QUOTES
from harvester_reports import AuditResult, ClusterAudit, audit, render_html
from harvester_reports.errors import make_error
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.report import assets

SCRIPT_RE = re.compile(r"<script\b.*?</script>", re.S | re.I)
TABS = ["problems", "summary", "upgrade", "findings", "vms", "hosts", "drivers", "cluster", "collection"]


@pytest.fixture(scope="module")
def single():
    return audit(bundle=FIXTURE, cluster_name="demo")


def _panel(html, tab):
    start = html.index("<section class='panel' id='p-%s'" % tab)
    end = html.index("</section><!--/p-%s-->" % tab, start)
    return html[start:end]


def _data(html):
    m = re.search(r"<script type='application/json' id='hr-data'>(.*?)</script>", html, re.S)
    return json.loads(m.group(1))


def test_panels_in_order_with_a_link_list_that_works_without_scripts(single):
    html = render_html(single)
    positions = [html.index("id='p-%s'" % t) for t in TABS]
    assert positions == sorted(positions)
    nav = html[html.index("<nav class='toc'"):html.index("</nav>")]
    assert [m for m in re.findall(r"href='#p-([a-z]+)'", nav)] == TABS
    for t in TABS:
        assert "data-tab='%s'" % t in _panel(html, t)


def test_one_executable_script_and_one_data_block(single):
    html = render_html(single)
    scripts = re.findall(r"<script\b([^>]*)>", html)
    assert scripts.count("") == 2  # 0.12.0: the theme of the switch applied in <head>, then the report script
    assert html.index("<script>") < html.index("</head>") < html.rindex("<script>")
    assert scripts.count(" type='application/json' id='hr-data'") == 1


def test_sortable_columns_declare_their_type(single):
    html = re.sub(r" data-tip='[^']*'", "", render_html(single))  # 0.12.0: the help replaces the key title
    vms = _panel(html, "vms")
    assert "<th data-type='num'>vCPU</th>" in vms
    assert "<th data-type='num'>memory GiB</th>" in vms
    findings = _panel(html, "findings")
    assert "<th data-type='sev'>Severity</th>" in findings
    assert "<th data-type='num'>Affected VMs</th>" in findings


def test_vm_rows_carry_their_index_and_findings_per_severity(single):
    html = render_html(single)
    vms = _panel(html, "vms")
    rows = re.findall(r"<tr data-c='0' data-vm='(\d+)'>", vms)
    assert rows == [str(i) for i in range(len(single.clusters[0].vms))]
    data = _data(html)
    assert [v["n"] for v in data["vms"]] == [vm.name for vm in single.clusters[0].vms]
    legacy = [v["n"] for v in data["vms"]].index("win-legacy")
    # the side panel reads a VM's findings from the target cells of the Findings table
    nic = _panel(html, "findings").split("id='rule-HW-EMULATED-NIC'")[1].split("</tbody>")[0]
    assert "<td data-vm='%d'>demo/win-legacy</td>" % legacy in nic


def test_rules_are_groups_with_an_anchor_and_a_detail_row(single):
    html = render_html(single)
    findings = _panel(html, "findings")
    assert "<tbody class='rule' id='rule-HW-EMULATED-NIC' data-sev='critical'" in findings
    assert "<tr class='more'><td colspan='8'><details" in findings
    summary = _panel(html, "summary")
    assert "href='#rule-" in summary  # top rules link to their row


def test_summary_figures(single):
    summary = _panel(render_html(single), "summary")
    c = single.clusters[0]
    windows = sum(1 for vm in c.vms if vm.os_family == "windows")
    assert "<b>%d</b>Windows VMs" % windows in summary
    assert "<b>%d</b>running" % sum(1 for vm in c.vms if vm.running) in summary
    assert "Collection complete" in summary
    assert single.tool_version in summary


def test_collection_tab_lists_kinds_and_the_rbac_hints(hostile):
    html = render_html(hostile)
    col = _panel(html, "collection")
    assert "Data not collected (4)" in col
    assert "<td>Setting</td>" in col and "forbidden" in col
    assert "examples/rbac-readonly.yaml" in col
    assert "auth can-i list settings.harvesterhci.io -A" in col
    assert "examples/rbac-guest-drivers.yaml" in col
    assert "auth can-i create pods --subresource=exec -n " in col
    # the access assistant does the same in one command
    assert "harvester-reports access create --admin-kubeconfig" in col
    assert "--guest-drivers" in col
    assert "harvester-reports access check --kubeconfig ./audit.yaml" in col
    assert "Guest agent" in col


def test_collection_complete_and_no_hint_without_errors(single):
    col = _panel(render_html(single), "collection")
    assert "rbac-readonly.yaml" not in col
    assert "<span class='st read'>read</span>" in col


def test_a_partial_collection_links_to_the_collection_tab():
    facts = ClusterFacts(errors=[make_error("read_failed", "Node: Forbidden", kind="Node")], collected=["VirtualMachine"])
    c = ClusterAudit(name="c1", source="live", harvester_version=None, vms=[VMRecord("ns", "a")], cluster=facts,
                     errors=list(facts.errors))
    summary = _panel(render_html(AuditResult("0.7.0", "2026-12-03T00:00:00Z", [], [c])), "summary")
    assert "href='#p-collection'" in summary and "Partial collection" in summary


def test_multi_cluster_scopes(synthetic):
    html = render_html(synthetic)
    summary = _panel(html, "summary")
    assert "<div class='scope' data-scope='*'>" in summary
    assert "<section class='cluster' data-scope='1' data-only='1'>" in summary
    assert "<tr data-c='1' data-vm=" in _panel(html, "vms")
    assert _data(html)["clusters"] == ["alpha", "beta"]


def test_hostile_strings_are_never_rendered_unescaped(hostile):
    html = render_html(hostile)
    assert EVIL not in html and QUOTES not in html
    assert "<img" not in html.lower()
    # every panel shows the hostile data, escaped
    for t in TABS:
        if t != "summary":
            assert "&lt;img src=x onerror=alert(1)&gt;" in _panel(html, t), t
    data = _data(html)
    assert data["vms"][0]["n"] == H and data["clusters"] == [H]
    assert data["vms"][1]["why"] == H
    assert data["hosts"][0]["n"] == "node" + H and data["hosts"][0]["s"][0][1] == H


def test_the_script_never_writes_markup():
    for needle in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function("):
        assert needle not in assets.JS + assets.THEME_BOOT, needle


def test_assets_stay_small_and_free_of_external_resources():
    size = len(assets.CSS.encode()) + len(assets.JS.encode())
    assert size < 64 * 1024, size  # 0.12.0: two themes, help layer, interactive views
    for needle in ("src=", "url(", "@import", "http://", "https://", "\u2014", "\u2192"):
        assert needle not in assets.CSS + assets.JS, needle


def test_print_view_expands_everything():
    assert "@media print" in assets.CSS
    assert "beforeprint" in assets.JS and "afterprint" in assets.JS


def test_without_scripts_nothing_interactive_is_left_behind(synthetic):
    stripped = SCRIPT_RE.sub("", render_html(synthetic))
    stripped = stripped[stripped.index("</head>"):]  # the stylesheet names states the script sets
    for needle in ("<button", "<input", "<select", "role='tab'", "aria-sort"):
        assert needle not in stripped, needle
    assert not re.search(r"<[^>]*\shidden[\s>=]", stripped)


def test_problems_lists_every_finding_most_severe_first(single):
    html = render_html(single)
    problems = _panel(html, "problems")
    rows = re.findall(r"<tr data-c='0' data-fsev='([a-z]+)' data-rule='([^']+)' data-kind='([a-zA-Z]+)'", problems)
    c = single.clusters[0]
    assert len(rows) == len(c.findings)
    rank = {"critical": 0, "warning": 1, "info": 2}
    assert [(s, r) for s, r, _ in rows] == sorted(((f.severity, f.rule_id) for f in c.findings),
                                                   key=lambda x: (rank[x[0]], x[1]))
    assert {k for _, _, k in rows} <= {"VM", "host", "cluster", "fleet"}
    assert "VM" in {k for _, _, k in rows}
    assert "href='#rule-HW-EMULATED-NIC'" in problems and "data-vm=" in problems
    assert _data(html)["nf"] == len(c.findings)


def test_summary_severity_figures_link_to_problems(single):
    summary = _panel(render_html(single), "summary")
    for sev in ("critical", "warning", "info"):
        assert "<a class='kpi k-%s' href='#p-problems' data-sev='%s'" % (sev, sev) in summary


def test_a_report_without_findings_has_an_empty_problems_tab():
    c = ClusterAudit(name="clean", source="bundle", harvester_version="v1.8.2", vms=[], cluster=ClusterFacts(),
                     findings=[], counts={}, errors=[])
    html = render_html(AuditResult("0.9.0", "2026-12-04T00:00:00Z", [], [c]))
    assert "No finding" in _panel(html, "problems") and "<table id='problems'" not in html
    assert _data(html)["nf"] == 0  # the script opens the Summary tab by default


def test_findings_csv_follows_the_problems_order(single):
    from harvester_reports import render_csv
    lines = render_csv(single)["findings.csv"].splitlines()[1:]
    rank = {"critical": 0, "warning": 1, "info": 2}
    keys = [(rank[l.split(",")[2]], l.split(",")[1]) for l in lines]
    assert keys == sorted(keys) and len(keys) == len(single.clusters[0].findings)


def test_rbac_hint_checks_namespaced_kinds_in_their_namespace(hostile):
    # the Jobs are listed in harvester-system only: a Role there is enough, -A would say no
    import copy
    result = copy.deepcopy(hostile)
    result.clusters[0].errors.append(make_error("read_failed", "SystemJob: Error from server (Forbidden): x",
                                                kind="SystemJob"))
    col = _panel(render_html(result), "collection")
    assert "auth can-i list jobs.batch -n harvester-system" in col
    assert "auth can-i list jobs.batch -A" not in col
