import csv
import io
import json
import os
import re

import pytest

from harvester_reports import AuditResult, ClusterAudit, audit, merge, render_csv, render_html, render_json
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import Finding

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
SCRIPT_RE = re.compile(r"<script\b.*?</script>", re.S | re.I)


@pytest.fixture(scope="module")
def single():
    return audit(bundle=FIXTURE, cluster_name="demo")


@pytest.fixture(scope="module")
def multi():
    return merge([audit(bundle=FIXTURE, cluster_name="alpha"), audit(bundle=FIXTURE, cluster_name="beta")])


def test_html_is_self_contained_and_escaped(single):
    html = render_html(single)
    assert "<script src=" not in html and "<link " not in html
    assert "HW-EMULATED-NIC" in html and "win-legacy" in html
    assert "WIN-HYPERV" in html
    assert "\u2014" not in html and "\u2192" not in html


def test_html_loads_no_external_resource(multi):
    html = render_html(multi)
    for needle in ("src=", "url(", "@import", "<link"):
        assert needle not in html, needle
    hrefs = re.findall(r"href=['\"]([^'\"]*)['\"]", html)
    external = [h for h in hrefs if not h.startswith("#")]  # in-page links: tab list, top rules
    assert external and all(h.startswith("https://") for h in external)
    assert all(re.search(r"<a href=['\"]%s['\"]" % re.escape(h), html) for h in external)
    assert all(h[1:] in re.findall(r"id='([^']*)'", html) for h in hrefs if h.startswith("#"))


def test_html_scroll_wrapper_and_code_rendering(single):
    html = render_html(single)
    assert "<div class='scroll'>" in html
    assert "<code>bus: virtio</code>" in html


def test_html_findings_by_rule_order(single):
    html = render_html(single)
    assert html.index("AGENT-MISSING") < html.index("MET-CPU-THROTTLE")


def test_html_vm_table_booleans_as_yes_no(single):
    html = render_html(single)
    assert ">yes<" in html or ">no<" in html
    assert ">True<" not in html


def test_html_header_and_kpis(single, multi):
    html = render_html(single)
    assert single.tool_version in html and single.generated_at in html
    assert "1 cluster" in html
    m = render_html(multi)
    assert "2 clusters" in m


def test_html_multi_cluster_sections_and_cluster_columns(multi):
    html = re.sub(r" data-tip='[^']*'", "", render_html(multi))  # 0.12.0: header help
    assert "alpha" in html and "beta" in html
    assert html.count("<section class='cluster'") == 2
    vm_table = html[html.index("id='vms'"):]
    assert "<th>cluster</th>" in vm_table
    assert vm_table.index("alpha") < vm_table.index("beta")
    findings_part = html[html.index("Findings by rule"):html.index("id='vms'")]
    assert "<th>Cluster</th>" in findings_part


def test_html_single_cluster_findings_have_no_cluster_column(single):
    html = render_html(single)
    assert "<th>Cluster</th>" not in html


def test_html_works_without_scripts(multi):
    html = render_html(multi)
    stripped = SCRIPT_RE.sub("", html)
    assert "<script" not in stripped.lower()
    assert not re.search(r"\son[a-z]+\s*=", stripped, re.I)
    assert "<input" not in stripped.lower()
    assert "<details" in stripped and "<summary" in stripped
    # the filter control is created by the script at load time
    assert "createElement('input')" in html


def test_html_shows_error_messages_per_cluster():
    facts = ClusterFacts(errors=[{"code": "read_failed", "message": "Node: Forbidden <x>", "kind": "Node"}])
    c = ClusterAudit(name="c1", source="live", harvester_version=None, vms=[], cluster=facts,
                     findings=[], counts={}, errors=list(facts.errors))
    html = render_html(AuditResult("0.1.0", "2026-01-01T00:00:00Z", [], [c]))
    assert "Data not collected (1)" in html and "Node: Forbidden &lt;x&gt;" in html
    assert "read_failed" not in html.split("Data not collected")[0]


def test_html_reference_with_a_non_http_scheme_is_plain_text_not_a_link(single):
    result = audit(bundle=FIXTURE, cluster_name="demo")
    result.rules = [dict(result.rules[0], references=["javascript:alert(1)"])] + result.rules[1:]
    html = render_html(result)
    assert "javascript:alert(1)" in html
    assert "<a href='javascript:alert(1)'" not in html
    assert "<a href=\"javascript:alert(1)\"" not in html


def test_render_csv_has_a_cluster_column(multi):
    out = render_csv(multi)
    assert set(out) == {"vms.csv", "findings.csv", "drivers.csv", "hosts.csv", "guest-nics.csv"}
    vms = list(csv.reader(io.StringIO(out["vms.csv"])))
    assert vms[0][0] == "cluster" and "nic_models" in vms[0]
    assert {r[0] for r in vms[1:]} == {"alpha", "beta"}
    assert len(vms) == 1 + 10
    findings = list(csv.reader(io.StringIO(out["findings.csv"])))
    assert findings[0] == ["cluster", "rule_id", "severity", "target", "detail", "vm_state"]
    assert len(findings) - 1 == sum(len(c.findings) for c in multi.clusters)


def test_render_json_is_the_dict_form(single):
    text = render_json(single)
    assert text == json.dumps(single.to_dict(), indent=2)
    assert AuditResult.from_dict(json.loads(text)) == single
