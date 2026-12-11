"""0.8.0 report: Hosts tab, host side panel data, host findings, Collection sources, hosts.csv."""
import csv
import io
import json
import re

import pytest

from demo_report import demo_result
from harvester_reports import render_csv, render_html
from harvester_reports.report.tabular import HOST_COLUMNS


@pytest.fixture(scope="module")
def demo():
    return demo_result()


def _panel(html, tab):
    return html[html.index("id='p-%s'" % tab):html.index("<!--/p-%s-->" % tab)]


def _data(html):
    m = re.search(r"<script type='application/json' id='hr-data'>(.*?)</script>", html, re.S)
    return json.loads(m.group(1))


def test_hosts_tab_lists_every_node_with_its_findings(demo):
    html = render_html(demo)
    hosts = re.sub(r" data-tip='[^']*'", "", _panel(html, "hosts"))  # 0.12.0: header help
    assert hosts.count("<tr data-c='0' data-host=") == 4
    assert "<th class='hostname'>host</th>" in hosts and "rule-CLUSTER-N1-HEADROOM" in hosts
    assert "support bundle for 3 of 4 hosts" in hosts and "Prometheus for 4 of 4 hosts" in hosts
    assert "vmnet-br 1500" in hosts  # MTU summary of node-c


def test_host_findings_link_to_the_host_panel_and_scope_is_host(demo):
    html = render_html(demo)
    findings = _panel(html, "findings")
    assert "data-scope-v='host'" in findings
    assert re.search(r"<td data-host='\d+'>node-b</td><td></td><td>4.0 GiB of swap</td>", findings)  # 0.14.0: empty VM state
    assert "data-fsev='info'" in findings  # a finding severity kept next to its target


def test_host_panel_data_has_topics_with_source_and_date(demo):
    data = _data(render_html(demo))
    node_b = next(h for h in data["hosts"] if h["n"] == "node-b")
    topics = dict((t, rows) for t, rows in node_b["t"])
    swap = next(r for r in topics["CPU and memory"] if r[0] == "Swap GiB")
    assert swap[1] == "4" and swap[2] == ["bundle", "2026-11-30T09:15:00Z"]
    threads = next(r for r in topics["CPU and memory"] if r[0] == "Threads")
    assert threads[2][0] == "api"
    nics = next(r for r in topics["Network"] if r[0] == "Interfaces")
    assert "eth1: MTU 9000, 1000 Mb/s" in nics[1] and nics[2][0] == "prometheus"
    assert [s[0] for s in node_b["s"]] == ["Kubernetes API", "support bundle", "Prometheus"]
    node_d = next(h for h in data["hosts"] if h["n"] == "node-d")
    assert node_d["s"][1][1:3] == ["missing", "this node was not collected in the support bundle"]


def test_summary_and_collection_show_hosts(demo):
    html = render_html(demo)
    summary = _panel(html, "summary")
    assert "<b>4</b>hosts" in summary and "hosts with findings" in summary
    collection = _panel(html, "collection")
    assert "<h3>Host data sources</h3>" in collection
    assert "this node was not collected in the support bundle" in collection
    assert "LonghornNode" in collection and "VlanStatus" in collection


def test_hosts_csv(demo):
    text = render_csv(demo)["hosts.csv"]
    rows = list(csv.DictReader(io.StringIO(text)))
    assert list(rows[0]) == ["cluster"] + HOST_COLUMNS
    a = next(r for r in rows if r["name"] == "node-a")
    assert a["numa_nodes"] == "2" and a["vms_running"] and a["sources"] == "api:ok bundle:ok prometheus:ok"
    assert a["iscsi_sessions"] == "3 (1 target)"


def test_a_report_without_hosts_still_renders():
    result = demo_result()
    result.clusters[0].cluster.hosts = []
    html = render_html(result)
    assert "No host data in this report" in _panel(html, "hosts")
    assert render_csv(result)["hosts.csv"].strip() == ",".join(["cluster"] + HOST_COLUMNS)


def test_demo_host_panel_and_problems_show_the_090_data(demo):
    html = render_html(demo)
    node_b = next(h for h in _data(html)["hosts"] if h["n"] == "node-b")
    rows = {label: text for _, items in node_b["t"] for label, text, _ in items}
    assert rows["Filesystems"].startswith("/usr/local: 91% of 147G")
    assert rows["Link downs (logs)"].startswith("ens1f0: 4")
    assert rows["Processes in D / Z state"].startswith("D: 1")
    assert "NodeNotReady x2" in rows["Warning events"]
    problems = html[html.index("id='p-problems'"):html.index("<!--/p-problems-->")]
    for rule in ("HOST-STORAGE-PATH-EVENTS", "HOST-LINK-FLAPS", "HOST-NIC-FIRMWARE-SKEW", "HOST-FS-FULL",
                 "HOST-DISK-HEALTH", "HOST-STUCK-PROCESSES", "EVENTS-WARNINGS", "PDB-BLOCKS-DRAIN"):
        assert "data-rule='%s'" % rule in problems, rule
    assert "data-kind='cluster' data-scope-v='cluster'" in problems
