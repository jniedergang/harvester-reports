"""0.11.0 report: load column, host panel blocks (load and CPU, disk I/O, kernel, vulnerabilities,
packages), the OS image table of the Cluster tab and the new hosts.csv columns."""
import csv
import io
import json
import re

import pytest

from demo_report import demo_result
from harvester_reports import AuditResult, ClusterAudit, render_csv, render_html
from harvester_reports.model import ClusterFacts, HostRecord
from harvester_reports.report.tabular import HOST_COLUMNS


@pytest.fixture(scope="module")
def demo():
    return demo_result()


def _panel(html, tab):
    return html[html.index("id='p-%s'" % tab):html.index("<!--/p-%s-->" % tab)]


def _rows(html, host):
    m = re.search(r"<script type='application/json' id='hr-data'>(.*?)</script>", html, re.S)
    h = next(x for x in json.loads(m.group(1))["hosts"] if x["n"] == host)
    return {label: (text, src) for _, items in h["t"] for label, text, src in items}, [t for t, _ in h["t"]]


def test_hosts_table_has_the_load_per_thread_column(demo):
    hosts = re.sub(r" data-tip='[^']*'", "", _panel(render_html(demo), "hosts"))  # 0.12.0: header help
    assert "<th data-type='num'>load 15 min / threads</th>" in hosts


def test_host_panel_shows_the_0110_blocks(demo):
    rows, topics = _rows(render_html(demo), "node-b")
    for topic in ("Load and CPU (snapshot)", "Disk I/O (snapshot)", "Kernel", "CPU vulnerabilities", "Packages"):
        assert topic in topics, topic
    assert rows["Load average"][0].startswith("4.1, 3.5, 3.2 (1, 5, 15 min) at 07:20:57")
    assert rows["Load average"][1][0] == "bundle"
    assert "iowait 25%" in rows["CPU snapshot (mpstat)"][0] and "3 s at 07:21:00" in rows["CPU snapshot (mpstat)"][0]
    assert "sda (OS disk, Longhorn disk): " in rows["iostat"][0] and "util 95%" in rows["iostat"][0]
    assert rows["Taint"][0].startswith("12288: O (externally built (out-of-tree) module loaded), E (")
    assert rows["Third-party modules"][0] == "demofc 1.0.3: out of tree, unsigned"
    assert "spectre_v2: Vulnerable" in rows["Status"][0]
    assert rows["Image build date"][0] == "2026-08-06 01:49:02" and rows["Package list"][0].startswith("8 packages")


def test_cluster_tab_has_the_os_image_table(demo):
    cluster = _panel(render_html(demo), "cluster")
    assert "<h3>OS image</h3>" in cluster
    assert re.search(r"<td>node-c</td><td>[^<]*</td><td>ucode-amd 20251203-1.1, ucode-intel 20260512-1.1</td>"
                     r"<td>2026-10-01 10:00:00</td><td>8</td><td>2: ucode-intel, zlib</td>", cluster)
    assert "<td>node-d</td>" in cluster  # not collected: an empty row


def test_demo_problems_show_the_0110_rules(demo):
    problems = _panel(render_html(demo), "problems")
    for rule in ("HOST-LOAD-HIGH", "HOST-CPU-SNAPSHOT", "HOST-DISK-IO-SNAPSHOT", "HOST-KERNEL-TAINTED",
                 "HOST-MODULES-THIRD-PARTY", "HOST-CPU-VULNERABLE", "CLUSTER-OS-IMAGE-SKEW", "CLUSTER-MITIGATION-SKEW"):
        assert "data-rule='%s'" % rule in problems, rule


def test_hosts_csv_new_columns_are_appended(demo):
    assert HOST_COLUMNS[-11:-2] == ["load_1", "load_5", "load_15", "load_per_thread", "kernel_tainted", "taint_flags",
                                    "image_build_date", "ucode_intel", "ucode_amd"]  # 0.12.0 appends ksm columns
    assert HOST_COLUMNS.index("sources") == 24  # earlier columns keep their position
    rows = {r["name"]: r for r in csv.DictReader(io.StringIO(render_csv(demo)["hosts.csv"]))}
    b = rows["node-b"]
    assert (b["load_15"], b["kernel_tainted"], b["taint_flags"]) == ("3.2", "12288", "O E")
    assert b["image_build_date"] == "2026-08-06 01:49:02" and b["ucode_intel"] == "20260210-1.1"
    assert rows["node-d"]["load_15"] == "" and rows["node-d"]["kernel_tainted"] == ""


def test_new_strings_are_escaped():
    evil = "<img src=x onerror=alert(1)>"
    h = HostRecord(name="node-x", kernel=evil, image_build_date=evil, third_party_modules=[
        {"name": evil, "version": evil, "signer": evil, "intree": ""}], modules_checked=1,
        os_packages={"count": 1, "digest": evil, "versions": {"ucode-intel": evil}},
        packages_differing=[{"name": evil, "version": evil, "others": evil}], packages_differing_count=1,
        cpu_vulnerabilities={"x": evil}, sources={"bundle": {"status": "ok", "detail": "", "captured_at": ""}})
    c = ClusterAudit(name="c", source="bundle", harvester_version=None, vms=[], cluster=ClusterFacts(hosts=[h]),
                     findings=[], counts={}, errors=[])
    html = render_html(AuditResult("0.11.0", "2026-12-09T00:00:00Z", [], [c]))
    assert evil not in html and "&lt;img src=x onerror=alert(1)&gt;" in _panel(html, "cluster")
