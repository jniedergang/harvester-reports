"""Guest drivers in the reports: HTML section (synthesis, per-VM table, missing data) and drivers.csv."""
import csv
import io
import re

from harvester_reports import AuditResult, ClusterAudit, render_csv, render_html
from harvester_reports.model import ClusterFacts, VMRecord

SCRIPT_RE = re.compile(r"<script\b.*?</script>", re.S | re.I)


def _d(name, version, date="", source="agent", vendor=0x1af4, device=0x1042):
    return {"name": name, "version": version, "date": date, "vendor_id": vendor, "device_id": device,
            "source": source}


BLOCK = "SUSE Block Driver for Windows"
NET = "SUSE Network Driver for Windows"


def _result(vms, name="demo", latest=None):
    facts = ClusterFacts(vmdp_latest=latest if latest is not None else {"SUSE Block Driver": "2.6.0.24"})
    c = ClusterAudit(name=name, source="live", harvester_version="v1.9.1", vms=vms, cluster=facts)
    return AuditResult("0.6.0", "2026-12-02T00:00:00Z", [], [c])


def _fleet():
    return [
        VMRecord(namespace="ns", name="a", drivers=[_d(BLOCK, "2.6.0.24", "2026-10-19"), _d(NET, "2.6.1.51")]),
        VMRecord(namespace="ns", name="b", drivers=[_d(BLOCK, "2.6.0.24", "2026-10-19")]),
        VMRecord(namespace="ns", name="c", drivers=[_d(BLOCK, "2.6.0.20", "2025-03-01", source="csv",
                                                       vendor=None, device=None)]),
        VMRecord(namespace="ns", name="d", drivers_reason="guest agent not connected"),
        VMRecord(namespace="ns", name="e", drivers_reason="guest agent not connected"),
        VMRecord(namespace="ns", name="f", drivers_reason="VM not running"),
    ]


def _section(html):
    start = html.index("<h2>Guest drivers</h2>")
    return html[start:html.index("<h2>", start + 5)]


def test_synthesis_counts_vms_per_version_and_marks_latest_and_mixed():
    sec = _section(render_html(_result(_fleet())))
    block_row = re.search(r"<tr><td>SUSE Block Driver for Windows.*?</tr>", sec).group(0)
    assert "mixed" in block_row
    assert "<span class='ver latest'>2.6.0.24</span> 2 VMs" in block_row
    assert "<span class='ver older'>2.6.0.20</span> 1 VM" in block_row
    assert block_row.index("2.6.0.24") < block_row.index("2.6.0.20")  # newest first
    net_row = re.search(r"<tr><td>SUSE Network Driver for Windows.*?</tr>", sec).group(0)
    assert "mixed" not in net_row


def test_counts_of_vms_with_and_without_data_and_reasons():
    sec = _section(render_html(_result(_fleet())))
    assert "3 of 6 VMs with driver data (guest agent 2, CSV 1)" in sec
    assert "VMs without driver data: 3" in sec
    assert "<tr><td>guest agent not connected</td><td>2</td></tr>" in sec
    assert "<tr><td>VM not running</td><td>1</td></tr>" in sec


def test_per_vm_table_is_in_the_page_without_scripts():
    html = SCRIPT_RE.sub("", render_html(_result(_fleet())))
    sec = _section(html)
    assert "<table id='drivers'>" in sec
    assert "<td>ns</td><td>c</td><td>SUSE Block Driver for Windows</td><td>2.6.0.20</td><td>2025-03-01</td><td>csv</td>" in sec
    assert "<details><summary>Drivers per VM (4 entries)</summary>" in sec


def test_filter_script_covers_the_driver_table():
    html = render_html(_result(_fleet()))
    script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
    assert "'drivers'" in script and "'vms'" in script


def test_no_driver_data_shows_the_reason():
    vms = [VMRecord(namespace="ns", name=n, drivers_reason="bundle mode (no guest agent query)") for n in "ab"]
    sec = _section(render_html(_result(vms)))
    assert "No driver data" in sec and "bundle mode (no guest agent query)" in sec
    assert "<table id='drivers'>" not in sec


def test_report_from_before_0_6_0_uses_the_default_reference_and_unknown_reason():
    vms = [VMRecord(namespace="ns", name="a", drivers=[{"name": BLOCK, "version": "2.6.0.24"}]),
           VMRecord(namespace="ns", name="b")]
    sec = _section(render_html(_result(vms, latest={})))
    assert "<span class='ver latest'>2.6.0.24</span>" in sec
    assert "<tr><td>unknown</td><td>1</td></tr>" in sec


def test_section_escapes_driver_names():
    vms = [VMRecord(namespace="ns", name="a", drivers=[_d("<b>x</b>", "1")])]
    assert "<b>x</b>" not in render_html(_result(vms))


def test_drivers_csv_columns_rows_and_formula_escaping():
    vms = _fleet() + [VMRecord(namespace="ns", name="g", drivers=[_d("=HYPERLINK(1)", "-1", source="csv")])]
    out = render_csv(_result(vms))
    assert set(out) == {"vms.csv", "findings.csv", "drivers.csv", "hosts.csv", "guest-nics.csv"}
    rows = list(csv.reader(io.StringIO(out["drivers.csv"])))
    assert rows[0] == ["cluster", "namespace", "vm", "driver_name", "driver_version", "driver_date", "vendor_id",
                       "device_id", "source", "signature"]
    assert rows[1] == ["demo", "ns", "a", BLOCK, "2.6.0.24", "2026-10-19", "0x1af4", "0x1042", "agent", ""]
    assert ["demo", "ns", "c", BLOCK, "2.6.0.20", "2025-03-01", "", "", "csv", ""] in rows
    assert ["demo", "ns", "g", "'=HYPERLINK(1)", "'-1", "", "0x1af4", "0x1042", "csv", ""] in rows
    assert len(rows) == 1 + 5


def test_drivers_csv_reloads_as_a_drivers_csv(tmp_path):
    from harvester_reports.drivers import load_driver_csv
    f = tmp_path / "drivers.csv"
    f.write_text(render_csv(_result(_fleet()))["drivers.csv"])
    loaded = load_driver_csv(str(f))
    assert loaded[("ns", "a")][0]["vendor_id"] == 0x1af4 and loaded[("ns", "a")][0]["source"] == "csv"
