"""Guest network adapters in the reports (0.10.0): Guest drivers tab section and guest-nics.csv."""
import csv
import io
import re

from harvester_reports import AuditResult, ClusterAudit, render_csv, render_html
from harvester_reports.model import ClusterFacts, VMRecord

SCRIPT_RE = re.compile(r"<script\b.*?</script>", re.S | re.I)
NET = "SUSE Network Driver for Windows"
INTEL = "Intel(R) PRO/1000 MT Network Connection"


def _p(value, default=None, lo=None, hi=None, name=""):
    return {"display_name": name, "value": value, "default": default, "min": lo, "max": hi}


def _virtio(rcb, name="Ethernet", version="2.6.1.51", queues=16, mac="52:54:00:00:00:01"):
    return {"adapter": name, "mac": mac, "model": "virtio", "driver_name": NET, "driver_version": version,
            "properties": {"NumRcb": _p(rcb, 256, 256, 4096, "Receive Buffers"), "*RSS": _p(1, 1),
                           "*NumRssQueues": _p(queues, 16, 1, 32)}}


def _e1000():
    return {"adapter": "Ethernet 2", "mac": "52:54:00:00:00:09", "model": "e1000", "driver_name": INTEL,
            "driver_version": "8.4.13.0",
            "properties": {"*ReceiveBuffers": _p(256, 256, 80, 2048), "*TransmitBuffers": _p(512, 512, 80, 2048)}}


def _fleet():
    return [
        VMRecord(namespace="ns", name="a", os_family="windows", multiqueue=True, guest_nics=[_virtio(4096)]),
        VMRecord(namespace="ns", name="b", os_family="windows", guest_nics=[_virtio(256), _e1000()]),
        VMRecord(namespace="ns", name="c", os_family="windows", guest_nics=[_virtio(1024, version="2.5.4.1")]),
        VMRecord(namespace="ns", name="d", os_family="windows", guest_nics_reason="no row for this VM in the guest NIC CSV"),
        VMRecord(namespace="ns", name="e", os_family="linux", guest_nics_reason="no row for this VM in the guest NIC CSV"),
    ]


def _result(vms, name="demo"):
    c = ClusterAudit(name=name, source="live", harvester_version="v1.9.1", vms=vms, cluster=ClusterFacts())
    return AuditResult("0.10.0", "2026-12-09T00:00:00Z", [], [c])


def _section(html):
    start = html.index("<h3>Network adapters</h3>")
    end = html.index("</section>", start)
    return html[start:end]


def test_section_follows_the_driver_sections():
    html = render_html(_result(_fleet()))
    drivers = html.index("<h2>Guest drivers</h2>")
    assert drivers < html.index("<h3>Network adapters</h3>") < html.index("<!--/p-drivers-->")


def test_fleet_summary_models_drivers_and_receive_buffers():
    sec = _section(render_html(_result(_fleet())))
    assert "3 of 5 VMs with guest network adapter data (4 adapters)" in sec
    assert re.search(r"<tr><td>virtio</td><td>SUSE Network Driver for Windows</td><td>2.6.1.51</td><td>2</td>"
                     r"<td>2</td></tr>", sec)
    assert re.search(r"<tr><td>virtio</td><td>SUSE Network Driver for Windows</td><td>2.5.4.1</td><td>1</td>"
                     r"<td>1</td></tr>", sec)
    assert re.search(r"<tr><td>e1000</td><td>Intel\(R\) PRO/1000 MT Network Connection</td><td>8.4.13.0</td>"
                     r"<td>1</td><td>1</td></tr>", sec)
    # receive buffers: count per value, at default, at maximum, per keyword
    assert "NumRcb: 3 adapters, 1 at the default, 1 at the maximum" in sec
    assert "*ReceiveBuffers: 1 adapter, 1 at the default, 0 at the maximum" in sec
    assert re.search(r"<tr><td>NumRcb</td><td>4096</td><td>1</td><td>maximum</td></tr>", sec)
    assert re.search(r"<tr><td>NumRcb</td><td>256</td><td>1</td><td>default</td></tr>", sec)
    assert re.search(r"<tr><td>NumRcb</td><td>1024</td><td>1</td><td></td></tr>", sec)


def test_reasons_of_vms_without_data():
    sec = _section(render_html(_result(_fleet())))
    assert "VMs without guest network adapter data: 2" in sec
    assert "<tr><td>no row for this VM in the guest NIC CSV</td><td>2</td></tr>" in sec


def test_per_vm_table_without_scripts():
    sec = _section(SCRIPT_RE.sub("", render_html(_result(_fleet()))))
    assert "<table id='guestnics'>" in sec
    assert ("<td>ns</td><td>a</td><td>Ethernet</td><td>virtio</td><td>2.6.1.51</td><td title='NumRcb'>4096 / 4096</td><td></td>"
            "<td>on</td><td>16</td><td>yes</td>") in sec
    assert ("<td>ns</td><td>b</td><td>Ethernet 2</td><td>e1000</td><td>8.4.13.0</td><td title='*ReceiveBuffers'>256 / 2048</td>"
            "<td>512 / 2048</td><td></td><td></td><td>no</td>") in sec
    assert "Adapters per VM (4 adapters)" in sec


def test_filter_script_covers_the_adapter_table():
    script = re.findall(r"<script>(.*?)</script>", render_html(_result(_fleet())), re.S)[-1]
    assert "'guestnics'" in script


def test_no_data_shows_the_reason_and_the_collector():
    vms = [VMRecord(namespace="ns", name=n, guest_nics_reason="guest network settings come from the guest "
                    "collector (--guest-nics-csv)") for n in "ab"]
    sec = _section(render_html(_result(vms)))
    assert "No guest network adapter data for the 2 VMs" in sec and "--guest-nics-csv" in sec
    assert "-NicOutFile" in sec
    assert "<table id='guestnics'>" not in sec


def test_section_escapes_guest_strings():
    nic = _virtio(256, name="<b>eth</b>")
    nic["driver_name"] = "<i>drv</i>"
    nic["properties"]["NumRcb"]["value"] = "<x>"
    html = render_html(_result([VMRecord(namespace="ns", name="a", guest_nics=[nic])]))
    for raw in ("<b>eth</b>", "<i>drv</i>", "<x>"):
        assert raw not in html


def test_unknown_receive_buffer_keyword_and_missing_max():
    nic = {"adapter": "Ethernet", "mac": "", "model": "virtio", "driver_name": "netkvm", "driver_version": "100.1",
           "properties": {"MaxRxBuffers": _p(512, 1024)}}
    sec = _section(SCRIPT_RE.sub("", render_html(_result([VMRecord(namespace="ns", name="a", guest_nics=[nic])]))))
    assert "<td title='MaxRxBuffers'>512</td>" in sec  # no max reported: the value alone


def test_guest_nics_csv_rows_and_formula_escaping(tmp_path):
    vms = _fleet() + [VMRecord(namespace="ns", name="g", guest_nics=[
        {"adapter": "=cmd", "mac": "", "model": "virtio", "driver_name": "-x", "driver_version": "1",
         "properties": {"NumRcb": _p(256, 256, 256, 4096, "+Receive")}}])]
    out = render_csv(_result(vms))
    assert set(out) == {"vms.csv", "findings.csv", "drivers.csv", "hosts.csv", "guest-nics.csv"}
    rows = list(csv.reader(io.StringIO(out["guest-nics.csv"])))
    assert rows[0] == ["cluster", "namespace", "vm", "adapter", "mac", "model", "driver_name", "driver_version",
                       "keyword", "display_name", "value", "default", "min", "max"]
    assert rows[1] == ["demo", "ns", "a", "Ethernet", "52:54:00:00:00:01", "virtio", NET, "2.6.1.51", "NumRcb",
                       "Receive Buffers", "4096", "256", "256", "4096"]
    assert ["demo", "ns", "a", "Ethernet", "52:54:00:00:00:01", "virtio", NET, "2.6.1.51", "*RSS", "", "1", "1", "",
            ""] in rows
    assert ["demo", "ns", "g", "'=cmd", "", "virtio", "'-x", "1", "NumRcb", "'+Receive", "256", "256", "256",
            "4096"] in rows
    assert len(rows) == 1 + 3 * 3 + 2 + 1
    # the export reads back as a guest NIC CSV
    from harvester_reports.guest_network import load_guest_nics_csv
    f = tmp_path / "guest-nics.csv"
    f.write_text(out["guest-nics.csv"])
    loaded = load_guest_nics_csv(str(f), cluster_name="demo")
    assert loaded[("ns", "g")][0]["adapter"] == "=cmd"
    assert loaded[("ns", "a")] == vms[0].guest_nics


def test_adapter_without_properties_round_trips_through_the_csv(tmp_path):
    from harvester_reports.guest_network import load_guest_nics_csv
    bare = {"adapter": "Broken", "mac": "", "model": "virtio", "driver_name": NET, "driver_version": "2.6.1.51",
            "properties": {}}
    vms = [VMRecord(namespace="ns", name="a", guest_nics=[bare, _virtio(256)])]
    text = render_csv(_result(vms))["guest-nics.csv"]
    rows = list(csv.reader(io.StringIO(text)))
    assert ["demo", "ns", "a", "Broken", "", "virtio", NET, "2.6.1.51", "", "", "", "", "", ""] in rows
    f = tmp_path / "g.csv"
    f.write_text(text)
    assert load_guest_nics_csv(str(f))[("ns", "a")] == vms[0].guest_nics


def test_per_vm_table_headers_are_title_case():
    sec = re.sub(r" data-tip='[^']*'", "", _section(render_html(_result(_fleet()))))  # 0.12.0: header help
    head = re.search(r"<table id='guestnics'><thead><tr>(.*?)</tr>", sec).group(1)
    assert re.findall(r"<th[^>]*>([^<]*)</th>", head) == [
        "Cluster", "Namespace", "VM", "Adapter", "Model", "Driver version", "Receive buffers", "Transmit buffers",
        "RSS", "RSS queues", "VM multiqueue"]


def test_rss_shows_on_off_and_unknown_values_raw():
    nics = [_virtio(256, name="a0"), _virtio(256, name="a1"), _virtio(256, name="a2")]
    nics[1]["properties"]["*RSS"]["value"] = 0
    nics[2]["properties"]["*RSS"]["value"] = 7
    sec = _section(SCRIPT_RE.sub("", render_html(_result([VMRecord(namespace="ns", name="v", guest_nics=nics)]))))
    cells = re.findall(r"<td>(a\d)</td>.*?<td>(on|off|7)</td><td>16</td>", sec)
    assert cells == [("a0", "on"), ("a1", "off"), ("a2", "7")]


def test_note_keeps_every_label_when_two_drivers_share_a_value():
    a = _e1000()  # *ReceiveBuffers 256, default 256, max 2048
    b = _e1000()
    b["adapter"] = "Ethernet 3"
    b["properties"]["*ReceiveBuffers"] = _p(256, 512, 80, 256)  # same value: at its maximum, not default
    sec = _section(render_html(_result([VMRecord(namespace="ns", name="v", guest_nics=[a, b])])))
    assert re.search(r"<tr><td>\*ReceiveBuffers</td><td>256</td><td>2</td>"
                     r"<td>default \(1 of 2\), maximum \(1 of 2\)</td></tr>", sec)
