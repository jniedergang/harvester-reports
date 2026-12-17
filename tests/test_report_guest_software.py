"""Guest software in the report (0.15.0): the Guest software section of the VM side panel."""
import json
import os
import re

import pytest

from harvester_reports import audit, render_html
from harvester_reports.report.html import _software_row, _vm_data

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
BUNDLE = os.path.join(FIXTURES, "bundle")
CSV = os.path.join(FIXTURES, "guest-software.csv")


def e(kind, name, version="", state="", detail=""):
    return {"kind": kind, "name": name, "version": version, "state": state, "detail": detail}


def test_software_rows_read_like_sentences():
    assert _software_row(e("program", "VMware Tools", "12.1")) == ["program", "VMware Tools 12.1"]
    assert _software_row(e("service", "VMTools", state="Running", detail="Automatic")) == \
        ["service", "VMTools: Running, Automatic"]
    assert _software_row(e("config", "metadata_services", state="set", detail="a.B,c.D")) == \
        ["cloudbase-init.conf", "metadata_services = a.B,c.D"]
    assert _software_row(e("config", "metadata_services", state="no file")) == \
        ["cloudbase-init.conf", "metadata_services: no file"]
    assert _software_row(e("ghost_device", "vmxnet3 Ethernet Adapter", state="Net", detail="PCI\\VEN_15AD")) == \
        ["non-present device", "vmxnet3 Ethernet Adapter (Net), PCI\\VEN_15AD"]
    assert _software_row(e("other", "x", "1")) == ["other", "x 1"]


def test_vm_data_carries_the_entries_or_the_reason():
    vms = {v.name: v for v in audit(bundle=BUNDLE, guest_software_csv=CSV).clusters[0].vms}
    dc = _vm_data(0, vms["win-dc01"])
    assert dc["gs"][0] == ["program", "VMware Tools 12.1.5.20735119"] and dc["gsw"] == ""
    assert _vm_data(0, vms["win-legacy"])["gs"] == []
    modern = _vm_data(0, vms["win-modern"])
    assert modern["gs"] is None and modern["gsw"] == "no row for this VM in the guest software CSV"


def test_the_panel_script_has_the_section_and_cluster_text_is_escaped(tmp_path):
    result = audit(bundle=BUNDLE, guest_software_csv=CSV)
    vm = next(v for v in result.clusters[0].vms if v.name == "win-dc01")
    vm.guest_software.append(e("program", "</script><img src=x onerror=alert(1)>", "1"))
    html = render_html(result)
    assert "'Guest software'" in html and "No guest software data: " in html
    assert "<img src=x" not in html
    data = json.loads(re.search(r"id='hr-data'>(.*?)</script>", html, re.S).group(1))
    assert ["program", "</script><img src=x onerror=alert(1)> 1"] in next(v["gs"] for v in data["vms"] if v["n"] == "win-dc01")


sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    try:
        pw = sync_api.sync_playwright().start()
    except Exception as exc:  # pragma: no cover - depends on the machine
        pytest.skip("playwright cannot start: %s" % exc)
    try:
        b = pw.chromium.launch()
    except Exception as exc:  # pragma: no cover
        pw.stop()
        pytest.skip("no browser can be launched: %s" % exc)
    yield b
    b.close()
    pw.stop()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_browser_panel_lists_what_was_found(browser, tmp_path, scheme):
    path = tmp_path / "report.html"
    path.write_text(render_html(audit(bundle=BUNDLE, guest_software_csv=CSV)), encoding="utf-8")
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme=scheme)
    p = ctx.new_page()
    errors = []
    p.on("pageerror", lambda exc: errors.append(str(exc)))
    p.goto(path.as_uri())
    p.click("#tab-vms")
    p.locator("#vms button.vm", has_text="win-dc01").click()
    dialog = p.locator("[role=dialog]")
    assert dialog.locator("h3", has_text="Guest software").count() == 1
    text = dialog.text_content()
    assert "VMware Tools 12.1.5.20735119" in text and "vmxnet3 Ethernet Adapter (Net)" in text
    p.keyboard.press("Escape")
    p.locator("#vms button.vm", has_text="win-legacy").click()
    assert "Nothing found" in p.locator("[role=dialog]").text_content()
    p.keyboard.press("Escape")
    p.locator("#vms button.vm", has_text="win-modern").click()
    assert "No guest software data: no row for this VM in the guest software CSV." in \
        p.locator("[role=dialog]").text_content()
    assert errors == []
    ctx.close()
