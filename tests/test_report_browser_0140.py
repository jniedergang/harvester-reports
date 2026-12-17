"""0.14.0 report columns in a real browser (Chromium through Playwright, skipped when unavailable): the
Upgrade badges share one font size, the VM state and chosen VM metadata columns sort, the "Running VMs only"
chip filters the Problems tab, both themes, and the page reads without JavaScript."""
import pytest

from harvester_reports import audit, render_html
from demo_report import BUNDLE, demo_result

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


@pytest.fixture(scope="module")
def demo_url(tmp_path_factory):
    path = tmp_path_factory.mktemp("report0140") / "report.html"
    path.write_text(render_html(demo_result()), encoding="utf-8")
    return path.as_uri()


def _open(browser, url, scheme="light", js=True):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme=scheme, java_script_enabled=js)
    p = ctx.new_page()
    p.errors = []
    p.on("console", lambda m: p.errors.append(m.text) if m.type == "error" else None)
    p.on("pageerror", lambda exc: p.errors.append(str(exc)))
    p.goto(url)
    return ctx, p


def test_upgrade_state_badges_share_one_font_size(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    p.click("#tab-upgrade")
    style = ("els => els.map(e => [e.className, getComputedStyle(e).fontSize, getComputedStyle(e).fontWeight])")
    found = p.eval_on_selector_all("#p-upgrade .ust", style)
    states = {c.split()[1] for c, _, _ in found}
    assert {"na", "blocker", "ok"} <= states
    assert len({size for _, size, _ in found}) == 1 and len({weight for _, _, weight in found}) == 1
    ctx.close()


ALIVE = {"Running", "Migrating", "Paused"}  # what the chip keeps (decision 57 B)


def _visible(p, attr):
    return p.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => r.getAttribute('%s'))" % attr)


def test_running_vms_only_chip_filters_problems_with_the_other_filters(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    chip = p.locator("#p-problems button.chip.run")
    assert chip.text_content() == "Running VMs only" and chip.get_attribute("aria-pressed") == "false"
    everything = _visible(p, "data-vmstate")
    assert "Running" in everything and set(everything) - {"Running"}  # stopped VMs and non-VM lines too
    chip.click()
    assert chip.get_attribute("aria-pressed") == "true"
    assert "Running" in _visible(p, "data-vmstate") and set(_visible(p, "data-vmstate")) <= ALIVE
    assert set(_visible(p, "data-kind")) == {"VM"}
    count = p.locator("#p-problems .count").text_content()
    assert count.startswith("%d of %d" % (len(_visible(p, "data-kind")), len(everything)))
    p.locator("#p-problems button.chip", has_text="warning").first.click()  # combined with a severity
    assert set(_visible(p, "data-fsev")) == {"warning"} and set(_visible(p, "data-vmstate")) <= ALIVE
    chip.click()
    assert len(_visible(p, "data-vmstate")) > len([s for s in _visible(p, "data-vmstate") if s in ALIVE])
    chip.focus()
    assert "Running VMs only" in p.locator("#hr-tip").text_content()
    assert p.errors == []
    ctx.close()


def test_vm_state_column_sorts(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    heads = p.eval_on_selector_all("#problems thead th", "ths => ths.map(t => t.textContent)")
    col = heads.index("VM state")
    assert heads[col - 1] == "Target"
    p.locator("#problems thead th").nth(col).locator("button.sort").click()
    states = p.eval_on_selector_all("#problems tbody tr", "rows => rows.map(r => r.cells[%d].textContent)" % col)
    filled = [s for s in states if s]
    assert filled == sorted(filled, key=str.lower) and states[:len(filled)] == filled  # blanks last
    assert p.get_attribute("#problems thead th:nth-child(%d)" % (col + 1), "aria-sort") == "ascending"
    ctx.close()


def test_without_javascript_the_vm_state_is_plain_text_and_the_chip_absent(browser, demo_url):
    ctx, p = _open(browser, demo_url, js=False)
    assert p.locator("#problems thead th", has_text="VM state").count() == 1
    assert p.locator("button.chip.run").count() == 0
    assert p.locator("#problems td", has_text="Running").count() > 0
    ctx.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_running_chip_follows_the_theme(browser, demo_url, scheme):
    ctx, p = _open(browser, demo_url, scheme=scheme)
    chip = p.locator("#p-problems button.chip.run")
    chip.click()
    colors = chip.evaluate("b => [getComputedStyle(b).backgroundColor, getComputedStyle(b).color]")
    ink = p.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--ink').trim()")
    assert colors[0] != colors[1] and ink
    bg = p.evaluate("getComputedStyle(document.body).backgroundColor")
    assert colors[0] != bg  # pressed: inverted against the page
    ctx.close()


@pytest.fixture(scope="module")
def meta_url(tmp_path_factory):
    result = audit(bundle=BUNDLE, cluster_name="demo", vm_annotations=["harvesterhci.io/reservedMemory"],
                   vm_labels=["harvesterhci.io/os"])
    path = tmp_path_factory.mktemp("report0140meta") / "report.html"
    path.write_text(render_html(result), encoding="utf-8")
    return path.as_uri()


@pytest.mark.parametrize("table,tab", [("vms", "vms"), ("problems", "problems")])
def test_metadata_columns_sort(browser, meta_url, table, tab):
    ctx, p = _open(browser, meta_url)
    p.click("#tab-%s" % tab)
    heads = p.eval_on_selector_all("#%s thead th" % table, "ths => ths.map(t => t.textContent)")
    col = heads.index("label: harvesterhci.io/os")
    assert heads[col - 1] == "annotation: harvesterhci.io/reservedMemory"
    p.locator("#%s thead th" % table).nth(col).locator("button.sort").click()
    values = p.eval_on_selector_all("#%s tbody tr" % table, "rows => rows.map(r => r.cells[%d].textContent)" % col)
    filled = [v for v in values if v]
    assert set(filled) == {"windows", "linux"} and filled == sorted(filled) and values[:len(filled)] == filled
    p.locator("#%s thead th" % table).nth(col).focus()
    assert "--vm-label" in p.locator("#hr-tip").text_content()
    assert p.errors == []
    ctx.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_metadata_columns_without_javascript(browser, meta_url, scheme):
    ctx, p = _open(browser, meta_url, scheme=scheme, js=False)
    for table in ("vms", "problems"):
        assert p.locator("#%s thead th" % table, has_text="label: harvesterhci.io/os").count() == 1
    assert p.locator("table.targets thead th", has_text="label: harvesterhci.io/os").count() > 0
    assert p.locator("#vms td", has_text="100Mi").count() == 1
    ctx.close()


def test_the_vm_panel_still_reads_the_finding_detail(browser, meta_url):
    ctx, p = _open(browser, meta_url)
    p.click("#tab-vms")
    p.locator("#vms button.vm", has_text="win-legacy").click()
    details = p.eval_on_selector_all(".vmpanel li .det", "ds => ds.map(d => d.textContent)")
    assert details and not set(details) & {"windows", "linux", "Paused", ""}  # the detail, not a new column
    assert p.errors == []
    ctx.close()


def test_a_long_metadata_value_is_cut_with_its_full_text_in_the_title(browser, tmp_path):
    from harvester_reports import AuditResult, ClusterAudit
    from harvester_reports.model import ClusterFacts, VMRecord
    from harvester_reports.rules.base import Finding
    long_value = "x" * 2000
    vm = VMRecord(namespace="ns", name="a", printable_status="Running", metadata_values={"annotation:blob": long_value})
    c = ClusterAudit(name="c", source="bundle", harvester_version=None, vms=[vm],
                     cluster=ClusterFacts(vm_metadata_keys=["annotation:blob"]),
                     findings=[Finding("R", "warning", "ns/a", "d")], counts={"R": {"finding": 1}}, errors=[])
    rules = [{"id": "R", "severity": "warning", "title": "t", "scope": "vm"}]
    path = tmp_path / "report.html"
    path.write_text(render_html(AuditResult("0.14.0", "2026-12-11T00:00:00Z", rules, [c])), encoding="utf-8")
    ctx, p = _open(browser, path.as_uri())
    for tab in ("problems", "vms"):
        p.click("#tab-%s" % tab)
        cell = p.locator("#%s td.long[title^='xxx']" % tab).first
        assert cell.bounding_box()["width"] < 400 and cell.get_attribute("title") == long_value
    p.click("#tab-findings")
    p.locator("#rule-R tr.main").click()
    assert p.locator("table.targets td.long").first.bounding_box()["width"] < 400
    ctx.close()


def test_running_chip_keeps_migrating_and_paused_vms(browser, tmp_path):
    from harvester_reports import AuditResult, ClusterAudit
    from harvester_reports.model import ClusterFacts, VMRecord
    from harvester_reports.rules.base import Finding
    states = ["Running", "Migrating", "Paused", "Stopped"]
    vms = [VMRecord(namespace="ns", name=s.lower(), printable_status=s) for s in states]
    c = ClusterAudit(name="c", source="bundle", harvester_version=None, vms=vms, cluster=ClusterFacts(),
                     findings=[Finding("R", "warning", "ns/" + s.lower(), "d") for s in states],
                     counts={"R": {"finding": 4}}, errors=[])
    path = tmp_path / "report.html"
    path.write_text(render_html(AuditResult("0.14.0", "2026-12-17T00:00:00Z",
                                            [{"id": "R", "severity": "warning", "title": "t", "scope": "vm"}], [c])),
                    encoding="utf-8")
    ctx, p = _open(browser, path.as_uri())
    p.click("#tab-problems")
    p.locator("#p-problems button.chip.run").click()
    assert sorted(_visible(p, "data-vmstate")) == ["Migrating", "Paused", "Running"]
    ctx.close()


# --- fix round (review S4): the degraded-mode banner and the generation errors block -------------------------

@pytest.fixture(scope="module")
def degraded_url(tmp_path_factory):
    from test_v0140_degraded import STALE, incomplete_bundle
    tmp = tmp_path_factory.mktemp("report0140degraded")
    result = audit(bundle=incomplete_bundle(tmp, lines=[STALE, "<script>window.pwned = 1</script>"]))
    path = tmp / "report.html"
    path.write_text(render_html(result), encoding="utf-8")
    return path.as_uri()


CONTRAST = """el => {
  const rgb = s => s.match(/[\\d.]+/g).slice(0, 3).map(Number);
  const lum = c => { const v = c.map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); });
                     return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
  const st = getComputedStyle(el), a = lum(rgb(st.color)), b = lum(rgb(st.backgroundColor));
  return [(Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), st.backgroundColor];
}"""


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_degraded_banner_is_readable_in_both_themes(browser, degraded_url, scheme):
    ctx, p = _open(browser, degraded_url, scheme=scheme)
    banner = p.locator(".hint.banner")
    assert banner.count() == 1 and banner.is_visible()
    assert "holds no cluster resources" in banner.text_content()
    ratio, bg = banner.evaluate(CONTRAST)
    assert ratio >= 4.5, (scheme, ratio)
    assert bg != p.evaluate("getComputedStyle(document.body).backgroundColor")  # stands out from the page
    assert banner.evaluate("b => b.closest('main') === null")  # above the tabs, seen whatever the tab
    banner.focus()
    tip = p.locator("#hr-tip")
    assert tip.is_visible() and "bundle" in tip.text_content().lower()
    assert p.evaluate("window.pwned === undefined") and p.errors == []
    p.click("#tab-collection")
    details = p.locator("#p-collection details", has_text="Bundle generation errors")
    assert details.count() == 1 and details.get_attribute("open") is not None and details.is_visible()
    ctx.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_degraded_banner_without_javascript(browser, degraded_url, scheme):
    ctx, p = _open(browser, degraded_url, scheme=scheme, js=False)
    banner = p.locator(".hint.banner")
    assert banner.is_visible() and "holds no cluster resources" in banner.text_content()
    assert "<script>window.pwned = 1</script>" in banner.text_content()  # quoted as text, not run
    assert banner.evaluate(CONTRAST)[0] >= 4.5
    details = p.locator("#p-collection details", has_text="Bundle generation errors")
    assert details.count() == 1 and details.get_attribute("open") is not None
    assert "stale GroupVersion" in details.text_content()
    ctx.close()
