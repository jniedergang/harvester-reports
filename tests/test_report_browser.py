"""The report's script in a real browser (Chromium through Playwright), skipped when unavailable:
tabs and hash, type-aware sorting, filters, cluster selector, VM side panel, no console error,
and the page without JavaScript."""
import pytest

from conftest import H, hostile_result
from harvester_reports import render_html
from harvester_reports.drivers import version_tuple

sync_api = pytest.importorskip("playwright.sync_api")
TABS = ["summary", "findings", "vms", "hosts", "drivers", "cluster", "collection"]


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
def report_url(tmp_path_factory, synthetic):
    path = tmp_path_factory.mktemp("report") / "report.html"
    path.write_text(render_html(synthetic), encoding="utf-8")
    return path.as_uri()


@pytest.fixture
def page(browser, report_url):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    p = ctx.new_page()
    p.errors = []
    p.on("console", lambda m: p.errors.append(m.text) if m.type == "error" else None)
    p.on("pageerror", lambda exc: p.errors.append(str(exc)))
    p.goto(report_url)
    yield p
    assert p.errors == []
    ctx.close()


def _visible_panels(p):
    return [t for t in TABS if p.locator("#p-%s" % t).is_visible()]


def _column(p, table, index):
    return p.eval_on_selector_all("#%s tbody tr:not(.hide)" % table,
                                  "(rows, i) => rows.map(r => r.cells[i].textContent.trim())", index)


def test_tabs_switch_panels_and_keep_the_hash(page, report_url):
    assert _visible_panels(page) == ["summary"]
    assert page.get_attribute("#tab-summary", "aria-selected") == "true"
    page.click("#tab-findings")
    assert _visible_panels(page) == ["findings"] and "tab=findings" in page.url
    page.focus("#tab-findings")
    page.keyboard.press("ArrowRight")
    assert _visible_panels(page) == ["vms"] and page.evaluate("document.activeElement.id") == "tab-vms"
    page.keyboard.press("End")
    assert _visible_panels(page) == ["collection"]
    page.go_back()
    assert _visible_panels(page) == ["vms"]
    page.goto(report_url + "#tab=drivers")
    assert _visible_panels(page) == ["drivers"]


def test_version_column_sorts_as_versions(page):
    page.click("#tab-drivers")
    header = page.locator("#drivers th", has_text="version").locator("button")
    header.click()
    versions = _column(page, "drivers", 4)
    assert len(set(versions)) > 2
    assert versions == sorted(versions, key=version_tuple)
    assert versions != sorted(versions)  # 2.6.1.9 before 2.6.1.10 and 2.6.1.51, unlike text
    header.click()
    assert _column(page, "drivers", 4) == sorted(versions, key=version_tuple, reverse=True)
    assert page.locator("#drivers th", has_text="version").get_attribute("aria-sort") == "descending"


def test_numeric_column_sorts_as_numbers(page):
    page.click("#tab-vms")
    names = page.eval_on_selector_all("#vms thead th", "ths => ths.map(t => t.textContent.trim())")
    col = names.index("vCPU")
    page.locator("#vms th", has_text="vCPU").locator("button").click()
    values = [int(v) for v in _column(page, "vms", col)]
    assert values == sorted(values) and len(set(values)) > 1
    assert [str(v) for v in values] != sorted(str(v) for v in values)


def test_filters_and_cluster_selector_combine(page):
    page.click("#tab-vms")
    total = page.locator("#vms tbody tr:not(.hide)").count()
    page.fill("#p-vms input[type=search]", "win-dc")
    rows = _column(page, "vms", 2)
    assert rows and all("win-dc" in r for r in rows) and len(rows) < total
    page.select_option("#hr-cluster", label="beta")
    assert "c=beta" in page.url
    assert set(_column(page, "vms", 0)) == {"beta"}
    assert page.locator("#tab-vms .cnt").text_content() == str(len(_column(page, "vms", 0)))
    page.click("#tab-findings")
    page.click("#p-findings .chip:text-is('critical')")
    sevs = page.eval_on_selector_all("#rules > tbody:not(.hide)", "b => b.map(x => x.dataset.sev)")
    assert sevs and set(sevs) == {"critical"}
    page.click("#tab-summary")
    assert page.locator("section.cluster[data-scope='1']").is_visible()
    assert not page.locator("section.cluster[data-scope='0']").is_visible()


def test_rule_rows_expand_and_top_rules_link_to_them(page):
    link = page.locator("#p-summary ol.top a").first
    rule = link.text_content()
    link.click()
    assert _visible_panels(page) == ["findings"]
    assert page.locator("[id='rule-%s'] tr.more" % rule).is_visible()
    page.locator("[id='rule-%s'] button.exp" % rule).click()
    assert not page.locator("[id='rule-%s'] tr.more" % rule).is_visible()


def test_side_panel_opens_traps_focus_and_closes_with_escape(page):
    page.click("#tab-vms")
    opener = page.locator("#vms button.vm").first
    name = opener.text_content()
    opener.click()
    dialog = page.locator("[role=dialog]")
    assert dialog.is_visible() and dialog.locator("h2").text_content() == name
    assert "vm=" in page.url
    assert page.evaluate("document.activeElement.closest('[role=dialog]') !== null")
    for _ in range(30):
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.closest('[role=dialog]') !== null")
    page.keyboard.press("Escape")
    assert not dialog.is_visible() and "vm=" not in page.url
    assert page.evaluate("document.activeElement.textContent") == name


def test_a_shared_link_opens_the_tab_and_the_vm(page, report_url):
    page.goto(report_url + "#tab=findings&c=alpha&vm=alpha%2Fdemo%2Fwin-legacy")
    assert _visible_panels(page) == ["findings"]
    assert page.locator("[role=dialog] h2").text_content() == "win-legacy"
    dialog = page.locator("[role=dialog]")
    assert dialog.locator("button.link", has_text="HW-EMULATED-NIC").count() == 1
    assert dialog.locator("p.fix code").count() > 0  # the fix keeps its code formatting
    assert page.input_value("#hr-cluster") == "0"


def test_hostile_strings_stay_text(browser, tmp_path):
    path = tmp_path / "hostile.html"
    path.write_text(render_html(hostile_result()), encoding="utf-8")
    ctx = browser.new_context()
    p = ctx.new_page()
    events = []
    p.on("dialog", lambda dlg: (events.append(dlg.message), dlg.dismiss()))
    p.on("pageerror", lambda exc: events.append(str(exc)))
    p.goto(path.as_uri())
    p.click("#tab-vms")
    p.locator("#vms button.vm").first.click()
    assert p.locator("[role=dialog] h2").text_content() == H
    p.keyboard.press("Escape")
    p.click("#tab-hosts")
    p.locator("#hosts button.vm").first.click()
    assert p.locator("[role=dialog] h2").text_content() == "node" + H
    assert H in p.locator("[role=dialog]").text_content()
    assert p.locator("img").count() == 0
    assert events == []
    ctx.close()


def test_without_javascript_every_section_is_shown(browser, report_url):
    ctx = browser.new_context(java_script_enabled=False)
    p = ctx.new_page()
    p.goto(report_url)
    assert _visible_panels(p) == TABS
    assert p.locator("nav.toc").is_visible()
    assert p.locator("button, input, select, [role=tab]").count() == 0
    ctx.close()


def test_print_media_hides_backdrop_and_panel_and_shows_every_tab(page):
    page.emulate_media(media="print")
    assert page.eval_on_selector(".backdrop", "e => getComputedStyle(e).display") == "none"
    assert page.eval_on_selector(".vmpanel", "e => getComputedStyle(e).display") == "none"
    for t in TABS:
        assert page.locator("#p-%s" % t).is_visible()


def test_hash_routing_ignores_inherited_object_properties(page, report_url):
    page.goto(report_url + "#tab=constructor")
    assert _visible_panels(page) == ["summary"]
    page.goto(report_url + "#vm=__proto__")
    assert not page.locator("[role=dialog]").is_visible()
    page.goto(report_url + "#vm=toString")
    assert not page.locator("[role=dialog]").is_visible()
