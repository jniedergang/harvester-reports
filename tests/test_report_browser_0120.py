"""0.12.0 in a real browser (Chromium through Playwright, skipped when unavailable): theme switch and
system preference, print is light, tooltips on hover and focus, clickable chart marks, heatmap
filter on Problems, the page without JavaScript."""
import pytest

from harvester_reports import render_html
from demo_report import demo_result

sync_api = pytest.importorskip("playwright.sync_api")
LIGHT_BG, DARK_BG = "rgb(255, 255, 255)", "rgb(15, 29, 26)"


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
    path = tmp_path_factory.mktemp("report0120") / "report.html"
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


@pytest.fixture
def page(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    yield p
    assert p.errors == []
    ctx.close()


def _bg(p):
    return p.evaluate("getComputedStyle(document.body).backgroundColor")


def test_the_theme_follows_the_system_until_the_switch_is_used(browser, demo_url):
    ctx, p = _open(browser, demo_url, scheme="dark")
    assert _bg(p) == DARK_BG
    switch = p.locator("header button.theme")
    assert switch.get_attribute("aria-pressed") == "true"
    switch.click()
    assert _bg(p) == LIGHT_BG and switch.get_attribute("aria-pressed") == "false"
    p.reload()  # the choice is remembered
    assert _bg(p) == LIGHT_BG and p.locator("header button.theme").get_attribute("aria-pressed") == "false"
    p.locator("header button.theme").click()
    assert _bg(p) == DARK_BG
    p.evaluate("localStorage.clear()")
    assert p.errors == []
    ctx.close()


def test_the_switch_turns_a_light_system_dark(page):
    assert _bg(page) == LIGHT_BG
    page.locator("header button.theme").click()
    assert _bg(page) == DARK_BG and page.get_attribute("html", "data-theme") == "dark"
    page.evaluate("localStorage.clear()")


def test_print_is_always_light(browser, demo_url):
    ctx, p = _open(browser, demo_url, scheme="dark")
    assert _bg(p) == DARK_BG
    p.emulate_media(media="print")
    assert _bg(p) == LIGHT_BG
    assert not p.locator("header button.theme").is_visible()
    ctx.close()


def _tip(p):
    return p.locator("#hr-tip")


def test_a_rule_id_shows_its_tooltip_on_hover_and_escape_closes_it(page):
    link = page.locator("#problems a[href='#rule-HW-EMULATED-NIC']").first
    link.hover()
    assert _tip(page).is_visible() and _tip(page).get_attribute("role") == "tooltip"
    assert _tip(page).locator("b").text_content() == "HW-EMULATED-NIC"
    assert "critical, scope" in _tip(page).text_content()
    assert link.get_attribute("aria-describedby") == "hr-tip"
    page.keyboard.press("Escape")
    assert not _tip(page).is_visible() and link.get_attribute("aria-describedby") is None


def test_a_column_header_shows_its_help_on_keyboard_focus(page):
    page.click("#tab-vms")
    page.locator("#vms th", has_text="vCPU").locator("button").focus()
    assert _tip(page).is_visible() and "Unit: vCPU" in _tip(page).text_content()
    box, vw = _tip(page).bounding_box(), page.viewport_size["width"]
    assert box["x"] >= 0 and box["x"] + box["width"] <= vw  # kept inside the viewport


def test_names_badges_and_side_panel_rules_get_tips(page):
    page.click("#tab-vms")
    page.locator("#vms button.vm").first.hover()
    assert "Findings:" in _tip(page).text_content()
    page.locator("#vms button.vm").first.click()
    page.locator("[role=dialog] button.link").first.hover()
    assert ", scope " in _tip(page).text_content()
    page.locator("[role=dialog] span.critical, [role=dialog] span.warning, [role=dialog] span.info").first.hover()
    assert _tip(page).is_visible()


def test_a_vm_segment_shows_its_tooltip_and_opens_its_panel(page):
    page.click("#tab-summary")
    seg = page.locator("figure.mapfig[data-measure='mem'] rect.seg").first
    seg.hover()
    assert "Click for the VM panel" in _tip(page).text_content()
    seg.focus()
    assert _tip(page).is_visible() and seg.get_attribute("aria-describedby") == "hr-tip"
    name = _tip(page).locator("b").text_content().split("/")[-1]
    page.keyboard.press("Enter")
    assert page.locator("[role=dialog] h2").text_content() == name and "vm=" in page.url
    page.keyboard.press("Escape")
    seg.click()
    assert page.locator("[role=dialog]").is_visible()


def test_the_measure_switch_shows_the_vcpu_map(page):
    page.click("#tab-summary")
    assert page.locator("figure.mapfig[data-measure='mem']").is_visible()
    assert not page.locator("figure.mapfig[data-measure='vcpu']").is_visible()
    page.click("label:text-is('vCPU')")
    assert page.locator("figure.mapfig[data-measure='vcpu']").is_visible()
    assert not page.locator("figure.mapfig[data-measure='mem']").is_visible()


def _problem_rows(p):
    return p.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => [r.dataset.rule, r.dataset.node])")


def test_a_heatmap_cell_filters_problems_on_its_rule_and_host(page, demo_url):
    page.click("#tab-findings")
    cell = page.locator("table.heat td[data-mark]").first
    rule, host = cell.get_attribute("data-prule"), cell.get_attribute("data-phost")
    cell.click()
    assert page.get_attribute("#tab-problems", "aria-selected") == "true"
    assert "rule=" in page.url and "on=" in page.url
    rows = _problem_rows(page)
    assert rows and all(r == [rule, host] for r in rows) and len(rows) == int(cell.text_content())
    assert page.locator("#p-problems .pfilter").is_visible()
    page.locator("#p-problems .pfilter button").click()
    assert len(_problem_rows(page)) > len(rows) and "on=" not in page.url
    page.goto(page.url.split("#")[0] + "#tab=problems&rule=%s&on=%s" % (rule, host))  # a shared link keeps the filter
    assert len(_problem_rows(page)) == len(rows)
    page.click("#tab-summary")
    page.click("#tab-problems")  # the tab alone shows every finding again
    assert len(_problem_rows(page)) > len(rows)


def test_a_theme_bar_opens_problems_filtered_on_its_theme(page):
    page.click("#tab-summary")
    bar = page.locator(".ranked a.rb").first
    theme = bar.get_attribute("data-theme")
    bar.click()
    assert page.input_value("#p-problems select[aria-label='Theme']") == theme and "theme=" in page.url
    scopes = page.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => r.dataset.scopeV)")
    assert scopes and set(scopes) == {theme}


def test_a_severity_segment_opens_problems_filtered(page):
    page.click("#tab-summary")
    page.locator(".segbar a.sb.s-warning").click()
    sevs = page.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => r.dataset.fsev)")
    assert sevs and set(sevs) == {"warning"}


def test_without_javascript_the_charts_are_present_as_svg(browser, demo_url):
    ctx, p = _open(browser, demo_url, js=False)
    assert p.locator("svg.map").count() == 2 and p.locator("svg.map").first.is_visible()
    assert p.locator("table.heat").is_visible() and p.locator("table.meters").is_visible()
    assert p.locator(".segbar a.sb").count() >= 2
    assert p.locator("button, input, select, [role=tab]").count() == 0
    ctx.close()


def test_a_timeline_mark_shows_its_count_and_opens_the_host_panel(page):
    page.click("#tab-hosts")
    mark = page.locator("svg.timeline .ev").first
    mark.hover()
    assert " event" in _tip(page).text_content() and "Click for the host panel" in _tip(page).text_content()
    host = _tip(page).text_content().split("\n")[0] if "\n" in _tip(page).text_content() else None
    mark.click()
    assert page.locator("[role=dialog]").is_visible()
    if host:
        assert host in page.locator("[role=dialog] h2").text_content()


def test_the_heatmap_keeps_its_host_header_in_view(page):
    page.click("#tab-findings")
    page.click("a.heatlink")  # the link at the top of the tab brings the heatmap into view
    wrap = page.locator(".heatwrap").first
    assert wrap.is_visible()
    wrap.evaluate("w => w.scrollTop = w.scrollHeight")
    head, box = page.locator("table.heat thead th").nth(1).bounding_box(), wrap.bounding_box()
    assert box["y"] - 1 <= head["y"] <= box["y"] + 40  # stuck at the top of the scrolled heatmap
    assert page.evaluate("getComputedStyle(document.querySelector('table.heat thead th')).position") == "sticky"


def test_charts_scroll_sideways_on_a_phone_instead_of_shrinking(browser, demo_url):
    ctx = browser.new_context(viewport={"width": 390, "height": 844}, color_scheme="light")
    p = ctx.new_page()
    p.goto(demo_url + "#tab=summary")
    svg = p.locator("figure.mapfig[data-measure='mem'] svg.map")
    assert svg.bounding_box()["width"] >= 720
    fig = p.locator("figure.mapfig[data-measure='mem']")
    assert fig.evaluate("f => f.scrollWidth > f.clientWidth && getComputedStyle(f).overflowX === 'auto'")
    assert p.evaluate("document.documentElement.scrollWidth") <= 390  # the page itself does not scroll sideways
    p.goto(demo_url + "#tab=hosts")
    assert p.locator("svg.timeline").bounding_box()["width"] >= 720
    cell = p.locator("table.meters td[data-host]").first
    assert cell.evaluate("c => getComputedStyle(c).whiteSpace") == "nowrap"
    ctx.close()


def test_escape_closes_the_tooltip_first_then_the_panel(page):
    page.click("#tab-vms")
    page.locator("#vms button.vm").first.click()
    page.locator("[role=dialog] button.link").first.hover()
    assert _tip(page).is_visible()
    page.keyboard.press("Escape")
    assert not _tip(page).is_visible() and page.locator("[role=dialog]").is_visible()
    page.keyboard.press("Escape")
    assert not page.locator("[role=dialog]").is_visible()
