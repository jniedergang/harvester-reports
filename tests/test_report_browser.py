"""The report's script in a real browser (Chromium through Playwright), skipped when unavailable:
tabs and hash, type-aware sorting, filters, cluster selector, VM side panel, no console error,
and the page without JavaScript."""
import pytest

from conftest import H, hostile_result
from harvester_reports import render_html
from harvester_reports.drivers import version_tuple

sync_api = pytest.importorskip("playwright.sync_api")
TABS = ["problems", "summary", "upgrade", "findings", "vms", "hosts", "drivers", "cluster", "collection"]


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
    assert _visible_panels(page) == ["problems"]  # the default tab when there is a finding
    assert page.get_attribute("#tab-problems", "aria-selected") == "true"
    page.click("#tab-summary")
    assert _visible_panels(page) == ["summary"]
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
    page.click("#tab-summary")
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


def test_without_javascript_every_section_is_shown(browser, report_url, synthetic):
    ctx = browser.new_context(java_script_enabled=False)
    p = ctx.new_page()
    p.goto(report_url)
    assert _visible_panels(p) == TABS
    total = sum(len(c.findings) for c in synthetic.clusters)
    assert p.locator("#problems tbody tr").count() == total  # the static table, in default order
    assert p.locator("#rules > tbody").count() == len(synthetic.rules)  # rules without findings shown too
    assert p.locator("#rules > tbody").last.is_visible()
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
    assert _visible_panels(page) == ["problems"]
    page.goto(report_url + "#vm=__proto__")
    assert not page.locator("[role=dialog]").is_visible()
    page.goto(report_url + "#vm=toString")
    assert not page.locator("[role=dialog]").is_visible()


def _problem_keys(p):
    return p.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => [r.dataset.fsev, r.dataset.rule])")


def test_problems_default_order_sort_and_filters(page, synthetic):
    rank = {"critical": 0, "warning": 1, "info": 2}
    keys = _problem_keys(page)
    assert len(keys) == sum(len(c.findings) for c in synthetic.clusters)
    assert keys == sorted(keys, key=lambda k: (rank[k[0]], k[1]))
    names = page.eval_on_selector_all("#problems thead th", "ths => ths.map(t => t.textContent.trim())")
    page.locator("#problems th", has_text="Target").locator("button").click()
    targets = _column(page, "problems", names.index("Target"))
    assert targets == sorted(targets, key=str.lower) and _problem_keys(page) != keys
    page.click("#p-problems .chip:text-is('warning')")
    assert {k[0] for k in _problem_keys(page)} == {"warning"}
    shown = len(_problem_keys(page))
    assert page.locator("#tab-problems .cnt").text_content() == str(shown)
    assert page.locator("#p-problems .count").text_content().startswith("%d of " % shown)
    page.select_option("#p-problems select[aria-label='Target kind']", "host")
    kinds = page.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => r.dataset.kind)")
    assert kinds and set(kinds) == {"host"}
    page.select_option("#p-problems select[aria-label='Target kind']", "")
    theme = page.eval_on_selector("#p-problems select[aria-label='Theme']", "s => s.options[1].value")
    page.select_option("#p-problems select[aria-label='Theme']", theme)
    scopes = page.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => r.dataset.scopeV)")
    assert scopes and set(scopes) == {theme}
    page.fill("#p-problems input[type=search]", "zzz-no-such-text")
    assert _problem_keys(page) == [] and page.locator("#tab-problems .cnt").text_content() == "0"


def test_problems_targets_open_the_side_panel_and_the_fix_expands(page):
    vm = page.locator("#problems td[data-vm] button.vm").first
    name = vm.text_content().split("/")[-1]
    vm.click()
    assert page.locator("[role=dialog] h2").text_content() == name and "vm=" in page.url
    page.keyboard.press("Escape")
    host = page.locator("#problems td[data-host] button.vm").first
    host_name = host.text_content()
    host.click()
    assert page.locator("[role=dialog] h2").text_content() == host_name and "host=" in page.url
    page.keyboard.press("Escape")
    row = page.locator("#problems tbody tr").first
    row.locator("button.exp").click()
    assert row.locator("td.det .fix").is_visible() and "Fix." in row.locator("td.det .fix").text_content()
    row.locator("button.exp").click()
    assert row.locator("td.det .fix").count() == 0


def test_summary_severity_figures_open_problems_filtered(page, report_url):
    page.click("#tab-summary")
    page.locator("#p-summary .scope[data-scope='*'] a.kpi[data-sev='critical']").click()
    assert _visible_panels(page) == ["problems"] and "sev=critical" in page.url
    assert {k[0] for k in _problem_keys(page)} == {"critical"}
    assert page.get_attribute("#p-problems .chip:text-is('critical')", "aria-pressed") == "true"
    page.goto(report_url + "#tab=problems&sev=info")
    assert {k[0] for k in _problem_keys(page)} == {"info"}


def test_findings_collapse_the_rules_without_findings(page):
    page.click("#tab-findings")
    without = page.eval_on_selector_all("#rules > tbody", "b => b.filter(x => x.rows[0].cells[5].textContent === '0').length")
    assert without > 0
    assert page.locator("#rules > tbody:not(.hide)").count() == page.locator("#rules > tbody").count() - without
    more = page.locator("#p-findings button.more-rules")
    assert more.text_content() == "Show rules without findings (%d)" % without
    more.click()
    assert page.locator("#rules > tbody:not(.hide)").count() == page.locator("#rules > tbody").count()
    assert more.get_attribute("aria-expanded") == "true"
    more.click()
    hidden = page.eval_on_selector("#rules > tbody.hide", "b => b.id.slice(5)")
    page.goto(page.url.split("#")[0] + "#rule-" + hidden)  # a link to a collapsed rule still opens it
    assert page.locator("[id='rule-%s'] tr.more" % hidden).is_visible()


def test_print_shows_the_collapsed_rules(page):
    page.click("#tab-findings")
    page.emulate_media(media="print")
    assert page.locator("#rules > tbody").last.is_visible()
    assert page.locator("#p-problems").is_visible()


def test_vm_panel_lists_recent_warning_events(page, report_url):
    page.goto(report_url + "#tab=vms&c=alpha&vm=alpha%2Fdemo%2Fwin-sql")
    dialog = page.locator("[role=dialog]")
    assert dialog.locator("h3", has_text="Recent warnings (1)").count() == 1
    assert "FailedMigration" in dialog.text_content() and "x14" in dialog.text_content()
    page.keyboard.press("Escape")
    page.goto(report_url + "#tab=vms&c=alpha&vm=alpha%2Fdemo%2Flinux-app")
    assert "No Warning event." in page.locator("[role=dialog]").text_content()


def test_guest_nic_table_filters_and_opens_the_vm(page):
    page.click("#tab-drivers")
    assert page.locator("#guestnics").is_visible()
    total = page.locator("#guestnics tbody tr:not(.hide)").count()
    page.fill("#p-drivers input[placeholder='Filter adapters']", "e1000")
    rows = _column(page, "guestnics", 4)
    assert rows and set(rows) == {"e1000"} and len(rows) < total
    page.select_option("#hr-cluster", label="beta")
    assert set(_column(page, "guestnics", 0)) == {"beta"}
    opener = page.locator("#guestnics tbody tr:not(.hide) button.vm").first
    name = opener.text_content()
    opener.click()
    dialog = page.locator("[role=dialog]")
    assert dialog.is_visible() and dialog.locator("h2").text_content() == name
