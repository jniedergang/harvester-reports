"""0.13.0 Upgrade tab in a real browser (Chromium through Playwright, skipped when unavailable): its links
reach the rule and the filtered Problems, it reads without JavaScript, and its badges follow both themes."""
import pytest

from harvester_reports import render_html
from demo_report import demo_result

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
    path = tmp_path_factory.mktemp("report0130") / "report.html"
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


def test_the_problems_link_filters_on_its_rule(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    p.click("#tab-upgrade")
    assert p.locator("#p-upgrade .badge.nogo").is_visible()
    link = p.locator("#p-upgrade a[data-prule='PDB-BLOCKS-DRAIN']")
    link.click()
    assert p.get_attribute("#tab-problems", "aria-selected") == "true" and "rule=PDB-BLOCKS-DRAIN" in p.url
    rules = p.eval_on_selector_all("#problems tbody tr:not(.hide)", "rows => rows.map(r => r.dataset.rule)")
    assert rules and set(rules) == {"PDB-BLOCKS-DRAIN"}
    p.click("#tab-upgrade")
    p.locator("#p-upgrade a[href='#rule-VM-NOT-MIGRATABLE']").click()
    assert p.get_attribute("#tab-findings", "aria-selected") == "true" and "rule=VM-NOT-MIGRATABLE" in p.url
    assert p.errors == []
    ctx.close()


def test_the_state_help_shows_on_focus(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    p.click("#tab-upgrade")
    p.locator("#p-upgrade .ust.blocker").first.focus()
    assert p.locator("#hr-tip").is_visible() and "critical finding" in p.locator("#hr-tip").text_content()
    ctx.close()


def test_a_partly_evaluated_row_explains_itself_on_focus(browser, demo_url):
    ctx, p = _open(browser, demo_url)
    p.click("#tab-upgrade")
    cell = p.locator("#p-upgrade .ust.partial").first
    assert cell.text_content() == "partly evaluated"
    cell.focus()
    assert p.locator("#hr-tip").is_visible() and "not a pass" in p.locator("#hr-tip").text_content()
    ctx.close()


def test_without_javascript_the_upgrade_checklist_is_readable(browser, demo_url):
    ctx, p = _open(browser, demo_url, js=False)
    assert p.locator("#p-upgrade .badge.nogo").is_visible()
    # one row per upgrade blocker rule of the report, known-issue entries included (the count grows as rules are flagged)
    expected = sum(1 for r in demo_result().rules if r.get("upgrade_blocker"))
    assert expected >= 7 and p.locator("#p-upgrade tbody tr").count() == expected
    ctx.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_badges_follow_the_theme(browser, demo_url, scheme):
    ctx, p = _open(browser, demo_url, scheme=scheme)
    p.click("#tab-upgrade")
    crit = p.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--crit').trim()")
    bg = p.evaluate("getComputedStyle(document.querySelector('#p-upgrade .badge.nogo')).backgroundColor")
    expected = {"#c62d2d": "rgb(198, 45, 45)", "#b33736": "rgb(179, 55, 54)"}[crit]
    assert bg == expected and crit == ("#c62d2d" if scheme == "light" else "#b33736")
    ctx.close()
