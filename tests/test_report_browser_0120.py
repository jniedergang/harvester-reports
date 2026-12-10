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
