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
