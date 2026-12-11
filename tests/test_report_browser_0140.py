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
    assert set(_visible(p, "data-vmstate")) == {"Running"}
    assert set(_visible(p, "data-kind")) == {"VM"}
    count = p.locator("#p-problems .count").text_content()
    assert count.startswith("%d of %d" % (len(_visible(p, "data-kind")), len(everything)))
    p.locator("#p-problems button.chip", has_text="warning").first.click()  # combined with a severity
    assert set(_visible(p, "data-fsev")) == {"warning"} and set(_visible(p, "data-vmstate")) == {"Running"}
    chip.click()
    assert len(_visible(p, "data-vmstate")) > len([s for s in _visible(p, "data-vmstate") if s == "Running"])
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
