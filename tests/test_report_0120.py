"""0.12.0 report: colour tokens and dark theme, help layer, visual views (server-side SVG and CSS),
event timeline and KSM (markup level; the browser behaviour is in test_report_browser_0120.py)."""
import re

import pytest

from harvester_reports import render_html
from harvester_reports.report.assets import CSS, JS
from demo_report import demo_result

LIGHT = {"crit": "#c62d2d", "warn": "#f08a24", "info": "#2453ff", "ok": "#30ba78", "surface": "#ffffff"}
DARK = {"crit": "#b33736", "warn": "#c17924", "info": "#4963b3", "ok": "#3db07c", "surface": "#0f1d1a"}


@pytest.fixture(scope="module")
def demo():
    return demo_result()


@pytest.fixture(scope="module")
def demo_html(demo):
    return render_html(demo)


def _block(css, selector):
    """The declarations of the first rule whose selector list starts with selector."""
    i = css.index(selector + "{")
    return css[i + len(selector) + 1:css.index("}", i)]


def test_both_themes_define_every_token_with_the_validated_severity_colours():
    light, dark = _block(CSS, ":root"), _block(CSS, ":root[data-theme=dark]")
    names = set(re.findall(r"(--[\w-]+):", light))
    assert names == set(re.findall(r"(--[\w-]+):", dark)), "every token needs its own dark step"
    for key, value in LIGHT.items():
        assert "--%s:%s" % (key, value) in light
    for key, value in DARK.items():
        assert "--%s:%s" % (key, value) in dark


def test_the_system_preference_applies_the_dark_tokens_unless_the_switch_chose_light():
    m = re.search(r"@media screen and \(prefers-color-scheme:dark\)\{:root:not\(\[data-theme=light\]\)\{([^}]*)\}", CSS)
    assert m and m.group(1) == _block(CSS, ":root[data-theme=dark]")


def test_print_forces_the_light_tokens():
    m = re.search(r"@media print\{:root,:root\[data-theme\]\{([^}]*)\}", CSS)
    assert m and m.group(1) == _block(CSS, ":root")


def test_severity_badges_use_the_severity_tokens():
    assert "background:var(--crit)" in _block(CSS, ".critical")
    assert "background:var(--warn)" in _block(CSS, ".warning")
    assert "background:var(--info)" in _block(CSS, ".info")


def test_no_literal_colour_outside_the_token_blocks():
    """Every colour goes through a token, so both themes cover the whole page."""
    rest = CSS
    for selector in (":root", ":root[data-theme=dark]"):
        rest = rest.replace(_block(CSS, selector), "")
    assert re.findall(r"#[0-9a-fA-F]{3,6}\b|rgba?\(", rest) == []


def test_the_stored_theme_is_applied_before_the_page_paints(demo_html):
    page = demo_html
    head = page[:page.index("</head>")]
    assert "localStorage.getItem('hr-theme')" in head and "innerHTML" not in head
    assert "hr-theme" in JS and "innerHTML" not in JS
