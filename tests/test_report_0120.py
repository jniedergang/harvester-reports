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


# --- help layer ----------------------------------------------------------------------------------

def _headers(page):
    return re.findall(r"<th\b([^>]*)>(.*?)</th>", page)


def test_every_rendered_column_header_has_help(demo, synthetic, hostile):
    from conftest import hostile_result  # noqa: F401 (fixture module)
    for result in (demo, demo_result(forbidden=True), synthetic, hostile):
        page = render_html(result)
        missing = [re.sub("<[^>]+>", "", label) for attrs, label in _headers(page) if "data-tip=" not in attrs]
        assert missing == [], "add these labels to report/help.py COLUMN_HELP: %s" % sorted(set(missing))


def test_column_help_gives_meaning_unit_and_source_and_depends_on_the_table():
    from harvester_reports.report.help import column_help
    text = column_help("memory GiB", "vms")
    assert text.startswith("memory GiB\n") and "Unit: GiB" in text and "Source: VirtualMachine" in text
    assert "Physical memory" in column_help("memory GiB", "hosts")
    assert column_help("no such column") == ""


def test_rule_tip_has_title_severity_scope_and_the_first_sentence():
    from harvester_reports.api import rules_catalog
    from harvester_reports.report.help import rule_tip
    rule = next(r for r in rules_catalog() if r["id"] == "HOST-LOAD-HIGH")
    lines = rule_tip(rule).split("\n")
    assert lines[0] == "HOST-LOAD-HIGH" and lines[1] == rule["title"] and lines[2] == "warning, scope host"
    assert lines[3] == "The 15-minute load average of uptime per host thread."


def test_rule_ids_carry_their_tip_wherever_the_markup_shows_them(demo, demo_html):
    from harvester_reports.report.help import rule_tip
    rule = next(r for r in demo.rules if r["id"] == "HW-EMULATED-NIC")
    tip = "data-tip='%s'" % rule_tip(rule).replace("'", "&#x27;")
    problems = demo_html[demo_html.index("id='p-problems'"):demo_html.index("<!--/p-problems-->")]
    findings = demo_html[demo_html.index("id='p-findings'"):demo_html.index("<!--/p-findings-->")]
    assert "<a href='#rule-HW-EMULATED-NIC' %s>" % tip in problems
    assert "<td %s><code>HW-EMULATED-NIC</code>" % tip in findings


def test_help_texts_are_escaped(hostile):
    page = render_html(hostile)
    assert "<img" not in page.replace("&lt;img", "")
    assert re.search(r"data-tip='[^']*&lt;img src=x onerror=alert\(1\)&gt;&quot;&#x27;;", page)


def test_stat_tiles_and_the_data_block_carry_help(demo_html):
    import json
    assert "data-tip='Checks that could not be evaluated" in demo_html
    data = json.loads(re.search(r"id='hr-data'>(.*?)</script>", demo_html, re.S).group(1))
    assert data["vms"][0]["tip"].startswith("%s/%s\n" % (data["vms"][0]["ns"], data["vms"][0]["n"]))
    assert "Findings: " in data["hosts"][0]["tip"]
    assert set(data["help"]["sev"]) >= {"critical", "warning", "info"}


def test_a_long_first_sentence_is_cut_at_a_word():
    from harvester_reports.report.help import first_sentence
    text = first_sentence("word " * 100)
    assert text.endswith(" ...") and len(text) <= 224 and "wor ..." not in text
    assert first_sentence("Short one. Then more.") == "Short one."
