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


def test_css_has_no_doubled_percent_sign():
    """The CSS is not a format string: a doubled percent sign would void the declaration."""
    assert "%%" not in CSS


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


# --- views ---------------------------------------------------------------------------------------

def _audit(hosts, vms, findings=(), overcommit=None, rules=None):
    from harvester_reports import AuditResult, ClusterAudit
    from harvester_reports.model import ClusterFacts
    facts = ClusterFacts(hosts=list(hosts), overcommit=overcommit or {})
    counts = {}
    for f in findings:
        counts.setdefault(f.rule_id, {"pass": 0, "finding": 0, "na": 0})["finding"] += 1
    rules = rules or [{"id": rid, "severity": "warning", "title": "t " + rid, "scope": "all VMs", "restart": False,
                       "rationale": "Why.", "fix": "Fix.", "references": []} for rid in sorted(counts)]
    c = ClusterAudit(name="c", source="bundle", harvester_version="v1", vms=list(vms), cluster=facts,
                     findings=list(findings), counts=counts, errors=[])
    return AuditResult("0.12.0", "2026-12-10T00:00:00Z", rules, [c])


def _host(name, alloc=100.0, threads=10, **kw):
    from harvester_reports.model import HostRecord
    h = HostRecord(name=name, alloc_memory_gib=alloc, threads=threads, **kw)
    h.sources = {"api": {"status": "ok", "detail": "", "captured_at": ""}}
    return h


def _vm(name, node="", mem=10.0, vcpu=2, running=True):
    from harvester_reports.model import VMRecord
    return VMRecord(namespace="ns", name=name, node=node, memory_gib=mem, vcpu=vcpu, sockets=1, cores=vcpu,
                    running=running)


def _svg(page, measure="mem"):
    i = page.index("data-measure='%s'" % measure)
    return page[page.index("<svg", i):page.index("</svg>", i)]


def _map_result():
    from harvester_reports.rules.base import Finding
    hosts = [_host("h1", alloc=100.0), _host("h2", alloc=50.0)]
    vms = [_vm("a", "h1", 60), _vm("b", "h1", 20), _vm("c", "h2", 40), _vm("d", "h2", 20), _vm("off", running=False),
           _vm("lost", "gone", 8)]
    findings = [Finding("R-CRIT", "critical", "ns/a", "x"), Finding("R-INFO", "info", "ns/c", "y"),
                Finding("R-WARN", "warning", "h2", "host finding"), Finding("R-WARN", "warning", "ns/off", "z")]
    return _audit(hosts, vms, findings)


def test_cluster_map_draws_one_segment_per_running_vm_sized_by_memory_with_the_capacity_mark():
    page = render_html(_map_result())
    svg = _svg(page)
    segs = re.findall(r"<rect class='seg s-(\w+)' x='([\d.]+)' y='(\d+)' width='([\d.]+)'[^>]*data-vm='(\d+)'", svg)
    assert len(segs) == 4  # the stopped VM and the VM on an unknown node are listed, not drawn
    widths = {int(vi): float(w) + 2 for _, _, _, w, vi in segs}  # 2px surface gap
    # VM indexes follow the list given: a (60 GiB) is 0, b (20 GiB) is 1
    assert abs(widths[0] / widths[1] - 3.0) < 0.01
    assert [s for s, _, _, _, vi in segs if vi == "0"] == ["critical"]
    assert [s for s, _, _, _, vi in segs if vi == "2"] == ["info"] and [s for s, _, _, _, vi in segs if vi == "1"] == ["ok"]
    lines = re.findall(r"<line class='limit' x1='([\d.]+)'", svg)
    assert len(lines) == 2
    left = min(float(x) for _, x, _, _, _ in segs)
    k = widths[0] / 60
    assert abs(float(lines[0]) - (left + 100 * k)) < 0.2 and abs(float(lines[1]) - (left + 50 * k)) < 0.2
    assert "120 % of capacity" in svg and svg.count("% of capacity") == 1  # h2: 60 GiB on 50 allocatable
    assert "Stopped VMs (1)" in page and "Running VMs on a node without host data (1)" in page


def test_cluster_map_by_vcpu_uses_threads_times_the_cpu_ratio():
    page = render_html(_audit([_host("h1", threads=4)], [_vm("a", "h1", vcpu=8)], overcommit={"cpu": 150}))
    svg = _svg(page, "vcpu")
    assert "overcommit-config cpu ratio (1.5x)" in page
    assert "133 % of capacity" in svg  # 8 vCPU on 4 threads x 1.5


def test_cluster_map_handles_no_host_a_single_host_and_hostile_names(hostile):
    assert "class='map'" not in render_html(_audit([], [_vm("a", "h1")]))
    single = render_html(_audit([_host("only")], []))
    assert _svg(single).count("no running VM") == 1
    page = render_html(hostile)
    assert "<img" not in page.replace("&lt;img", "")


def test_problem_rows_carry_their_heatmap_column():
    page = render_html(_map_result())
    rows = re.findall(r"<tr data-c='0' data-fsev='\w+' data-rule='([^']*)' data-kind='(\w+)' data-scope-v='[^']*' "
                      r"data-node='([^']*)'[^>]*>", page)
    assert sorted(rows) == [("R-CRIT", "VM", "h1"), ("R-INFO", "VM", "h2"), ("R-WARN", "VM", "~"), ("R-WARN", "host", "h2")]


def test_heatmap_counts_vms_per_rule_and_host_and_a_host_rule_once():
    page = render_html(_map_result())
    heat = page[page.index("<table class='heat'>"):]
    heat = heat[:heat.index("</table>")]
    head = re.findall(r"<th[^>]*>([^<]*)</th>", heat[:heat.index("</thead>")])
    assert head == ["Rule", "h1", "h2", "no host"]
    rows = re.findall(r"<tr><th scope='row'[^>]*><a href='#rule-([^']+)'>[^<]*</a></th>(.*?)</tr>", heat, re.S)
    cells = {rid: re.findall(r"<td class='h(\d)'[^>]*?(?:data-phost='([^']*)'[^>]*)?>(\d*)</td>", tds, re.S)
             for rid, tds in rows}
    assert [r for r, _ in rows][0] == "R-WARN"  # two targets: the host h2 and the stopped VM
    assert [(p, n) for _, p, n in cells["R-WARN"]] == [("", ""), ("h2", "1"), ("~", "1")]
    assert [(p, n) for _, p, n in cells["R-CRIT"]] == [("h1", "1"), ("", ""), ("", "")]
    assert "data-prule='R-CRIT'" in heat


def test_capacity_meters_flag_only_above_the_threshold():
    hosts = [_host("busy", alloc=10.0, threads=2, vcpu_running=10, memory_running_gib=12.0, load_avg=[1, 1, 4.0]),
             _host("calm", alloc=10.0, threads=8, vcpu_running=2, memory_running_gib=2.0)]
    page = render_html(_audit(hosts, []))
    meters = page[page.index("<table class='meters'>"):]
    meters = meters[:meters.index("</table>")]
    busy, calm = meters.split("<tr>")[2:4]
    assert busy.count("&gt; threshold") == 3 and "5.0x" in busy and "120 %" in busy and "2.00" in busy
    assert "&gt; threshold" not in calm and calm.count("unknown") == 2  # no load average, no Longhorn disks


def test_visual_summary_links_each_severity_and_theme_to_problems():
    page = render_html(_map_result())
    seg = page[page.index("<div class='segbar'"):]
    seg = seg[:seg.index("</div>")]
    assert re.findall(r"class='sb s-(\w+)' href='#p-problems' data-sev='\w+' style='flex-grow:(\d+)'", seg) == [
        ("critical", "1"), ("warning", "2"), ("info", "1")]
    assert "data-theme='all VMs'" in page


def test_the_tail_of_the_themes_folds_into_one_line():
    from harvester_reports.rules.base import Finding
    rules = [{"id": "R%d" % i, "severity": "info", "title": "t", "scope": "scope %d" % i, "restart": False,
              "rationale": "", "fix": "", "references": []} for i in range(12)]
    page = render_html(_audit([], [_vm("a")], [Finding("R%d" % i, "info", "ns/a", "") for i in range(12)], rules=rules))
    assert page.count("class='rb' href='#p-problems'") == 7 and "5 other themes" in page


# --- V5 event timeline ---------------------------------------------------------------------------

def _timeline(page):
    i = page.index("<svg class='timeline'")
    return page[i:page.index("</svg>", i)]


def _timeline_result(**extra):
    times = {"storage": ["2026-11-01T00:00:00Z", "2026-11-01T00:00:10Z", "2026-11-05T12:00:00Z"],
             "link": ["2026-11-03T00:00:00Z"], "kernel": []}
    h1 = _host("h1", event_times=times, kernel_log_window=["2026-10-31T00:00:00Z", "2026-11-10T00:00:00Z"])
    h2 = _host("h2", event_times={"storage": [], "link": [], "kernel": ["2026-11-09T00:00:00Z"]}, **extra)
    vm = _vm("mig", "h2")
    vm.failed_migration_timestamps = ["2026-11-02T00:00:00Z"]
    return _audit([h1, h2], [vm])


def test_timeline_draws_one_row_per_host_with_a_shape_per_kind_binned_by_pixel():
    page = render_html(_timeline_result())
    svg = _timeline(page)
    assert svg.count("class='lbl'") == 2
    # the two storage events ten seconds apart share one mark that says so
    storage = re.findall(r"<circle class='ev k-storage'[^>]*data-tip='([^']*)'", svg, re.S)
    assert len(storage) == 2 and any("2 events" in t for t in storage)
    assert len(re.findall(r"<rect class='ev k-link'", svg)) == 1
    assert len(re.findall(r"<polygon class='ev k-kernel'", svg)) == 1
    assert len(re.findall(r"<polygon class='ev k-migration'", svg)) == 1
    assert all("data-mark='1' data-host=" in m for m in re.findall(r"<(?:circle|rect|polygon) class='ev[^>]*>", svg))
    # the window comes from the logs and the events: ticks within it, in UTC
    assert "2026-11-0" in svg and "class='tick'" in svg


def test_timeline_x_follows_time():
    svg = _timeline(render_html(_timeline_result()))
    xs = {m.group(1): float(m.group(2)) for m in re.finditer(r"data-tip='[^']*?(\d{4}-\d\d-\d\d)[^']*' cx='([\d.]+)'", svg, re.S)}
    assert xs["2026-11-01"] < xs["2026-11-05"]


def test_timeline_has_a_table_twin_and_header_help():
    page = render_html(_timeline_result())
    i = page.index("Event timeline as a table")
    twin = page[i:page.index("</details>", i)]
    assert "<td>storage path / iSCSI</td><td>3</td><td>2026-11-01T00:00:00Z</td><td>2026-11-05T12:00:00Z</td>" in twin
    assert "failed migration" in twin
    for label in ("event kind", "events", "first", "last"):
        assert re.search(r"<th[^>]*data-tip='[^']+'[^>]*>%s</th>" % label, twin)


def test_timeline_is_absent_without_timed_data_and_says_so_when_empty():
    assert "<svg class='timeline'" not in render_html(_audit([_host("h1")], []))
    empty = _audit([_host("h1", event_times={"storage": [], "link": [], "kernel": []})], [])
    page = render_html(empty)
    assert "No timed event" in page and "<svg class='timeline'" not in page


def test_timeline_escapes_host_names(hostile):
    page = render_html(_audit([_host("<b>x</b>", event_times={"storage": ["2026-11-01T00:00:00Z"], "link": [],
                                                                  "kernel": []})], []))
    svg = _timeline(page)
    assert "<b>x</b>" not in svg and "&lt;b&gt;x&lt;/b&gt;" in svg


def test_demo_report_shows_the_timeline(demo_html):
    assert "<svg class='timeline'" in demo_html


def test_a_vm_on_a_node_without_host_data_is_in_the_no_host_column_on_both_sides():
    """The heatmap cell and the Problems rows use the same host key, so the cell's filter finds them."""
    from harvester_reports.rules.base import Finding
    page = render_html(_audit([_host("h1")], [_vm("lost", "gone", 8), _vm("ok", "h1", 8)],
                              [Finding("R-X", "warning", "ns/lost", "d"), Finding("R-X", "warning", "ns/ok", "d")]))
    cells = sorted(re.findall(r"data-prule='R-X' data-phost='([^']*)'", page))
    nodes = sorted(re.findall(r"data-rule='R-X'[^>]*data-node='([^']*)'", page))
    assert cells == nodes == ["h1", "~"]


def test_interactive_charts_are_named_groups_not_images(demo_html):
    """Children of role=img are presentational: the charts with links or clickable marks are groups."""
    for opening in re.findall(r"<(?:svg|div) class='(?:map|timeline|segbar)'[^>]*>", demo_html):
        assert "role='group'" in opening and "aria-label='" in opening, opening
    assert "role='img'" not in demo_html


# --- review nits -----------------------------------------------------------------------------------

def test_timeline_note_gives_the_real_span_of_one_mark_and_the_first_tick_its_year():
    page = render_html(_timeline_result())
    i = page.index("<h3>Event timeline</h3>")
    note = page[i:page.index("</p>", i)]
    assert "a mark groups about" in note and "a few hours" not in note
    ticks = re.findall(r"<text class='tick'[^>]*>([^<]*)</text>", _timeline(page))
    assert ticks[0].startswith("2026-") and not ticks[1].startswith("2026-")


def test_timeline_lanes_whose_source_was_not_read_say_so():
    """h2 has no journal (storage, link) and h1 no kernel log: those lanes read "not read", not empty."""
    page = render_html(_timeline_result())
    svg = _timeline(page)
    assert svg.count("class='nr'") == 3  # h1 kernel, h2 storage and link
    twin = page[page.index("Event timeline as a table"):]
    twin = twin[:twin.index("</details>")]
    assert re.search(r"<td>kernel error / OOM</td><td>not read</td>", twin)


def test_storage_used_is_unknown_when_a_disk_has_no_available_figure():
    from harvester_reports.report.views import _storage_used
    h = _host("h1", longhorn_disks=[{"maximum_gib": 100.0, "available_gib": 40.0}, {"maximum_gib": 100.0}])
    assert _storage_used(h) is None
    h.longhorn_disks[1]["available_gib"] = 60.0
    assert _storage_used(h) == pytest.approx(0.5)


def test_vcpu_map_caption_says_when_the_cpu_ratio_is_the_default():
    page = render_html(_audit([_host("h1")], [_vm("a", "h1")]))
    assert "16x, Harvester default; setting not read" in page
    page = render_html(_audit([_host("h1")], [_vm("a", "h1")], overcommit={"cpu": 800}))
    assert "ratio (8x)" in page and "setting not read" not in page


def test_heatmap_cells_carry_their_cluster_in_a_multi_cluster_report():
    from harvester_reports import AuditResult
    from harvester_reports.rules.base import Finding
    one = _audit([_host("h1")], [_vm("a", "h1")], [Finding("R-X", "warning", "ns/a", "d")]).clusters[0]
    two = _audit([_host("h1")], [_vm("a", "h1")], [Finding("R-X", "warning", "ns/a", "d")]).clusters[0]
    two.name = "c2"
    page = render_html(AuditResult("0.12.0", "2026-12-10T00:00:00Z", _audit([], []).rules
                                   or [{"id": "R-X", "severity": "warning", "title": "t", "scope": "all VMs",
                                        "restart": False, "rationale": "Why.", "fix": "Fix.", "references": []}],
                                   [one, two]))
    assert sorted(re.findall(r"data-prule='R-X' data-phost='h1' data-pc='(\d)'", page)) == ["0", "1"]
    assert "data-pc=" not in render_html(_audit([_host("h1")], [_vm("a", "h1")], [Finding("R-X", "warning", "ns/a", "d")]))


def test_a_rule_without_a_scope_is_a_plain_theme_line_not_a_dead_link():
    from harvester_reports.rules.base import Finding
    rules = [{"id": "R-X", "severity": "warning", "title": "t", "scope": "", "restart": False, "rationale": "Why.",
              "fix": "Fix.", "references": []}]
    page = render_html(_audit([_host("h1")], [_vm("a", "h1")], [Finding("R-X", "warning", "ns/a", "d")], rules=rules))
    assert "data-theme='other'" not in page and "<span class='rl'>no theme</span>" in page
