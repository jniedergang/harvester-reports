"""Visual views of the report (0.12.0), generated as markup in Python so they are present without
JavaScript and in print: the cluster map (V1, SVG), capacity meters per host (V2), the rules x
hosts heatmap (V3), the visual summary (V4) and the host event timeline (V5, SVG). The script only
adds hover (data-tip), clicks (data-mark) and the measure switch. Each view has its table
equivalent. Every cluster-provided string is escaped here."""
import calendar
import html
import time
from collections import defaultdict

from harvester_reports.config import DEFAULTS
from harvester_reports.report.help import SEVERITY_HELP, column_help, host_tip, rule_tip

SEVS = ("critical", "warning", "info")
RANK = {"critical": 0, "warning": 1, "info": 2, "ok": 3}
SEV_LABEL = {"critical": "critical", "warning": "warning", "info": "info", "ok": "no finding"}
DEFAULT_CPU_RATIO = 16.0  # Harvester's default overcommit-config cpu 1600 %
MAP_WIDTH, MAP_ROW, MAP_GAP, MAP_TOP, MAP_RIGHT = 1100, 22, 12, 6, 150
NAME_MAX = 28  # characters of a host name drawn in a chart (the full name is in the tooltip)
TIP_RULES = 6  # rule ids listed in the tooltip of a VM segment
HEAT_STEPS = 6
THEMES_SHOWN = 7  # ranked theme bars before the tail folds into "other themes"


def e(x) -> str:
    return html.escape(str(x))


def _th(label, ctx="", typ="") -> str:
    tip = column_help(label, ctx)
    return "<th%s%s>%s</th>" % (" data-type='%s'" % typ if typ else "", " data-tip='%s'" % e(tip) if tip else "", e(label))


def _short(name) -> str:
    name = str(name)
    return name if len(name) <= NAME_MAX else name[:NAME_MAX - 3] + "..."


def _g(x, digits=1) -> str:
    return ("%%.%df" % digits % x).rstrip("0").rstrip(".") if isinstance(x, float) else str(x)


def worst(findings) -> str:
    return min((f.severity for f in findings), key=lambda s: RANK.get(s, 9), default="ok")


def _cluster_hosts(index, ci):
    """(host index, host) of one cluster that are nodes of it (a bundle-only host has no VMs)."""
    return [(hi, h) for hi, (i, _, h) in enumerate(index.hosts) if i == ci and h.in_cluster]


def _cpu_ratio(cluster) -> float:
    pct = (cluster.overcommit or {}).get("cpu")
    return pct / 100.0 if isinstance(pct, (int, float)) and not isinstance(pct, bool) and pct > 0 else DEFAULT_CPU_RATIO


def _cpu_ratio_read(cluster) -> bool:
    pct = (cluster.overcommit or {}).get("cpu")
    return isinstance(pct, (int, float)) and not isinstance(pct, bool) and pct > 0


def _scopes(index, ci):
    return [(i, c) for i, c in enumerate(index.result.clusters) if ci is None or ci == i]


# --- V4 visual summary -----------------------------------------------------------------------

def visual_summary(index, ci) -> str:
    """Segmented bar of findings by severity and ranked bars of findings by theme (rule scope);
    each part links to the Problems tab filtered on it."""
    sev, themes = defaultdict(int), defaultdict(int)
    for _, c in _scopes(index, ci):
        for f in c.findings:
            sev[f.severity] += 1
            themes[(index.rules.get(f.rule_id) or {}).get("scope", "") or ""] += 1
    total = sum(sev.values())
    if not total:
        return ""
    parts = []
    for s in SEVS:
        n = sev[s]
        if not n:
            continue
        share = n * 100.0 / total
        label = "<span>%s %d</span>" % (e(SEV_LABEL[s]), n) if share >= 12 else ""
        parts.append("<a class='sb s-%s' href='#p-problems' data-sev='%s' style='flex-grow:%d' data-tip='%s'>%s</a>"
                     % (s, s, n, e("%d %s findings\n%.0f %% of all findings\n%s\nClick to list them in Problems"
                                   % (n, s, share, SEVERITY_HELP[s])), label))
    legend = "".join("<span class='lg'><i class='s-%s'></i>%s</span>" % (s, SEV_LABEL[s]) for s in SEVS if sev[s])
    ranked = sorted(themes.items(), key=lambda x: (-x[1], x[0]))
    shown, rest = (ranked, []) if len(ranked) <= THEMES_SHOWN + 1 else (ranked[:THEMES_SHOWN], ranked[THEMES_SHOWN:])
    top = ranked[0][1]

    def bar(n):
        return "<span class='rbar'><span style='width:%.1f%%'></span></span><span class='rv'>%d</span>" % (n * 100.0 / top, n)
    def theme_bar(t, n):
        if not t:  # a rule without a scope: no Problems theme to filter on
            return "<div class='rb' tabindex='0' data-tip='%s'><span class='rl'>no theme</span>%s</div>" % (
                e("Rules without a scope\n%d finding%s" % (n, "" if n == 1 else "s")), bar(n))
        return "<a class='rb' href='#p-problems' data-theme='%s' data-tip='%s'><span class='rl'>%s</span>%s</a>" % (
            e(t), e("Theme %s\n%d finding%s\nClick to list them in Problems" % (t, n, "" if n == 1 else "s")), e(t), bar(n))
    bars = "".join(theme_bar(t, n) for t, n in shown)
    if rest:  # the tail folds into one line; every theme stays in the table and the Problems theme filter
        n = sum(x[1] for x in rest)
        bars += "<div class='rb' tabindex='0' data-tip='%s'><span class='rl'>%d other themes</span>%s</div>" % (
            e("\n".join(["%d other themes, %d findings" % (len(rest), n)] + ["%s: %d" % (t or "no theme", n) for t, n in rest])), len(rest), bar(n))
    table = "<details class='twin'><summary>Findings by severity and theme as a table</summary><table class='compact'>" \
            "<thead><tr>%s%s</tr></thead><tbody>%s%s</tbody></table></details>" % (
                _th("Severity"), _th("Findings", typ="num"),
                "".join("<tr><td>%s</td><td>%d</td></tr>" % (s, sev[s]) for s in SEVS),
                "".join("<tr><td>theme %s</td><td>%d</td></tr>" % (e(t or "none"), n) for t, n in sorted(themes.items())))
    return ("<div class='vsum'><h4>Findings by severity</h4><div class='segbar' role='group' aria-label='%s'>%s</div>"
            "<div class='legend'>%s</div><h4>Findings by theme</h4><div class='ranked'>%s</div>%s</div>"
            % (e(", ".join("%s %d" % (s, sev[s]) for s in SEVS)), "".join(parts), legend, bars, table))


# --- V1 cluster map --------------------------------------------------------------------------

def _vm_tip(vm, findings, sev) -> str:
    rules = [f.rule_id for f in sorted(findings, key=lambda f: (RANK.get(f.severity, 9), f.rule_id))]
    rules = list(dict.fromkeys(rules))
    more = len(rules) - TIP_RULES
    return "\n".join(["%s/%s" % (vm.namespace, vm.name), "%g GiB, %d vCPU" % (round(vm.memory_gib or 0, 2), vm.vcpu),
                      "Worst finding: %s" % SEV_LABEL[sev]]
                     + (["Rules: %s%s" % (", ".join(rules[:TIP_RULES]), " and %d more" % more if more > 0 else "")]
                        if rules else []) + ["Click for the VM panel"])


def _map_svg(index, ci, cluster, rows, measure) -> str:
    """rows: [(host index, host, [(vm index, vm, worst severity)], capacity or None)]."""
    def size(vm):
        return (vm.memory_gib or 0) if measure == "mem" else vm.vcpu
    used = [sum(size(vm) for _, vm, _ in vms) for _, _, vms, _ in rows]
    top = max([u for u in used] + [cap or 0 for _, _, _, cap in rows] + [0])
    left = min(220, max(70, int(7.2 * max([len(_short(h.name)) for _, h, _, _ in rows] + [4])) + 12))
    k = (MAP_WIDTH - left - MAP_RIGHT) / top if top else 0
    height = MAP_TOP + len(rows) * (MAP_ROW + MAP_GAP) + 4
    unit = "GiB" if measure == "mem" else "vCPU"
    out = ["<svg class='map' viewBox='0 0 %d %d' role='group' aria-label='Cluster map by %s: one bar per host, one segment "
           "per running VM'>" % (MAP_WIDTH, height, "memory" if measure == "mem" else "vCPU")]
    for i, (hi, h, vms, cap) in enumerate(rows):
        y = MAP_TOP + i * (MAP_ROW + MAP_GAP)
        out.append("<text class='lbl' x='0' y='%d' data-mark='1' data-host='%d'>%s</text>"
                   % (y + MAP_ROW // 2 + 4, hi, e(_short(h.name))))
        x = float(left)
        for vi, vm, sev in vms:
            w = size(vm) * k
            out.append("<rect class='seg s-%s' x='%.1f' y='%d' width='%.1f' height='%d' rx='2' data-mark='1' data-vm='%d' "
                       "data-tip='%s'/>" % (sev, x, y, max(w - 2, 1), MAP_ROW, vi,
                                            e(_vm_tip(vm, index.by_vm.get(vi, []), sev))))
            x += w
        if cap:
            cx = left + cap * k
            out.append("<line class='limit' x1='%.1f' x2='%.1f' y1='%d' y2='%d'/>" % (cx, cx, y - 4, y + MAP_ROW + 4))
            if used[i] > cap:
                out.append("<text class='over' x='%.1f' y='%d'>%.0f %% of capacity</text>"
                           % (x + 6, y + MAP_ROW // 2 + 4, used[i] * 100.0 / cap))
        if not vms:
            out.append("<text class='none' x='%d' y='%d'>no running VM</text>" % (left + 4, y + MAP_ROW // 2 + 4))
    out.append("</svg>")
    caption = ("Size: memory (GiB). Mark: allocatable memory of the host." if measure == "mem" else
               "Size: vCPU. Mark: host threads x the overcommit-config cpu ratio (%gx%s)." % (
                   _cpu_ratio(cluster), "" if _cpu_ratio_read(cluster) else ", Harvester default; setting not read"))
    return "<figure class='mapfig' data-measure='%s'><figcaption>%s</figcaption>%s</figure>" % (
        measure, e(caption), "".join(out)) if rows else ""


def cluster_map(index, ci) -> str:
    """One bar per host, one segment per running VM (memory, or vCPU with the switch), coloured by
    the worst finding of the VM, with the host capacity mark; stopped VMs listed under it."""
    c = index.result.clusters[ci]
    hosts = _cluster_hosts(index, ci)
    if not hosts:
        return ""
    by_name = {h.name: hi for hi, h in hosts}
    placed, stopped, elsewhere = defaultdict(list), [], []
    for vi, (i, _, vm) in enumerate(index.vms):
        if i != ci:
            continue
        sev = worst(index.by_vm.get(vi, []))
        if not vm.running:
            stopped.append((vi, vm, sev))
        elif vm.node in by_name:
            placed[by_name[vm.node]].append((vi, vm, sev))
        else:
            elsewhere.append((vi, vm, sev))
    ratio = _cpu_ratio(c.cluster)
    mem_rows, cpu_rows, table = [], [], []
    for hi, h in hosts:
        vms = placed.get(hi, [])
        mem = sorted(vms, key=lambda x: (RANK[x[2]], -(x[1].memory_gib or 0), x[0]))
        cpu = sorted(vms, key=lambda x: (RANK[x[2]], -x[1].vcpu, x[0]))
        cap_cpu = h.threads * ratio if h.threads else None
        mem_rows.append((hi, h, mem, h.alloc_memory_gib))
        cpu_rows.append((hi, h, cpu, cap_cpu))
        mem_used = sum(vm.memory_gib or 0 for _, vm, _ in vms)
        by_sev = defaultdict(int)
        for _, _, sev in vms:
            by_sev[sev] += 1
        table.append("<tr><td data-host='%d'>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td>%s</tr>" % (
            hi, e(h.name), len(vms), _g(round(mem_used, 1)), _g(h.alloc_memory_gib) if h.alloc_memory_gib else "",
            "%.0f" % (mem_used * 100.0 / h.alloc_memory_gib) if h.alloc_memory_gib else "",
            sum(vm.vcpu for _, vm, _ in vms), _g(cap_cpu) if cap_cpu else "",
            "".join("<td>%d</td>" % by_sev[s] for s in ("critical", "warning", "info", "ok"))))
    legend = "".join("<span class='lg'><i class='s-%s'></i>%s</span>" % (s, SEV_LABEL[s])
                     for s in ("critical", "warning", "info", "ok"))
    out = ["<div class='view cmap'><div class='legend'>%s<span class='lg'><i class='limitkey'></i>capacity</span></div>"
           % legend, _map_svg(index, ci, c.cluster, mem_rows, "mem"), _map_svg(index, ci, c.cluster, cpu_rows, "vcpu")]
    for title, items in (("Stopped VMs", stopped), ("Running VMs on a node without host data", elsewhere)):
        if items:
            out.append("<details class='vmlist'><summary>%s (%d)</summary><p>%s</p></details>" % (
                title, len(items), ", ".join("<span class='vmref' data-vm='%d'>%s/%s</span> <span class='%s'>%s</span>"
                                             % (vi, e(vm.namespace), e(vm.name), sev if sev != "ok" else "na",
                                                e(SEV_LABEL[sev])) for vi, vm, sev in items)))
    out.append("<details class='twin'><summary>Cluster map as a table</summary>%s</details></div>" % _twin_table(
        [("host", ""), ("VMs", "num"), ("guest memory GiB", "num"), ("capacity GiB", "num"), ("% of memory capacity", "num"),
         ("vCPU", "num"), ("vCPU capacity", "num"), ("crit", "num"), ("warn", "num"), ("info", "num"), ("no finding", "num")],
        table, "map"))
    return "".join(out)


def _twin_table(head, rows, ctx) -> str:
    return "<div class='scroll fit'><table class='compact'><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>" % (
        "".join(_th(label, ctx, typ) for label, typ in head), "".join(rows))


# --- V2 capacity meters ----------------------------------------------------------------------

def _storage_used(h):
    disks = [d for d in h.longhorn_disks or [] if d.get("maximum_gib")]
    total = sum(d["maximum_gib"] for d in disks)
    if not total or any(d.get("available_gib") is None for d in disks):
        return None  # a disk without its available figure: unknown, not full
    return 1 - sum(d.get("available_gib") or 0 for d in disks) / float(total)


def _meter(host, label, value, threshold, text, thr_text) -> str:
    if value is None:
        return "<td class='mcell'><span class='unk'>unknown</span></td>"
    full = max(threshold * 1.5, value) or 1
    over = value > threshold
    return ("<td class='mcell'><span class='meter' data-tip='%s'><span class='fill%s' style='width:%.1f%%'></span>"
            "<span class='thr' style='left:%.1f%%'></span></span><span class='mv'>%s</span>%s</td>" % (
                e("%s\n%s: %s\nThreshold %s%s" % (host, label, text, thr_text, ", exceeded" if over else "")),
                " over" if over else "", min(value / full, 1) * 100, threshold / full * 100, e(text),
                " <span class='flag'>&gt; threshold</span>" if over else ""))


def capacity_meters(index, ci) -> str:
    """One row per host: vCPU per thread (scaled to the information threshold), guest memory over
    allocatable, 15-minute load per thread, Longhorn storage used, each with its threshold tick."""
    c = index.result.clusters[ci]
    hosts = _cluster_hosts(index, ci)
    if not hosts:
        return ""
    vcpu_thr, mem_thr, load_thr = (DEFAULTS["host_cpu_overcommit_info"], DEFAULTS["host_memory_overcommit_warn"],
                                   DEFAULTS["host_load_per_thread_info"])
    try:
        min_avail = float(c.cluster.longhorn_settings.get("storage-minimal-available-percentage"))
    except (TypeError, ValueError):
        min_avail = float(DEFAULTS["longhorn_disk_min_available_percentage"])
    st_thr = 1 - min_avail / 100.0
    rows = []
    for hi, h in hosts:
        vcpu = h.vcpu_running / float(h.threads) if h.vcpu_running is not None and h.threads else None
        mem = h.memory_running_gib / h.alloc_memory_gib if h.memory_running_gib is not None and h.alloc_memory_gib else None
        load = h.load_avg[2] / float(h.threads) if h.load_avg and h.threads else None
        st = _storage_used(h)
        rows.append("<tr><td data-host='%d'>%s</td>%s%s%s%s</tr>" % (
            hi, e(h.name),
            _meter(h.name, "vCPU per thread", vcpu, vcpu_thr, "%.1fx" % vcpu if vcpu is not None else "", "%gx" % vcpu_thr),
            _meter(h.name, "guest memory / allocatable", mem, mem_thr, "%.0f %%" % (mem * 100) if mem is not None else "",
                   "%.0f %%" % (mem_thr * 100)),
            _meter(h.name, "load 15 min per thread", load, load_thr, "%.2f" % load if load is not None else "",
                   "%g" % load_thr),
            _meter(h.name, "Longhorn storage used", st, st_thr, "%.0f %%" % (st * 100) if st is not None else "",
                   "%.0f %% (storage-minimal-available-percentage %g %%)" % (st_thr * 100, min_avail))))
    head = "".join(_th(label, "meters", typ) for label, typ in (
        ("host", ""), ("vCPU / thread", "num"), ("guest memory / allocatable", "num"), ("load 15 min / thread", "num"),
        ("Longhorn storage used", "num")))
    return ("<div class='view'><h3>Capacity per host</h3><p class='note'>Tick: threshold (default settings); a meter turns "
            "to the warning colour only above it. vCPU per thread is drawn against the information ratio (%gx), not the "
            "overcommit-config limit.</p><div class='scroll fit'><table class='meters'><thead><tr>%s</tr></thead><tbody>%s"
            "</tbody></table></div></div>" % (vcpu_thr, head, "".join(rows)))


# --- V3 heatmap rules x hosts ----------------------------------------------------------------

NO_HOST = "no host"


def vm_column(index, vi) -> str:
    """The heatmap column of a VM, shared with the Problems rows (data-node) so a cell's filter finds
    its findings: the node of a running VM when it is a host of that cluster with host data, else
    NO_HOST (a stopped VM, or a node without host data)."""
    ci, _, vm = index.vms[vi]
    known = getattr(index, "_heat_hosts", None)
    if known is None:
        known = index._heat_hosts = {}
    if ci not in known:
        known[ci] = {h.name for _, h in _cluster_hosts(index, ci)}
    return vm.node if vm.running and vm.node in known[ci] else NO_HOST


def heatmap(index, ci) -> str:
    """VMs affected per rule and host (a host rule counts once), rows by total; a cell opens the
    Problems tab filtered on the rule and the host."""
    c = index.result.clusters[ci]
    hosts = _cluster_hosts(index, ci)
    if not hosts:
        return ""
    names = [h.name for _, h in hosts]
    known = set(names)
    cells = defaultdict(lambda: defaultdict(set))  # rule -> column -> targets
    for f in c.findings:
        vi = index.vm_ids.get((ci, f.target))
        if vi is not None:
            cells[f.rule_id][vm_column(index, vi)].add(f.target)
        elif f.target in known:
            cells[f.rule_id][f.target].add(f.target)
    if not cells:
        return ""
    cols = names + ([NO_HOST] if any(NO_HOST in v for v in cells.values()) else [])
    top = max(len(t) for v in cells.values() for t in v.values())

    def order(rid):
        rule = index.rules.get(rid) or {}
        return (-sum(len(t) for t in cells[rid].values()), RANK.get(rule.get("severity"), 9), rid)
    host_ix = {h.name: hi for hi, h in hosts}
    head = _th("Rule") + "".join(
        "<th data-tip='%s'>%s</th>" % (e(index_host_tip(index, host_ix[n]) if n in host_ix else column_help(NO_HOST)),
                                      e(_short(n))) for n in cols)
    rows = []
    for rid in sorted(cells, key=order):
        rule = index.rules.get(rid) or {"id": rid}
        tds = []
        for col in cols:
            n = len(cells[rid].get(col, ()))
            step = 0 if not n else min(HEAT_STEPS, -(-n * HEAT_STEPS // top))
            if not n:
                tds.append("<td class='h0'></td>")
                continue
            tds.append("<td class='h%d' data-mark='1' data-prule='%s' data-phost='%s'%s data-tip='%s'>%d</td>" % (
                step, e(rid), e(col if col != NO_HOST else "~"), " data-pc='%d'" % ci if index.multi else "",
                e("%s on %s\n%d %s\nClick to list them in Problems" % (rid, col, n, "VM" if n == 1 else "VMs")
                  if col == NO_HOST or index.vm_ids.get((ci, next(iter(cells[rid][col])))) is not None
                  else "%s on %s\nhost finding\nClick to list it in Problems" % (rid, col)), n))
        rows.append("<tr><th scope='row' data-tip='%s'><a href='#rule-%s'>%s</a></th>%s</tr>"
                    % (e(rule_tip(rule)), e(rid), e(rid), "".join(tds)))
    return ("<div class='view' id='hm-%d'><h3>Rules x hosts</h3><p class='note'>VMs affected per rule and host (a host "
            "rule counts once); darker is more. Click a cell to list those findings in Problems.</p>"
            "<div class='scroll fit heatwrap'>" % ci +
            "<table class='heat'><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div></div>" % (head, "".join(rows)))


# --- V5 event timeline -----------------------------------------------------------------------

# kind -> (label, shape); colours are the categorical tokens k1, k2, k3 and the neutral grey
EVENT_KINDS = (("storage", "storage path / iSCSI", "circle"), ("link", "link down", "square"),
               ("kernel", "kernel error / OOM", "diamond"), ("migration", "failed migration", "triangle"))
TL_WIDTH, TL_RIGHT, TL_LANE, TL_GAP, TL_TOP, TL_AXIS, TL_BIN = 1100, 20, 13, 10, 6, 22, 8
TICK_STEPS = (3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 2 * 86400, 7 * 86400, 14 * 86400, 30 * 86400, 91 * 86400)
TICKS_MAX = 8
LANE_SOURCE = {"storage": "system journal of the supportconfig", "link": "system journal or kernel log",
               "kernel": "kernel log of the support bundle", "migration": "VirtualMachineInstanceMigrations"}


def _epoch(ts):
    try:
        return calendar.timegm(time.strptime(str(ts)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _iso(t) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _shape(shape, x, y, attrs) -> str:
    r = 5.0
    if shape == "circle":
        return "<circle %s cx='%.1f' cy='%.1f' r='%.1f'/>" % (attrs, x, y, r)
    if shape == "square":
        return "<rect %s x='%.1f' y='%.1f' width='9' height='9' rx='1'/>" % (attrs, x - 4.5, y - 4.5)
    if shape == "diamond":
        pts = ((x, y - r - 1), (x + r + 1, y), (x, y + r + 1), (x - r - 1, y))
    else:
        pts = ((x, y - r), (x + r, y + r - .5), (x - r, y + r - .5))
    return "<polygon %s points='%s'/>" % (attrs, " ".join("%.1f,%.1f" % p for p in pts))


def _timeline_rows(index, ci):
    """[(host index, host, {kind: [epoch] or None})] of the cluster's hosts, None when nothing is
    timed; a kind is None for a host when its source was not read (no journal, no kernel log, no
    VirtualMachineInstanceMigration), so an empty lane means no event, not unknown."""
    hosts = [(hi, h) for hi, (i, _, h) in enumerate(index.hosts) if i == ci]
    migrations = defaultdict(list)
    timed = migrations_read = False
    for i, _, vm in index.vms:
        if i == ci and vm.failed_migration_timestamps is not None:
            timed = migrations_read = True
            migrations[vm.node].extend(t for t in map(_epoch, vm.failed_migration_timestamps) if t is not None)
    rows = []
    for hi, h in hosts:
        timed = timed or h.event_times is not None
        times = h.event_times or {}
        read = {"storage": h.storage_events is not None, "link": h.link_flaps is not None,
                "kernel": h.kernel_events is not None}
        kinds = {k: sorted(t for t in map(_epoch, times.get(k) or []) if t is not None)
                 if read[k] or times.get(k) else None for k, _, _ in EVENT_KINDS[:3]}
        kinds["migration"] = sorted(migrations.get(h.name, [])) if migrations_read else None
        rows.append((hi, h, kinds))
    return rows if timed else None


def _ticks(start, end):
    span = end - start
    step = next((s for s in TICK_STEPS if span / s <= TICKS_MAX), TICK_STEPS[-1])
    t = -(-start // step) * step
    fmt = "%m-%d" if step >= 86400 else "%m-%d %H:%M"
    out = []
    while t <= end:  # the first tick carries the year (a window may cross one)
        out.append((t, time.strftime(fmt if out else "%Y-" + fmt, time.gmtime(t))))
        t += step
    return out


def _span_text(seconds) -> str:
    """"about 4 hours", "about 30 minutes", "about 20 seconds"."""
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= 1.5 * size:
            n = int(round(seconds / float(size)))
            return "about %d %ss" % (n, unit)
    n = max(1, int(round(seconds)))
    return "about %d second%s" % (n, "" if n == 1 else "s")


def event_timeline(index, ci) -> str:
    """Host events over the collected window, one row per host and one lane per kind (storage path
    and iSCSI failures, link downs, kernel errors and OOM kills, failed migrations), marks grouped
    per TL_BIN pixels with their count in the tooltip; a table twin lists the counts per kind."""
    rows = _timeline_rows(index, ci)
    if rows is None:
        return ""
    title = "<h3>Event timeline</h3>"
    events = [t for _, _, kinds in rows for got in kinds.values() if got for t in got]
    if not events:
        return ("<div class='view'>%s<p class='note'>No timed event in the collected window (journal, kernel log and "
                "failed migrations).</p></div>" % title)
    bounds = list(events)
    for _, h, _ in rows:
        for window in ((h.storage_events or {}).get("window") or [], h.kernel_log_window or []):
            bounds.extend(t for t in map(_epoch, window) if t is not None)
    start, end = min(bounds), max(bounds)
    if end - start < 3600:
        start, end = start - 1800, end + 1800
    left = min(220, max(70, int(7.2 * max([len(_short(h.name)) for _, h, _ in rows] + [4])) + 12))
    plot = TL_WIDTH - left - TL_RIGHT
    row_h = TL_LANE * len(EVENT_KINDS)
    height = TL_TOP + len(rows) * (row_h + TL_GAP) + TL_AXIS
    axis_y = height - TL_AXIS + 4
    out = ["<svg class='timeline' viewBox='0 0 %d %d' role='group' aria-label='Event timeline: one row per host, one lane "
           "per event kind, time from left to right (UTC)'>" % (TL_WIDTH, height)]
    for t, label in _ticks(start, end):
        x = left + (t - start) * plot / float(end - start)
        out.append("<line class='grid' x1='%.1f' x2='%.1f' y1='%d' y2='%d'/><text class='tick' x='%.1f' y='%d'>%s</text>"
                   % (x, x, TL_TOP, axis_y, x, axis_y + 13, e(label)))
    table = []
    for r, (hi, h, kinds) in enumerate(rows):
        y = TL_TOP + r * (row_h + TL_GAP)
        out.append("<rect class='band' x='%d' y='%d' width='%d' height='%d'/>" % (left, y, plot, row_h))
        out.append("<text class='lbl' x='0' y='%d' data-mark='1' data-host='%d'>%s</text>"
                   % (y + row_h // 2 + 4, hi, e(_short(h.name))))
        for lane, (kind, label, shape) in enumerate(EVENT_KINDS):
            got = kinds[kind]
            cy = y + lane * TL_LANE + TL_LANE / 2.0
            if got is None:
                table.append("<tr><td data-host='%d'>%s</td><td>%s</td><td>not read</td><td></td><td></td></tr>"
                             % (hi, e(h.name), e(label)))
                out.append("<text class='nr' x='%d' y='%.1f' data-tip='%s'>%s: not read</text>" % (
                    left + 6, cy + 3.5, e("%s\n%s: source not read for this host (%s)" % (h.name, label, LANE_SOURCE[kind])),
                    e(label)))
                continue
            if got:
                table.append("<tr><td data-host='%d'>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
                    hi, e(h.name), e(label), len(got), _iso(got[0]), _iso(got[-1])))
            bins = defaultdict(list)
            for t in got:
                bins[min(int((t - start) * plot / float(end - start) // TL_BIN), plot // TL_BIN)].append(t)
            for b in sorted(bins):
                ts = bins[b]
                when = _iso(ts[0]) if len(ts) == 1 else "%s - %s" % (_iso(ts[0]), _iso(ts[-1]))
                tip = "%s\n%s: %d %s\n%s\nClick for the host panel" % (h.name, label, len(ts),
                                                                         "event" if len(ts) == 1 else "events", when)
                out.append(_shape(shape, min(left + (b + .5) * TL_BIN, left + plot), cy,
                                  "class='ev k-%s' data-mark='1' data-host='%d' data-tip='%s'" % (kind, hi, e(tip))))
    out.append("</svg>")
    legend = "".join("<span class='lg'><i class='k-%s'></i>%s</span>" % (k, e(label)) for k, label, _ in EVENT_KINDS)
    note = ("Window %s - %s (UTC), from the journal and kernel log windows and the events. One lane per kind; a mark "
            "groups %s of events, its tooltip gives the count; a lane says \"not read\" when its source is "
            "missing for the host. The most recent 500 events per host and kind are kept; failed migrations are drawn "
            "on the VM's current node." % (_iso(start), _iso(end), _span_text((end - start) * TL_BIN / float(plot))))
    twin = _twin_table([("host", ""), ("event kind", ""), ("events", "num"), ("first", ""), ("last", "")], table,
                       "timeline")
    return ("<div class='view'>%s<p class='note'>%s</p><div class='legend'>%s</div><figure class='tlfig'>%s</figure>"
            "<details class='twin'><summary>Event timeline as a table</summary>%s</details></div>"
            % (title, e(note), legend, "".join(out), twin))


def index_host_tip(index, hi) -> str:
    return host_tip(index.hosts[hi][2], index.by_host.get(hi, []))
