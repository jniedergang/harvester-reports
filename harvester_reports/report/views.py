"""Visual views of the report (0.12.0), generated as markup in Python so they are present without
JavaScript and in print: the cluster map (V1, SVG), capacity meters per host (V2), the rules x
hosts heatmap (V3), the visual summary (V4) and the host event timeline (V5, SVG). The script only
adds hover (data-tip), clicks (data-mark) and the measure switch. Each view has its table
equivalent. Every cluster-provided string is escaped here."""
import html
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
            themes[(index.rules.get(f.rule_id) or {}).get("scope", "") or "other"] += 1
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
    bars = "".join(
        "<a class='rb' href='#p-problems' data-theme='%s' data-tip='%s'><span class='rl'>%s</span>%s</a>"
        % (e(t), e("Theme %s\n%d finding%s\nClick to list them in Problems" % (t, n, "" if n == 1 else "s")), e(t),
           bar(n)) for t, n in shown)
    if rest:  # the tail folds into one line; every theme stays in the table and the Problems theme filter
        n = sum(x[1] for x in rest)
        bars += "<div class='rb' tabindex='0' data-tip='%s'><span class='rl'>%d other themes</span>%s</div>" % (
            e("\n".join(["%d other themes, %d findings" % (len(rest), n)] + ["%s: %d" % x for x in rest])), len(rest), bar(n))
    table = "<details class='twin'><summary>Findings by severity and theme as a table</summary><table class='compact'>" \
            "<thead><tr>%s%s</tr></thead><tbody>%s%s</tbody></table></details>" % (
                _th("Severity"), _th("Findings", typ="num"),
                "".join("<tr><td>%s</td><td>%d</td></tr>" % (s, sev[s]) for s in SEVS),
                "".join("<tr><td>theme %s</td><td>%d</td></tr>" % (e(t), n) for t, n in sorted(themes.items())))
    return ("<div class='vsum'><h4>Findings by severity</h4><div class='segbar' role='img' aria-label='%s'>%s</div>"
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
    out = ["<svg class='map' viewBox='0 0 %d %d' role='img' aria-label='Cluster map by %s: one bar per host, one segment "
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
               "Size: vCPU. Mark: host threads x the overcommit-config cpu ratio (%gx)." % _cpu_ratio(cluster))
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
    if not total:
        return None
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
            vm = index.vms[vi][2]
            col = vm.node if vm.running and vm.node in known else NO_HOST
            cells[f.rule_id][col].add(f.target)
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
            tds.append("<td class='h%d' data-mark='1' data-prule='%s' data-phost='%s' data-tip='%s'>%d</td>" % (
                step, e(rid), e(col if col != NO_HOST else "~"),
                e("%s on %s\n%d %s\nClick to list them in Problems" % (rid, col, n, "VM" if n == 1 else "VMs")
                  if col == NO_HOST or index.vm_ids.get((ci, next(iter(cells[rid][col])))) is not None
                  else "%s on %s\nhost finding\nClick to list it in Problems" % (rid, col)), n))
        rows.append("<tr><th scope='row' data-tip='%s'><a href='#rule-%s'>%s</a></th>%s</tr>"
                    % (e(rule_tip(rule)), e(rid), e(rid), "".join(tds)))
    return ("<div class='view'><h3>Rules x hosts</h3><p class='note'>VMs affected per rule and host (a host rule counts "
            "once); darker is more. Click a cell to list those findings in Problems.</p><div class='scroll fit'>"
            "<table class='heat'><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div></div>" % (head, "".join(rows)))


def index_host_tip(index, hi) -> str:
    return host_tip(index.hosts[hi][2], index.by_host.get(hi, []))
