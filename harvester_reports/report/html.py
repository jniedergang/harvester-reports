"""Self-contained HTML report: no external script, stylesheet, font or image.

Without scripts every section is shown stacked, in order (the page is a plain document); the
inline script adds tabs, sorting, filters, the cluster selector and the VM side panel. Every
guest- or cluster-provided string goes through e() (markup) or _json_for_html() (the data block
read by the script, which only builds nodes with textContent).
"""
import html
import json
import re
from collections import defaultdict

from harvester_reports.config import DEFAULTS
from harvester_reports.drivers import driver_family, is_vmdp, version_tuple
from harvester_reports.report.assets import CSS, JS, THEME_BOOT
from harvester_reports.report.help import KPI_HELP, SEVERITY_HELP, STATUS_HELP, column_help, host_tip, rule_tip, vm_tip
from harvester_reports.report.help import RUNNING_ONLY_HELP
from harvester_reports.guest_network import receive_buffers, transmit_buffers
from harvester_reports.report.views import (NO_HOST, capacity_meters, cluster_map, event_timeline, heatmap, visual_summary,
                                            vm_column)
from harvester_reports.report.tabular import (VM_COLUMNS, driver_rows, guest_nic_rows, host_row, iscsi_summary,
                                              ksm_saved_mib, ksm_state, load_per_thread, mtu_summary, vm_row,
                                              vm_state)
from harvester_reports.report.tabular import metadata_columns, metadata_label, metadata_value
from harvester_reports.rules.host_rules import disk_roles
from harvester_reports.sources.live import NAMESPACED, RESOURCES
from harvester_reports.sources.nodes import TAINT_FLAGS

ORDER = {"critical": 0, "warning": 1, "info": 2}
SEVERITIES = ("critical", "warning", "info")
CODE_RE = re.compile(r"`([^`]+)`")
TABS = (("problems", "Problems"), ("summary", "Summary"), ("upgrade", "Upgrade"), ("findings", "Findings"), ("vms", "Virtual machines"), ("hosts", "Hosts"),
        ("drivers", "Guest drivers"), ("cluster", "Cluster"), ("collection", "Collection"))
# VM table: column key -> (header, sort type); text is the default type
VM_HEADERS = {
    "namespace": ("namespace", ""), "name": ("name", ""), "os_family": ("OS family", ""), "os_name": ("OS", ""),
    "running": ("running", ""), "node": ("node", ""), "vcpu": ("vCPU", "num"), "memory_gib": ("memory GiB", "num"),
    "cpu_model": ("CPU model", ""), "dedicated_cpu": ("dedicated CPU", ""), "hyperv_count": ("Hyper-V", "num"),
    "timers": ("timers", ""), "nic_models": ("NICs", ""), "multiqueue": ("multiqueue", ""),
    "disk_buses": ("disk buses", ""), "cpu_limit": ("CPU limit", "num"), "cpu_request": ("CPU request", "num"),
    "qos_class": ("QoS", ""), "machine_type": ("machine", ""), "firmware": ("firmware", ""),
    "agent_connected": ("agent", ""), "drivers": ("drivers", ""), "vmware_origin": ("VMware origin", ""),
    "is_dc": ("DC", ""),
}
# kinds read by the tool (live mode), with the resource name used in RBAC and kubectl (the live
# reader's own table, so that a kind added there is listed here too)
KINDS = tuple(RESOURCES.items())
LONG_COLUMNS = ("os_name", "cpu_model", "drivers")  # cut with an ellipsis, full text in the title
DRIVER_ERRORS = ("exec_forbidden", "guest_drivers_failed")
SIGNATURE_ORDER = {"whql": 0, "attestation": 1, "unsigned": 3}
SIGNATURE_LEGEND = (
    "<p class='legend'><b>Signature</b> of the driver package catalog, read in the guest by "
    "<code>scripts/collect-guest-drivers.ps1</code>: <code>whql</code> Microsoft WHQL (the official SUSE VMDP "
    "package); <code>attestation</code> Microsoft attestation signing, not WHQL tested (VMDP Community ISO, Server "
    "2019 and later); <code>vendor:&lt;name&gt;</code> signed by the vendor only (VMDP Community ISO for Server 2016: "
    "refused with Secure Boot); <code>unsigned</code> no valid signature; blank: unknown (guest agent data or a CSV "
    "without the column). See rule <a href='#rule-DRIVER-NOT-WHQL'>DRIVER-NOT-WHQL</a>.</p>")
LABELS_OF_INTEREST = ("topology.kubernetes.io/zone", "topology.kubernetes.io/region", "host-model-cpu.node.kubevirt.io/",
                      "node-role.kubernetes.io/", "harvesterhci.io/managed")


def e(x) -> str:
    return html.escape(str(x))


def md_code(text) -> str:
    """Escape text, then turn `backtick pairs` into <code>...</code>; lone backticks stay as-is."""
    return CODE_RE.sub(lambda m: "<code>%s</code>" % m.group(1), e(text))


def reference_link(u) -> str:
    """A reference is a clickable link only for http(s); anything else is plain escaped text
    (a rule reference can come from a deserialised report, never trust its scheme)."""
    text = str(u)
    if text.startswith("http://") or text.startswith("https://"):
        return "<a href='%s'>%s</a>" % (e(text), e(text))
    return e(text)


def vm_cell(v) -> str:
    """Render a VM table cell: booleans as yes/no, everything else escaped as usual."""
    if isinstance(v, bool):
        return "yes" if v else "no"
    return e(v)


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def _json_for_html(obj) -> str:
    """JSON safe inside a <script> element: no raw <, >, & or single quote, so no markup can appear."""
    text = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    for ch, rep in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"), ("'", "\\u0027"),
                    ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(ch, rep)
    return text


def _th(label, typ="", table="", cls="") -> str:
    """A column header with its help (help.py) in data-tip, shown by the report's tooltip."""
    tip = column_help(label, table)
    return "<th%s%s%s>%s</th>" % (" data-type='%s'" % typ if typ else "", " class='%s'" % cls if cls else "",
                                  " data-tip='%s'" % e(tip) if tip else "", e(label))


def _table(head, rows, cls="", tid="", ctx="") -> str:
    """head: [(label, sort type)]; rows: already-rendered <tr> strings; ctx: the table name for the
    column help of labels that mean something else in that table."""
    return "<div class='scroll%s'><table%s%s><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>" % (
        " fit" if "compact" in cls else "", " id='%s'" % tid if tid else "", " class='%s'" % cls if cls else "",
        "".join(_th(h, t, ctx or tid) for h, t in head), "".join(rows))


class _Index:
    """Lookups shared by the sections: VM index, findings per VM and per rule, counts."""

    def __init__(self, result):
        self.result = result
        self.multi = len(result.clusters) > 1
        self.vms = []  # (cluster index, cluster, vm)
        self.vm_ids = {}  # (cluster index, "ns/name") -> vm index
        for ci, c in enumerate(result.clusters):
            for vm in c.vms:
                self.vm_ids[(ci, "%s/%s" % (vm.namespace, vm.name))] = len(self.vms)
                self.vms.append((ci, c, vm))
        self.by_vm = defaultdict(list)  # vm index -> [finding]
        self.by_rule = defaultdict(list)  # rule id -> [(cluster index, finding)]
        for ci, c in enumerate(result.clusters):
            for f in c.findings:
                self.by_rule[f.rule_id].append((ci, f))
                vi = self.vm_ids.get((ci, f.target))
                if vi is not None:
                    self.by_vm[vi].append(f)
        self.rules = {r["id"]: r for r in result.rules}
        self.meta = metadata_columns(result)  # 0.14.0: chosen VM annotation and label columns
        # 0.8.0: hosts, and the findings whose target is a host of the same cluster
        self.hosts = []  # (cluster index, cluster, host)
        self.host_ids = {}  # (cluster index, host name) -> host index
        for ci, c in enumerate(result.clusters):
            for h in c.cluster.hosts:
                self.host_ids[(ci, h.name)] = len(self.hosts)
                self.hosts.append((ci, c, h))
        self.by_host = defaultdict(list)
        for ci, c in enumerate(result.clusters):
            for f in c.findings:
                hi = self.host_ids.get((ci, f.target))
                if hi is not None:
                    self.by_host[hi].append(f)

    def counts(self, rule_id, ci=None):
        """(finding, pass, na, affected VMs) for one cluster, or all when ci is None."""
        f = p = n = 0
        for i, c in enumerate(self.result.clusters):
            if ci is None or ci == i:
                rc = c.counts.get(rule_id, {})
                f, p, n = f + rc.get("finding", 0), p + rc.get("pass", 0), n + rc.get("na", 0)
        affected = len({(i, x.target) for i, x in self.by_rule.get(rule_id, [])
                        if (ci is None or ci == i) and (i, x.target) in self.vm_ids})
        return f, p, n, affected


def _scope_attr(ci):
    return "*" if ci is None else str(ci)


def _clusters(index, ci):
    return [(i, c) for i, c in enumerate(index.result.clusters) if ci is None or ci == i]


# --- Summary ---------------------------------------------------------------------------------

def _kpis(index, ci) -> str:
    vms = [vm for i, c in _clusters(index, ci) for vm in c.vms]
    sev = defaultdict(int)
    for _, c in _clusters(index, ci):
        for f in c.findings:
            sev[f.severity] += 1
    na = sum(index.counts(r["id"], ci)[2] for r in index.result.rules)
    items = [(len(vms), "VMs", ""), (sum(1 for v in vms if v.os_family == "windows"), "Windows VMs", ""),
             (sum(1 for v in vms if v.running), "running", "")]
    hosts = [hi for hi, (i, _, _) in enumerate(index.hosts) if ci is None or ci == i]
    if hosts:
        items.append((len(hosts), "hosts", ""))
        items.append((sum(1 for hi in hosts if index.by_host.get(hi)), "hosts with findings", ""))
    items += [(sev[s], s, s) for s in SEVERITIES]
    items.append((na, "checks not evaluable", "na"))

    def tile(n, label, cls):
        if cls in SEVERITIES:  # a link to the Problems tab, pre-filtered on this severity by the script
            return ("<a class='kpi k-%s' href='#p-problems' data-sev='%s' data-tip='%s'><b>%d</b><i></i>%s</a>"
                    % (cls, cls, e(KPI_HELP.get(label, "")), n, e(label)))
        return "<div class='kpi%s' tabindex='0' data-tip='%s'><b>%d</b>%s%s</div>" % (
            " k-" + cls if cls else "", e(KPI_HELP.get(label, label)), n, "<i></i>" if cls else "", e(label))
    return "<div class='kpis'>%s</div>" % "".join(tile(*item) for item in items)


def _collection_badge(index, ci) -> str:
    errors = sum(len(c.errors) for _, c in _clusters(index, ci))
    if not errors:
        return "<p class='badge ok' data-tip='Every kind was read without a partial error'>Collection complete</p>"
    return ("<p class='badge partial'><a href='#p-collection'>Partial collection: %s not collected</a></p>"
            % _plural(errors, "item"))


def _top_rules(index, ci) -> str:
    ranked = []
    for r in index.result.rules:
        affected = index.counts(r["id"], ci)[3]
        if affected:
            ranked.append((-affected, ORDER.get(r["severity"], 9), r["id"], r))
    if not ranked:
        return "<p class='note'>No rule found an affected VM.</p>"
    return "<h3>Top rules by affected VMs</h3><ol class='top'>%s</ol>" % "".join(
        "<li><span class='%s'>%s</span> <a href='#rule-%s' data-tip='%s'>%s</a> %s <span class='n'>%s</span></li>"
        % (e(r["severity"]), e(r["severity"].upper()), e(r["id"]), e(rule_tip(r)), e(r["id"]), e(r["title"]),
           _plural(-a, "VM"))
        for a, _, _, r in sorted(ranked)[:5])


def _cluster_meta(c) -> str:
    return ("<p class='meta'>Source %s, Harvester %s, captured %s</p>"
            % (e(c.source), e(c.harvester_version or "unknown"), e(c.cluster.collected_at or "unknown")))


def _summary(index) -> str:
    r = index.result
    out = ["<div class='scope' data-scope='*'>"]
    if index.multi:
        out.append("<h3>All clusters</h3>")
    else:
        out.append(_cluster_meta(r.clusters[0]))
    out.append(_kpis(index, None))
    out.append(_collection_badge(index, None))
    out.append(visual_summary(index, None))
    if index.multi:
        rows = []
        for ci, c in enumerate(r.clusters):
            sev = defaultdict(int)
            for f in c.findings:
                sev[f.severity] += 1
            rows.append("<tr data-c='%d'><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td>"
                        "<td>%s</td></tr>" % (ci, e(c.name), e(c.source), e(c.harvester_version or "unknown"),
                                              len(c.vms), sev["critical"], sev["warning"], sev["info"],
                                              "complete" if not c.errors else "partial (%d)" % len(c.errors)))
        out.append(_table([("cluster", ""), ("source", ""), ("Harvester", "ver"), ("VMs", "num"), ("critical", "num"),
                           ("warning", "num"), ("info", "num"), ("collection", "")], rows, cls="compact", ctx="clusters"))
    out.append(_top_rules(index, None))
    tables = sorted({known_issues_text(c.cluster.known_issues) for c in r.clusters if c.cluster.known_issues})
    out.append("<p class='note'>Generated %s by harvester-reports %s.%s</p></div>" % (
        e(r.generated_at), e(r.tool_version),
        " Known issues table: %s" % "; ".join(tables) if tables else ""))
    if index.multi:
        for ci, c in enumerate(r.clusters):
            out.append("<section class='cluster' data-scope='%d' data-only='1'><h3>Cluster %s</h3>%s%s%s%s%s</section>"
                       % (ci, e(c.name), _cluster_meta(c), _kpis(index, ci), _collection_badge(index, ci),
                          visual_summary(index, ci), _top_rules(index, ci)))
    maps = [(ci, cluster_map(index, ci)) for ci in range(len(r.clusters))]
    if any(m for _, m in maps):
        out.append("<h3>Cluster map</h3><p class='note'>One bar per host, one segment per running VM sized by its memory "
                   "(or vCPU), coloured by its worst finding; the dashed mark is the host capacity. Hover a segment for "
                   "the VM, click it for its panel.</p>")
        out.extend("<div class='scope' data-scope='%d'>%s%s</div>" % (
            ci, "<h4>Cluster %s</h4>" % e(r.clusters[ci].name) if index.multi else "", m) for ci, m in maps if m)
    return "".join(out)


# --- Upgrade (0.13.0) ------------------------------------------------------------------------

UPGRADE_STATES = {  # state -> (label, tooltip)
    "blocker": ("blocker", "A critical finding: fix it before the upgrade, a node drain would stall or a VM go down"),
    "check": ("to check", "A warning or info finding: review it before the upgrade"),
    "ok": ("OK", "Checked and compliant on every target"),
    "partial": ("partly evaluated", "Compliant where it could be checked, but part of it could not be evaluated "
                "(data not collected): not a pass, check that part by hand"),
    "na": ("not evaluable", "The data this check needs was not collected: not a pass, check it by hand"),
}


def _upgrade_state(index, ci, rid):
    """(state, findings, pass, not evaluable) of one blocker rule on one cluster."""
    f, p, n, _ = index.counts(rid, ci)
    if f:
        worst = min((ORDER.get(x.severity, 9) for i, x in index.by_rule.get(rid, []) if i == ci), default=9)
        return ("blocker" if worst == 0 else "check"), f, p, n
    # a pass only counts as OK when nothing of the rule was left unevaluated
    return ("na" if not p else "partial" if n else "ok"), f, p, n


def _upgrade_header(c) -> str:
    out = ["<p class='meta'>Current Harvester version: <b>%s</b>." % e(c.cluster.version or c.harvester_version
                                                                         or "unknown")]
    up = c.cluster.upgrade
    if up is None:
        out.append(" Upgrade history not read (upgrades.harvesterhci.io not collected).")
    elif not up.get("latest"):
        out.append(" No Harvester upgrade recorded.")
    else:
        u = up["latest"]
        nodes = ", ".join("%s %d" % (e(k), v) for k, v in (u.get("nodes") or {}).items())
        out.append(" %s upgrade <code>%s</code> to <b>%s</b>%s: state %s%s." % (
            "An" if u.get("in_progress") else "Last", e(u.get("name")), e(u.get("version") or "unknown"),
            " from %s" % e(u["previous_version"]) if u.get("previous_version") else "",
            e(u.get("state") or "unknown"), " (in progress)" if u.get("in_progress") else ""))
        if nodes:
            out.append(" Nodes: %s." % nodes)
    out.append("</p>")
    return "".join(out)


def _upgrade_block(index, ci, c, blockers) -> str:
    rows, states = [], defaultdict(int)
    for r in blockers:
        state, f, p, n = _upgrade_state(index, ci, r["id"])
        states[state] += 1
        label, tip = UPGRADE_STATES[state]
        problems = (" <a href='#p-problems' data-prule='%s' data-tip='List its findings in Problems'>problems</a>"
                    % e(r["id"]) if f else "")
        rows.append("<tr data-c='%d' data-urule='%s'><td><span class='ust %s' tabindex='0' data-tip='%s'>%s</span></td>"
                    "<td><a href='#rule-%s' data-tip='%s'><code>%s</code></a>%s</td><td>%s</td><td>%d</td><td>%d</td>"
                    "<td>%d</td></tr>" % (ci, e(r["id"]), state, e(tip), e(label), e(r["id"]), e(rule_tip(r)),
                                          e(r["id"]), problems, e(r["title"]), f, p, n))
    if states["blocker"]:
        verdict = ("nogo", "No-go: %s to fix before the upgrade" % _plural(states["blocker"], "blocker"))
    elif states["check"]:
        verdict = ("check", "Check first: %s to review before the upgrade" % _plural(states["check"], "item"))
    elif states["na"] or states["partial"]:
        parts = (["%s not evaluable" % _plural(states["na"], "check")] if states["na"] else []) + \
            (["%s partly evaluated" % _plural(states["partial"], "check")] if states["partial"] else [])
        verdict = ("undecided", "Not decided: %s, check by hand" % ", ".join(parts))
    else:
        verdict = ("go", "Go: every upgrade check passed")
    return "%s<p class='badge %s'>%s</p>%s" % (
        _upgrade_header(c), verdict[0], e(verdict[1]),
        _table([("State", ""), ("Rule", ""), ("Title", ""), ("Findings", "num"), ("Pass", "num"),
                ("Not evaluable", "num")], rows, ctx="upgrade"))


def _upgrade_section(index) -> str:
    blockers = [r for r in index.result.rules if r.get("upgrade_blocker")]
    out = ["<h2>Upgrade</h2><p class='note'>Go / no-go before a Harvester upgrade: the checks whose failure stalls a "
           "node drain or takes a VM down during the upgrade (rules and known issues flagged as upgrade blockers). "
           "A check that is not evaluable is not a pass, and neither is one only partly evaluated.</p>"]
    for ci, c in enumerate(index.result.clusters):
        out.append("<div class='scope' data-scope='%d'>%s%s</div>" % (
            ci, "<h3 class='cname'>Cluster %s</h3>" % e(c.name) if index.multi else "",
            _upgrade_block(index, ci, c, blockers)))
    return "".join(out)


# --- Problems --------------------------------------------------------------------------------

def problem_sort_key(f):
    """The default order of the Problems tab and of findings.csv: severity, rule id, target."""
    return (ORDER.get(f.severity, 9), f.rule_id, f.target)


def _target_kind(index, ci, target):
    if (ci, target) in index.vm_ids:
        return "VM"
    if (ci, target) in index.host_ids:
        return "host"
    return "fleet" if target == "fleet" or target.startswith("fleet/") else "cluster"


def _problem_node(index, vi, hi, target) -> str:
    """The heatmap column of a finding: the node of a running VM, "~" for a VM without one, the
    host itself, "*" for a cluster or fleet line (never matched by a heatmap cell)."""
    if vi is not None:
        col = vm_column(index, vi)
        return "~" if col == NO_HOST else col
    return target if hi is not None else "*"


def _target_vm_state(index, vi) -> str:
    """0.14.0: the VM state of a finding's target (vm index or None), "" for a target that is not a VM."""
    return vm_state(index.vms[vi][2] if vi is not None else None)


def _metadata_cells(index, vi) -> str:
    """0.14.0: the chosen VM annotation and label cells of a finding's target (empty when not a VM)."""
    vm = index.vms[vi][2] if vi is not None else None
    return "".join(_long_cell(metadata_value(vm, k)) for k in index.meta)


def _long_cell(value) -> str:
    return "<td class='long' title='%s'>%s</td>" % (e(value), e(value)) if value else "<td></td>"


def _problems(index) -> str:
    r = index.result
    items = sorted(((ci, f) for ci, c in enumerate(r.clusters) for f in c.findings),
                   key=lambda x: (problem_sort_key(x[1]), x[0]))
    out = ["<h2>Problems</h2>"]
    if not items:
        out.append("<p class='note'>No finding: every evaluated check passed. Checks that could not be evaluated "
                   "are listed in the <a href='#p-findings'>Findings</a> tab.</p>")
        return "".join(out)
    out.append("<p class='note'>Every finding, most severe first. The fix of a rule is in the "
               "<a href='#p-findings'>Findings</a> tab (and opens with the row).</p>")
    head = ([("cluster", "")] if index.multi else []) + [
        ("Severity", "sev"), ("Rule", ""), ("Scope", ""), ("Kind", ""), ("Target", ""), ("VM state", "")] + [
        (metadata_label(k), "") for k in index.meta] + [("Detail", ""), ("Restart", "")]
    rows = []
    for ci, f in items:
        rule = index.rules.get(f.rule_id) or {}
        vi = index.vm_ids.get((ci, f.target))
        hi = index.host_ids.get((ci, f.target)) if vi is None else None
        attr = " data-vm='%d'" % vi if vi is not None else (" data-host='%d'" % hi if hi is not None else "")
        state = _target_vm_state(index, vi)
        rows.append("<tr data-c='%d' data-fsev='%s' data-rule='%s' data-kind='%s' data-scope-v='%s' data-node='%s' data-vmstate='%s'>%s<td><span class='%s'>"
                    "%s</span></td><td><a href='#rule-%s' data-tip='%s'><code>%s</code></a> %s</td><td>%s</td><td>%s</td><td%s>%s</td>"
                    "<td>%s</td>%s<td class='det'>%s</td><td>%s</td></tr>" % (
                        ci, e(f.severity), e(f.rule_id), _target_kind(index, ci, f.target), e(rule.get("scope", "")),
                        e(_problem_node(index, vi, hi, f.target)), e(state),
                        "<td>%s</td>" % e(r.clusters[ci].name) if index.multi else "", e(f.severity),
                        e(f.severity.upper()), e(f.rule_id), e(rule_tip(rule or {"id": f.rule_id})), e(f.rule_id),
                        e(rule.get("title", "")),
                        e(rule.get("scope", "")), _target_kind(index, ci, f.target), attr, e(f.target), e(state),
                        _metadata_cells(index, vi), e(f.detail), "yes" if rule.get("restart") else "no"))
    out.append(_table(head, rows, tid="problems"))
    return "".join(out)


# --- Findings --------------------------------------------------------------------------------

def _findings(index) -> str:
    r = index.result
    n_clusters = len(r.clusters)

    def bucket(rule):
        f, p, _, _ = index.counts(rule["id"])
        return 0 if f else (1 if p else 2)  # 2: only "na", nothing was evaluable

    head = [("Rule", ""), ("Title", ""), ("Severity", "sev"), ("Scope", ""), ("Affected VMs", "num"),
            ("Findings", "num"), ("Pass", "num"), ("Not evaluable", "num")]
    heats = [(ci, c, heatmap(index, ci)) for ci, c in enumerate(r.clusters)]
    first = next((ci for ci, _, heat in heats if heat), None)
    out = ["<h2>Findings by rule</h2>"]
    if first is not None:
        out.append("<p class='note'>Where the findings are: the <a class='heatlink' href='#hm-%d'>rules x hosts heatmap</a> "
                   "below the table.</p>" % first)
    out.append("<div class='scroll'><table id='rules' class='rules'><thead><tr>%s</tr></thead>"
               % "".join(_th(h, t, "rules") for h, t in head))
    for rule in sorted(r.rules, key=lambda x: (ORDER.get(x["severity"], 9), bucket(x), x["id"])):
        rid, sev, items = rule["id"], rule["severity"], index.by_rule.get(rule["id"], [])
        f, p, n, a = index.counts(rid)
        per_cluster = ";".join("%d,%d,%d,%d" % index.counts(rid, ci) for ci in range(n_clusters))
        out.append("<tbody class='rule' id='rule-%s' data-sev='%s' data-scope-v='%s' data-counts='%s'>"
                   "<tr class='main'><td data-tip='%s'><code>%s</code></td><td>%s</td><td><span class='%s'>%s</span></td><td>%s</td>"
                   "<td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>"
                   % (e(rid), e(sev), e(rule.get("scope", "")), per_cluster, e(rule_tip(rule)), e(rid), e(rule["title"]), e(sev),
                      e(sev.upper()), e(rule.get("scope", "")), a, f, p, n))
        out.append("<tr class='more'><td colspan='8'><details%s><summary>Why, fix and affected targets</summary>"
                   % (" open" if items and sev == "critical" else ""))
        out.append("<p><b>Why.</b> %s</p><p class='fx'><b>Fix.</b> %s</p><p><b>Restart needed.</b> %s</p>"
                   % (md_code(rule.get("rationale", "")), md_code(rule.get("fix", "")),
                      "yes" if rule.get("restart") else "no"))
        if rule.get("references"):
            out.append("<p><b>References.</b> %s</p>" % ", ".join(reference_link(u) for u in rule["references"]))
        if items:
            head_cells = _th("Cluster") if index.multi else ""
            rows = []
            for ci, x in items:
                vi = index.vm_ids.get((ci, x.target))
                hi = index.host_ids.get((ci, x.target)) if vi is None else None
                attr = " data-vm='%d'" % vi if vi is not None else (" data-host='%d'" % hi if hi is not None else "")
                rows.append("<tr data-c='%d' data-fsev='%s'>%s<td%s>%s</td><td>%s</td>%s<td>%s</td></tr>" % (
                    ci, e(x.severity), "<td>%s</td>" % e(r.clusters[ci].name) if index.multi else "", attr,
                    e(x.target), e(_target_vm_state(index, vi)), _metadata_cells(index, vi), e(x.detail)))
            out.append("<table class='targets'><thead><tr>%s%s%s%s%s</tr></thead><tbody>%s</tbody></table>"
                       % (head_cells, _th("Target"), _th("VM state"), "".join(_th(metadata_label(k)) for k in index.meta),
                          _th("Detail"), "".join(rows)))
        out.append("</details></td></tr></tbody>")
    out.append("</table></div>")
    for ci, c, heat in heats:
        if heat:
            out.append("<div class='scope' data-scope='%d'>%s%s</div>" % (
                ci, "<h4>Cluster %s</h4>" % e(c.name) if index.multi else "", heat))
    return "".join(out)


# --- Virtual machines ------------------------------------------------------------------------

def _vm_table(index) -> str:
    head = _th("cluster") if index.multi else ""
    for k in VM_COLUMNS:
        label, typ = VM_HEADERS.get(k, (k, ""))
        head += _th(label, typ, "vms", "vmname" if k == "name" else "")
    head += "".join(_th(metadata_label(k), "", "vms") for k in index.meta)
    head += "".join(_th(s[:4], "num", "vms") for s in SEVERITIES)
    out = ["<h2>Virtual machines</h2><div class='scroll'><table id='vms'><thead><tr>%s</tr></thead><tbody>" % head]
    for vi, (ci, c, vm) in enumerate(index.vms):
        row = vm_row(vm)
        sev = defaultdict(int)
        for f in index.by_vm.get(vi, []):
            sev[f.severity] += 1
        out.append("<tr data-c='%d' data-vm='%d'>%s%s%s%s</tr>" % (
            ci, vi, "<td>%s</td>" % e(c.name) if index.multi else "",
            "".join("<td class='long' title='%s'>%s</td>" % (vm_cell(row[k]), vm_cell(row[k])) if k in LONG_COLUMNS
                    else "<td>%s</td>" % vm_cell(row[k]) for k in VM_COLUMNS),
            _metadata_cells(index, vi),
            "".join("<td>%s</td>" % (sev[s] or "") for s in SEVERITIES)))
    out.append("</tbody></table></div>")
    return "".join(out)


# --- Hosts -----------------------------------------------------------------------------------

HOST_TABLE = (("name", "host", ""), ("roles", "roles", ""), ("cpu_model", "CPU", ""), ("threads", "threads", "num"),
              ("memory_gib", "memory GiB", "num"), ("vms_running", "VMs", "num"), ("vcpu_ratio", "vCPU ratio", "num"),
              ("memory_ratio", "memory ratio", "num"), ("load_per_thread", "load 15 min / threads", "num"),
              ("kernel", "kernel", "ver"), ("mtu", "MTU", ""),
              ("iscsi_sessions", "iSCSI sessions", "num"), ("ksm", "KSM", ""), ("ksm_saved_mib", "KSM saved MiB", "num"))
SOURCE_LABELS = (("api", "Kubernetes API"), ("bundle", "support bundle"), ("prometheus", "Prometheus"))


def _hosts_section(index) -> str:
    out = ["<h2>Hosts</h2>"]
    if not index.hosts:
        out.append("<p class='note'>No host data in this report (written before 0.8.0, or no node read).</p>")
        return "".join(out)
    sources = defaultdict(int)
    for _, _, h in index.hosts:
        for key, _ in SOURCE_LABELS:
            if (h.sources.get(key) or {}).get("status") in ("ok", "partial"):
                sources[key] += 1
    out.append("<p class='note'>%s. Host checks read the Kubernetes API, the host files of a support bundle "
               "(<code>--bundle</code>, alone or with <code>--kubeconfig</code>) and node-exporter "
               "(<code>--prometheus</code>); per-host sources are in the <a href='#p-collection'>Collection</a> tab. "
               "Capacity after the loss of a node: <a href='#rule-CLUSTER-N1-HEADROOM'>CLUSTER-N1-HEADROOM</a>.</p>"
               % "; ".join("%s for %d of %s" % (label, sources[key], _plural(len(index.hosts), "host"))
                           for key, label in SOURCE_LABELS))
    for ci, c in enumerate(index.result.clusters):
        meters = capacity_meters(index, ci) + event_timeline(index, ci)
        if meters:
            out.append("<div class='scope' data-scope='%d'>%s%s</div>" % (
                ci, "<h4>Cluster %s</h4>" % e(c.name) if index.multi else "", meters))
    head = _th("cluster") if index.multi else ""
    for key, label, typ in HOST_TABLE:
        head += _th(label, typ, "hosts", "hostname" if key == "name" else "")
    head += "".join(_th(x[:4], "num", "hosts") for x in SEVERITIES)
    out.append("<div class='scroll'><table id='hosts'><thead><tr>%s</tr></thead><tbody>" % head)
    for hi, (ci, c, h) in enumerate(index.hosts):
        row = host_row(h)
        sev = defaultdict(int)
        for f in index.by_host.get(hi, []):
            sev[f.severity] += 1
        out.append("<tr data-c='%d' data-host='%d'>%s%s%s</tr>" % (
            ci, hi, "<td>%s</td>" % e(c.name) if index.multi else "",
            "".join("<td class='long' title='%s'>%s</td>" % (e(row[k]), e(row[k])) if k == "cpu_model"
                    else "<td>%s</td>" % e(row[k]) for k, _, _ in HOST_TABLE),
            "".join("<td>%s</td>" % (sev[x] or "") for x in SEVERITIES)))
    out.append("</tbody></table></div>")
    return "".join(out)


def _fmt(value) -> str:
    if value is None or value == "" or value == [] or value == {}:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return "%g" % round(value, 3)
    if isinstance(value, dict):
        return ", ".join("%s %s" % (k, _fmt(v)) for k, v in sorted(value.items()))
    if isinstance(value, list):
        return ", ".join(_fmt(v) for v in value)
    return str(value)


def _multipath_text(mp) -> str:
    if mp is None:
        return "no /etc/multipath.conf"
    keys = ("path_selector", "path_grouping_policy", "prio", "failback", "no_path_retry", "features",
            "fast_io_fail_tmo", "dev_loss_tmo")
    lines = ["defaults: %s" % _fmt(mp.get("defaults") or {}) or "defaults: none"]
    for d in mp.get("devices") or []:
        lines.append("%s %s: %s" % (d.get("vendor", "?"), d.get("product", "?"),
                                    ", ".join("%s %s" % (k, d[k]) for k in keys if k in d)))
    return "\n".join(lines)


def _smart_text(h) -> str:
    if h.smart_disks is None:
        return ""
    lines = []
    for d in h.smart_disks:
        extra = ", ".join("%s %s" % (label, d[key]) for key, label in (
            ("wear_pct", "wear %"), ("reallocated", "reallocated"), ("pending", "pending"), ("uncorrectable", "uncorrectable"),
            ("media_errors", "media errors"), ("temperature_c", "C"), ("power_on_hours", "hours")) if d.get(key) is not None)
        lines.append("%s: %s, serial %s, %s%s" % (d.get("device"), d.get("model") or "?", d.get("serial") or "?",
                                                  d.get("health") or "health unknown", ", " + extra if extra else ""))
    if h.smart_unreadable:
        lines.append("%d disk(s) not readable by smartctl in the supportconfig" % h.smart_unreadable)
    if h.smart_san:
        lines.append("%d SAN LUN(s) left out" % h.smart_san)
    if h.smart_logical:
        lines.append("%d RAID logical volume(s) left out (their physical disks are not visible)" % h.smart_logical)
    return "\n".join(lines) or "no smartctl output"


def _storage_events_text(ev) -> str:
    if ev is None:
        return ""
    kinds = ev.get("kinds") or {}
    lines = ["%s: %d (%s to %s)" % (k, v.get("count", 0), (v.get("first") or "")[:16], (v.get("last") or "")[:16])
             for k, v in sorted(kinds.items())]
    window = ev.get("window") or ["", ""]
    lines.append("journal %s to %s" % ((window[0] or "?")[:19], (window[1] or "?")[:19]))
    return "\n".join(lines)


def _stuck_text(p) -> str:
    if p is None:
        return ""
    if not p.get("d") and not p.get("z"):
        return "none"
    return "\n".join(x for x in ("D: %d %s" % (p["d"], ", ".join(p.get("d_cmds") or [])) if p.get("d") else "",
                                 "Z: %d %s" % (p["z"], ", ".join(p.get("z_cmds") or [])) if p.get("z") else "") if x)


def _pct(x) -> str:
    return "%g%%" % round(x or 0, 2)


def _load_text(h) -> str:
    if not h.load_avg:
        return ""
    per = load_per_thread(h)
    return "%s (1, 5, 15 min)%s%s" % (", ".join("%g" % x for x in h.load_avg), " at %s" % h.load_at if h.load_at else "",
                                      "; %s per thread over 15 min" % per if per != "" else "")


def _cpu_snapshot_text(snap) -> str:
    if not snap:
        return ""
    a = snap.get("all") or {}
    lines = ["%s s at %s (%s sample(s), %s CPUs)" % (snap.get("seconds"), snap.get("at") or "?", snap.get("samples"),
                                                    snap.get("cpus")),
             "all CPUs: " + ", ".join("%s %s" % (k, _pct(a.get(k))) for k in ("usr", "sys", "guest", "iowait", "steal",
                                                                               "soft", "idle") if k in a)]
    busiest = [(label, snap.get(key)) for key, label in (("max_soft", "soft"), ("max_irq", "irq")) if snap.get(key)]
    if busiest:
        lines.append("busiest CPU: " + ", ".join("%s %s (CPU %s)" % (label, _pct(v.get("pct")), v.get("cpu"))
                                                 for label, v in busiest))
    return "\n".join(lines)


def _disk_io_text(h, limit=16) -> str:
    io = h.disk_io_snapshot
    if not io:
        return ""
    if io.get("since_boot_only"):
        return "only the averages since boot (a single iostat report)"
    roles = disk_roles(h)
    devices = io.get("devices") or []
    lines = ["%s s, %s device(s), %d with activity" % (io.get("seconds"), io.get("device_count"), len(devices))]
    for d in devices[:limit]:
        lines.append("%s%s: %g r/s, %g w/s, await r %g / w %g ms, queue %g, util %s" % (
            d["device"], " (%s)" % roles[d["device"]] if d["device"] in roles else "", d.get("r_s") or 0,
            d.get("w_s") or 0, d.get("r_await") or 0, d.get("w_await") or 0, d.get("aqu_sz") or 0, _pct(d.get("util"))))
    if len(devices) > limit:
        lines.append("... %d more" % (len(devices) - limit))
    return "\n".join(lines)


TAINT_MEANINGS = dict(TAINT_FLAGS.values())


def _taint_text(h) -> str:
    if h.kernel_tainted is None:
        return ""
    if not h.kernel_tainted:
        return "0 (not tainted)"
    return "%d: %s" % (h.kernel_tainted, ", ".join("%s (%s)" % (f, TAINT_MEANINGS[f]) if f in TAINT_MEANINGS else f
                                                  for f in h.kernel_taint_flags or []))


def _modules_text(h) -> str:
    if h.third_party_modules is None:
        return ""
    if not h.third_party_modules:
        return "none (%s loaded module(s) checked)" % h.modules_checked
    return "\n".join("%s %s: %s, %s" % (m["name"], m.get("version") or "", "out of tree" if m.get("intree") != "Y"
                                        else "in tree", "signed by %s" % m["signer"] if m.get("signer") else "unsigned")
                     for m in h.third_party_modules)


def _differing_text(h) -> str:
    if h.packages_differing is None:
        return ""
    if not h.packages_differing:
        return "none"
    more = (h.packages_differing_count or 0) - len(h.packages_differing)
    return "\n".join(["%s %s (other nodes: %s)" % (d["name"], d["version"], d["others"]) for d in h.packages_differing]
                     + (["... %d more" % more] if more > 0 else []))


def _ksm_text(h) -> str:
    if h.ksm_run is None:
        return ""
    saved = ksm_saved_mib(h)
    return "%s, mode %s%s" % (ksm_state(h), h.ksm_mode or "unset", "" if saved is None else
                              "\n%d MiB saved (pages: sharing %s, shared %s, unshared %s; full scans %s)" % (
                                  saved, h.ksm_sharing, _fmt(h.ksm_shared), _fmt(h.ksm_unshared), _fmt(h.ksm_full_scans)))


def _host_topics(h):
    """[(topic, [(label, text, field)])]: what the host side panel shows, with the field whose
    source and capture time is printed next to the value."""
    vr = host_row(h)
    events = "\n".join("%s: %s (%s to %s)" % (k, v.get("count"), (v.get("first") or "")[:10], (v.get("last") or "")[:10])
                        for k, v in sorted((h.kernel_events or {}).items()))
    topics = [
        ("Overview", [("Roles", " ".join(h.roles) or "none", "roles"), ("Ready", _fmt(h.ready), "ready"),
                      ("Schedulable", _fmt(h.schedulable), "schedulable"),
                      ("Running VMs", _fmt(h.vms_running), "vms_running"),
                      ("vCPU of running VMs", "%s (%sx the threads)" % (_fmt(h.vcpu_running), vr["vcpu_ratio"])
                       if h.vcpu_running is not None else "", "vcpu_running"),
                      ("Guest memory", "%s GiB (%s of allocatable)" % (_fmt(h.memory_running_gib), vr["memory_ratio"])
                       if h.memory_running_gib is not None else "", "memory_running_gib")]),
        ("CPU and memory", [
            ("CPU model", h.cpu_model, "cpu_model"), ("KubeVirt host model", h.kubevirt_host_model, "kubevirt_host_model"),
            ("Topology", "%s socket(s), %s core(s) each, %s thread(s) per core" % (
                h.sockets, h.cores_per_socket, h.threads_per_core) if h.sockets else "", "sockets"),
            ("Threads", _fmt(h.threads), "threads"),
            ("NUMA nodes", "%s (CPUs per node %s, about %s GiB each)" % (h.numa_nodes, _fmt(h.numa_cpus),
                                                                       _fmt(h.numa_memory_gib))
             if h.numa_nodes else "", "numa_nodes"),
            ("Memory GiB", _fmt(h.memory_gib), "memory_gib"), ("Allocatable GiB", _fmt(h.alloc_memory_gib), "alloc_memory_gib"),
            ("Reserved GiB (capacity - allocatable)", _fmt(h.reserved_memory_gib), "reserved_memory_gib"),
            ("Kubelet reserved arguments", _fmt(h.kubelet_reserved), "kubelet_reserved"),
            ("Transparent huge pages", h.thp, "thp"),
            ("Huge pages", "%s total, %s free" % (h.hugepages_total, h.hugepages_free)
             if h.hugepages_total is not None else "", "hugepages_total"),
            ("Swap GiB", _fmt(h.swap_total_gib), "swap_total_gib"),
            ("KSM", _ksm_text(h), "ksm_run"), ("Governor", h.governor, "governor"),
            ("CPU frequency driver", h.cpufreq_driver, "cpufreq_driver"),
            ("C-states enabled", _fmt(h.cstates), "cstates"), ("CPU frequency MHz", _fmt(h.cpu_frequency_mhz),
                                                                "cpu_frequency_mhz"),
            ("Clocksource", h.clocksource, "clocksource"), ("Kernel command line", _fmt(h.cmdline), "cmdline")]),
        ("Storage", [
            ("iSCSI initiator", "none" if h.iscsi_initiator == "" else _fmt(h.iscsi_initiator), "iscsi_initiator"),
            ("iSCSI sessions", "\n".join("%s: %d" % kv for kv in sorted((h.iscsi_sessions or {}).items()))
             or iscsi_summary(h), "iscsi_sessions" if h.iscsi_sessions is not None else "iscsi_session_count"),
            ("iSCSI node records", "\n".join("%s: %d" % kv for kv in sorted((h.iscsi_node_paths or {}).items())),
             "iscsi_node_paths"),
            ("iSCSI timeouts", _fmt(h.iscsi_timeouts), "iscsi_timeouts"),
            ("Multipath", _multipath_text(h.multipath) if h.multipath_read else "", "multipath"),
            ("OEM files", "\n".join("%s%s" % (f["name"], " (%s)" % ", ".join(f["categories"]) if f.get("categories")
                                               else "") for f in h.oem_files or []), "oem_files"),
            ("Disks", "\n".join("%d x %s %s, %s, scheduler %s%s" % (
                d.get("count", 1), d.get("model") or "?", d.get("size") or "",
                "HDD" if d.get("rotational") else "flash", d.get("scheduler") or "?",
                ", SMART %s" % d["smart"] if d.get("smart") else "") for d in h.disks or []), "disks"),
            ("Device-mapper schedulers", _fmt(h.dm_schedulers), "dm_schedulers"),
            ("Longhorn disks", "\n".join("%s: %s of %s GiB available%s" % (
                d.get("path") or d.get("name"), _fmt(d.get("available_gib")), _fmt(d.get("maximum_gib")),
                "" if d.get("schedulable") is not False else ", not schedulable") for d in h.longhorn_disks or []),
             "longhorn_disks"),
            ("Disk latency ms (max)", _fmt(h.disk_latency_ms), "disk_latency_ms"),
            ("Filesystems", "\n".join("%s: %s%% of %s, inodes %s%% (%s %s)" % (
                f.get("mount"), _fmt(f.get("use_pct")), f.get("size") or "?", _fmt(f.get("inode_pct")) or "?",
                f.get("device") or "", f.get("type") or "") for f in h.filesystems or []), "filesystems"),
            ("SMART (local disks)", _smart_text(h), "smart_disks"),
            ("Storage path events (journal)", _storage_events_text(h.storage_events), "storage_events")]),
        ("Network", [
            ("Interfaces", "\n".join("%s: MTU %s%s%s%s" % (
                n["name"], _fmt(n.get("mtu")), ", %s Mb/s" % n["speed_mbps"] if n.get("speed_mbps") else "",
                ", carrier down" if n.get("carrier") == 0 else "",
                ", %.2f err/s" % ((n.get("rx_errors") or 0) + (n.get("tx_errors") or 0))
                if (n.get("rx_errors") or 0) + (n.get("tx_errors") or 0) else "") for n in h.nics or []), "nics"),
            ("Bonds", "\n".join("%s: %s of %s active" % (b["name"], b.get("active"), b.get("slaves"))
                                 for b in h.bonds or []), "bonds"),
            ("MTU summary", mtu_summary(h), "nics"),
            ("Link downs (logs)", "\n".join("%s: %d, last %s" % (i, ev.get("downs", 0), (ev.get("last") or "?")[:19])
                                              for i, ev in sorted((h.link_flaps or {}).items()))
             or ("none" if h.link_flaps is not None else ""), "link_flaps"),
            ("NIC firmware", "\n".join("%s: %s" % (drv, ", ".join("%s (%d)" % kv for kv in sorted(fws.items())))
                                        for drv, fws in sorted((h.nic_firmware or {}).items())), "nic_firmware")]),
        ("Load and CPU (snapshot)", [
            ("Load average", _load_text(h), "load_avg"),
            ("CPU snapshot (mpstat)", _cpu_snapshot_text(h.cpu_snapshot), "cpu_snapshot")]),
        ("Disk I/O (snapshot)", [("iostat", _disk_io_text(h), "disk_io_snapshot")]),
        ("Kernel", [("Taint", _taint_text(h), "kernel_tainted"),
                    ("Third-party modules", _modules_text(h), "third_party_modules")]),
        ("CPU vulnerabilities", [("Status", "\n".join("%s: %s" % kv for kv in sorted((h.cpu_vulnerabilities or {}).items())),
                                  "cpu_vulnerabilities")]),
        ("Packages", [
            ("Kernel package", (h.os_packages or {}).get("versions", {}).get("kernel-default", ""), "os_packages"),
            ("Microcode", ", ".join("%s %s" % (n, v) for n, v in sorted(((h.os_packages or {}).get("versions") or {}).items())
                                    if n.startswith("ucode-")), "os_packages"),
            ("Image build date", h.image_build_date, "image_build_date"),
            ("Package list", "%s packages, digest %s" % (h.os_packages["count"], h.os_packages["digest"])
             if h.os_packages else "", "os_packages"),
            ("Differing from the other nodes", _differing_text(h), "packages_differing")]),
        ("Versions", [("Kernel", h.kernel, "kernel"), ("OS image", h.os_image, "os_image"),
                      ("Kubelet", h.kubelet_version, "kubelet_version"),
                      ("Container runtime", h.container_runtime, "container_runtime"),
                      ("Harvester", h.harvester_version, "harvester_version")]),
        ("Time and kernel log", [
            ("Clock synchronised", _fmt(h.ntp_synchronized), "ntp_synchronized"),
            ("Clock offset s", _fmt(h.ntp_offset_seconds), "ntp_offset_seconds"),
            ("Kernel log window", " to ".join(x[:19] for x in h.kernel_log_window) if any(h.kernel_log_window) else "",
             "kernel_log_window"),
            ("Kernel events", events or ("none" if h.kernel_events is not None else ""), "kernel_events"),
            ("Processes in D / Z state", _stuck_text(h.stuck_processes), "stuck_processes")]),
        ("Recent warnings", [("Warning events", "\n".join("%s x%s, last %s: %s" % (r[0], r[1], r[2] or "?", r[4])
                                                           for r in map(_event_row, h.warning_events or []))
                              or ("none" if h.warning_events is not None else ""), "warning_events")]),
    ]
    return [(t, [r for r in rows if r[1]]) for t, rows in topics]


def _host_data(ci, h, findings=()):
    def src(field):
        return list(h.data_sources.get(field) or [])
    return {"c": ci, "n": h.name, "tip": host_tip(h, findings),
            "t": [[topic, [[label, text, src(field)] for label, text, field in rows]] for topic, rows in _host_topics(h)],
            "s": [[label, (h.sources.get(key) or {}).get("status", "missing"), (h.sources.get(key) or {}).get("detail", ""),
                   (h.sources.get(key) or {}).get("captured_at", "")] for key, label in SOURCE_LABELS]}


# --- Guest drivers ---------------------------------------------------------------------------

def _latest_known(family, reference):
    """The vmdp_latest version whose name is part of this driver family, else None."""
    return next((v for k, v in reference.items() if k in family), None)


def _reasons_rows(reasons):
    return "".join("<tr><td>%s</td><td>%d</td></tr>" % (e(r), n)
                   for r, n in sorted(reasons.items(), key=lambda x: (-x[1], x[0])))


def _drivers_synthesis(vms, reference) -> str:
    """vms: [(cluster index, vm)]; the text of the 0.6 section, kept for every scope."""
    with_data = [(ci, vm) for ci, vm in vms if vm.drivers]
    by_source, reasons = defaultdict(int), defaultdict(int)
    for _, vm in with_data:
        by_source["agent" if any(d.get("source") == "agent" for d in vm.drivers) else "csv"] += 1
    for _, vm in vms:
        if not vm.drivers:
            reasons[vm.drivers_reason or "unknown"] += 1
    if not with_data:
        return ("<p>No driver data for the %s: %s.</p><p class='note'>Collect them live with "
                "<code>--collect-guest-drivers</code>, or from the guests with "
                "<code>scripts/collect-guest-drivers.ps1</code> and <code>--drivers-csv</code>.</p>"
                % (_plural(len(vms), "VM"), ", ".join("%s (%d)" % (e(r), n)
                                                       for r, n in sorted(reasons.items(), key=lambda x: (-x[1], x[0])))))
    out = ["<p>%d of %s with driver data (guest agent %d, CSV %d).</p>"
           % (len(with_data), _plural(len(vms), "VM"), by_source["agent"], by_source["csv"])]
    missing = sum(reasons.values())
    if missing:
        out.append("<details><summary>VMs without driver data: %d</summary><table class='compact'><tr>%s%s</tr>%s</table>"
                   "</details>" % (missing, _th("Reason", "", "reasons"), _th("VMs", "", "reasons"), _reasons_rows(reasons)))
    families = defaultdict(lambda: defaultdict(set))
    signatures = defaultdict(lambda: defaultdict(set))  # (family, version) -> signature -> VMs
    for ci, vm in with_data:
        for d in vm.drivers:
            fam, ver = driver_family(d.get("name", "")), d.get("version", "")
            families[fam][ver].add((ci, vm.namespace, vm.name))
            if d.get("signature"):
                signatures[(fam, ver)][d["signature"]].add((ci, vm.namespace, vm.name))
    rows = []
    for fam in sorted(families, key=lambda f: (not is_vmdp({"name": f}), f.lower())):
        versions, latest = families[fam], _latest_known(fam, reference)
        cells = []
        for ver in sorted(versions, key=version_tuple, reverse=True):
            cls = ""
            if latest is not None:
                cls = " latest" if version_tuple(ver) >= version_tuple(latest) else " older"
            sig = signatures.get((fam, ver))
            cells.append("<span class='ver%s'>%s</span> %s%s" % (
                cls, e(ver), _plural(len(versions[ver]), "VM"),
                " <span class='sig'>(%s)</span>" % ", ".join("%s %d" % (e(k), len(v)) for k, v in sorted(
                    sig.items(), key=lambda x: (SIGNATURE_ORDER.get(x[0], 9), x[0]))) if sig else ""))
        total = len(set().union(*versions.values()))
        rows.append("<tr><td>%s%s</td><td>%s</td><td>%d</td><td>%s</td></tr>"
                    % (e(fam), " <span class='warning'>mixed</span>" if len(versions) > 1 else "", "<br>".join(cells),
                       total, e(latest or "")))
    out.append(_table([("Driver", ""), ("Versions (VMs)", "ver"), ("VMs", "num"), ("Latest known", "ver")], rows,
                      cls="synthesis", ctx="synthesis"))
    if signatures:
        out.append(SIGNATURE_LEGEND)
    return "".join(out)


def _drivers_section(index) -> str:
    result = index.result
    reference = {}
    for c in result.clusters:
        for k, v in (c.cluster.vmdp_latest or {}).items():
            reference.setdefault(k, v)
    reference = reference or dict(DEFAULTS["vmdp_latest"])  # report written before 0.6.0
    out = ["<h2>Guest drivers</h2><div class='scope' data-scope='*'>"]
    out.append(_drivers_synthesis([(ci, vm) for ci, _, vm in index.vms], reference))
    out.append("</div>")
    if index.multi:
        for ci, c in enumerate(result.clusters):
            out.append("<div class='scope' data-scope='%d' data-only='1'><h3>Cluster %s</h3>%s</div>"
                       % (ci, e(c.name), _drivers_synthesis([(ci, vm) for vm in c.vms], reference)))
    rows = list(driver_rows(result))
    if not rows:
        return "".join(out) + _nics_section(index)
    cluster_index = {id(c): ci for ci, c in enumerate(result.clusters)}
    out.append("<details><summary>Drivers per VM (%s)</summary><div class='scroll'><table id='drivers'><thead><tr>"
               "%s</tr></thead><tbody>" % ("1 entry" if len(rows) == 1 else "%d entries" % len(rows), "".join(
                   _th(label, typ, "drivers", cls) for label, typ, cls in (
                       ("cluster", "", ""), ("namespace", "", ""), ("VM", "", "vmname"), ("driver", "", ""),
                       ("version", "ver", ""), ("date", "", ""), ("source", "", ""), ("signature", "", "")))))
    for c, vm, d in rows:
        ci = cluster_index[id(c)]
        out.append("<tr data-c='%d' data-vm='%d'>%s</tr>" % (
            ci, index.vm_ids[(ci, "%s/%s" % (vm.namespace, vm.name))],
            "".join("<td>%s</td>" % e(x) for x in (c.name, vm.namespace, vm.name, d.get("name", ""),
                                                   d.get("version", ""), d.get("date", ""), d.get("source", ""),
                                                   d.get("signature", "")))))
    out.append("</tbody></table></div></details>")
    return "".join(out) + _nics_section(index)


# --- Guest network adapters (0.10.0) ---------------------------------------------------------

NIC_COLLECT_NOTE = ("<p class='note'>Collect them in the guests with <code>scripts/collect-guest-drivers.ps1 "
                    "-NicOutFile</code> and give the file with <code>--guest-nics-csv</code>.</p>")


def _value_of(prop) -> str:
    """"value / max" of an adapter property, the value alone when the driver reports no range."""
    if not prop:
        return ""
    value, top = prop.get("value"), prop.get("max")
    if value is None:
        return ""
    return "%s / %s" % (value, top) if top is not None else str(value)


def _mark_text(mark) -> str:
    """"default" / "maximum" when every adapter with this value is so, "default (1 of 2)" when only
    some are (two drivers can share a value with different defaults or ranges)."""
    n, at_default, at_max = mark
    return ", ".join(label if count == n else "%s (%d of %d)" % (label, count, n)
                     for label, count in (("default", at_default), ("maximum", at_max)) if count)


def _rss_text(value) -> str:
    """*RSS is a 0/1 switch; any other value is shown as reported."""
    if isinstance(value, int) and not isinstance(value, bool) and value in (0, 1):
        return "on" if value else "off"
    return "" if value is None else str(value)


def _value_key(item):
    """Integers first, in numeric order, then the text values."""
    value = item[0]
    return (0, value, "") if isinstance(value, int) else (1, 0, str(value))


def _nics_synthesis(vms) -> str:
    """vms: [(cluster index, vm)]: adapters per model and driver, receive buffer values."""
    with_data = [(ci, vm) for ci, vm in vms if vm.guest_nics]
    reasons = defaultdict(int)
    for _, vm in vms:
        if not vm.guest_nics:
            reasons[vm.guest_nics_reason or "unknown"] += 1
    if not with_data:
        return ("<p>No guest network adapter data for the %s: %s.</p>%s"
                % (_plural(len(vms), "VM"), ", ".join("%s (%d)" % (e(r), n) for r, n in
                                                       sorted(reasons.items(), key=lambda x: (-x[1], x[0]))),
                   NIC_COLLECT_NOTE))
    drivers = defaultdict(lambda: [0, set()])  # (model, driver, version) -> [adapters, VMs]
    buffers = defaultdict(lambda: defaultdict(int))  # keyword -> value -> adapters
    marks = defaultdict(lambda: [0, 0, 0])  # (keyword, value) -> [adapters, at default, at maximum]
    totals = defaultdict(lambda: [0, 0, 0])  # keyword -> [adapters, at default, at maximum]
    n_adapters = 0
    for ci, vm in with_data:
        for a in vm.guest_nics:
            n_adapters += 1
            d = drivers[(a.get("model") or "", a.get("driver_name") or "", a.get("driver_version") or "")]
            d[0] += 1
            d[1].add((ci, vm.namespace, vm.name))
            kw, prop = receive_buffers(a)
            if prop is None or prop.get("value") is None:
                continue
            value = prop["value"]
            buffers[kw][value] += 1
            at_default, at_max = value == prop.get("default"), value == prop.get("max")
            for t in (totals[kw], marks[(kw, value)]):
                t[0], t[1], t[2] = t[0] + 1, t[1] + at_default, t[2] + at_max
    out = ["<p>%d of %s with guest network adapter data (%s).</p>"
           % (len(with_data), _plural(len(vms), "VM"), _plural(n_adapters, "adapter"))]
    missing = sum(reasons.values())
    if missing:
        out.append("<details><summary>VMs without guest network adapter data: %d</summary><table class='compact'>"
                   "<tr>%s%s</tr>%s</table></details>" % (missing, _th("Reason", "", "reasons"), _th("VMs", "", "reasons"),
                                                         _reasons_rows(reasons)))
    out.append(_table([("Model", ""), ("Driver", ""), ("Version", "ver"), ("Adapters", "num"), ("VMs", "num")], [
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td></tr>" % (e(m), e(n), e(v), x[0], len(x[1]))
        for (m, n, v), x in sorted(drivers.items(), key=lambda i: (i[0][0], i[0][1].lower(),
                                                                    [-p for p in version_tuple(i[0][2])]))],
        cls="synthesis", ctx="synthesis"))
    if buffers:
        out.append("<p>Receive buffers: %s.</p>" % "; ".join(
            "%s: %s, %d at the default, %d at the maximum" % (e(kw), _plural(t[0], "adapter"), t[1], t[2])
            for kw, t in sorted(totals.items())))
        out.append(_table([("Keyword", ""), ("Value", "num"), ("Adapters", "num"), ("Note", "")], [
            "<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>" % (e(kw), e(v), n, e(_mark_text(marks[(kw, v)])))
            for kw in sorted(buffers) for v, n in sorted(buffers[kw].items(), key=_value_key)],
            cls="compact"))
    return "".join(out)


def _nics_section(index) -> str:
    result = index.result
    out = ["<h3>Network adapters</h3><div class='scope' data-scope='*'>",
           _nics_synthesis([(ci, vm) for ci, _, vm in index.vms]), "</div>"]
    if index.multi:
        for ci, c in enumerate(result.clusters):
            out.append("<div class='scope' data-scope='%d' data-only='1'><h4>Cluster %s</h4>%s</div>"
                       % (ci, e(c.name), _nics_synthesis([(ci, vm) for vm in c.vms])))
    rows = list(guest_nic_rows(result))
    if not rows:
        return "".join(out)
    cluster_index = {id(c): ci for ci, c in enumerate(result.clusters)}
    out.append("<details><summary>Adapters per VM (%s)</summary><div class='scroll'><table id='guestnics'><thead>"
               "<tr>%s</tr></thead><tbody>" % (_plural(len(rows), "adapter"), "".join(
                   _th(label, typ, "guestnics", cls) for label, typ, cls in (
                       ("Cluster", "", ""), ("Namespace", "", ""), ("VM", "", "vmname"), ("Adapter", "", ""),
                       ("Model", "", ""), ("Driver version", "ver", ""), ("Receive buffers", "num", ""),
                       ("Transmit buffers", "num", ""), ("RSS", "", ""), ("RSS queues", "num", ""),
                       ("VM multiqueue", "", "")))))
    for c, vm, a in rows:
        ci = cluster_index[id(c)]
        props = a.get("properties") or {}
        rx_kw, rx = receive_buffers(a)
        _, tx = transmit_buffers(a)
        cells = ["<td>%s</td>" % e(x) for x in (c.name, vm.namespace, vm.name, a.get("adapter", ""),
                                                a.get("model", ""), a.get("driver_version", ""))]
        cells.append("<td title='%s'>%s</td>" % (e(rx_kw), e(_value_of(rx))) if rx_kw else "<td></td>")
        cells.append("<td>%s</td>" % e(_value_of(tx)))
        cells.append("<td>%s</td>" % e(_rss_text(_prop(props, "*RSS").get("value"))))
        cells.append("<td>%s</td>" % e(_blank(_prop(props, "*NumRssQueues").get("value"))))
        cells.append("<td>%s</td>" % ("yes" if vm.multiqueue else "no"))
        out.append("<tr data-c='%d' data-vm='%d'>%s</tr>" % (
            ci, index.vm_ids[(ci, "%s/%s" % (vm.namespace, vm.name))], "".join(cells)))
    out.append("</tbody></table></div></details>")
    return "".join(out)


def _blank(v):
    return "" if v is None else v


def _prop(props, keyword) -> dict:
    """An adapter property by keyword, without regard to case (as Windows matches them)."""
    return next((p for k, p in props.items() if k.lower() == keyword.lower()), {}) or {}


# --- Cluster ---------------------------------------------------------------------------------

def _num(x, fmt="%g"):
    return "" if x is None else fmt % x


def _node_labels(labels):
    keep = []
    for k, v in sorted(labels.items()):
        if any(k.startswith(p) for p in LABELS_OF_INTEREST):
            keep.append(k.split("/", 1)[1] if k.startswith("host-model-cpu.") else ("%s=%s" % (k, v) if v else k))
    return ", ".join(e(x) for x in keep)


def _cluster_block(c) -> str:
    f = c.cluster
    out = []
    rows = []
    for n in f.nodes:
        state = "unknown" if n.get("ready") is None else ("ready" if n.get("ready") else "not ready")
        if n.get("unschedulable"):
            state += ", cordoned"
        if n.get("maintenance"):
            state += ", maintenance " + str(n["maintenance"])
        rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td></tr>" % (
                        e(n.get("name", "")), e(state), _num(n.get("cpu")), _num(n.get("memory_gib"), "%.1f"),
                        _num(n.get("alloc_cpu")), _num(n.get("alloc_memory_gib"), "%.1f"), e(n.get("os_image", "")),
                        e(n.get("kernel", "")), _node_labels(n.get("labels") or {})))
    out.append("<h3>Nodes (%d)</h3>" % len(f.nodes))
    out.append(_table([("node", ""), ("state", ""), ("CPU", "num"), ("memory GiB", "num"), ("allocatable CPU", "num"),
                       ("allocatable GiB", "num"), ("OS image", "ver"), ("kernel", "ver"), ("labels of interest", "")],
                      rows, ctx="nodes") if rows else "<p class='note'>No node read.</p>")
    settings = [("Harvester version", f.version), ("Overcommit (%)", ", ".join(
        "%s %s" % (k, v) for k, v in sorted(f.overcommit.items(), key=lambda x: str(x[0]))) if f.overcommit else None),
        ("Migration bandwidth", f.migration_bandwidth), ("Migration network", f.migration_network),
        ("Default CPU model", None if f.default_cpu_model is None else (f.default_cpu_model or "host-model (unset)")),
        ("Default eviction strategy", f.default_eviction_strategy),
        ("Default termination grace (s)", f.default_grace_seconds),
        ("Guest memory overhead ratio", f.additional_guest_memory_overhead_ratio),
        ("Backup target set", None if f.backup_target_set is None else ("yes" if f.backup_target_set else "no"))]
    settings += sorted(f.harvester_settings.items()) + [("longhorn " + k, v) for k, v in sorted(f.longhorn_settings.items())]
    settings += [("Latest known " + k, v) for k, v in sorted(f.vmdp_latest.items())]
    out.append("<h3>Settings</h3>")
    out.append(_table([("setting", ""), ("value", "")], ["<tr><td>%s</td><td>%s</td></tr>" % (e(k), e(v))
                                                         for k, v in settings if v not in (None, "")], cls="compact kv"))
    out.append("<h3>Networks</h3>")
    if f.nads:
        out.append(_table([("namespace", ""), ("network", ""), ("type", ""), ("cluster network", ""), ("MTU", "num"),
                           ("disableContainerInterface", "")], ctx="nads", rows=
                          ["<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                              e(n.get("namespace", "")), e(n.get("name", "")), e(n.get("type", "")),
                              e(n.get("cluster_network", "")), _num(n.get("mtu"), "%d"),
                              e("" if n.get("disable_container_interface") is None else n["disable_container_interface"]))
                           for n in f.nads]))
    else:
        out.append("<p class='note'>No network attachment definition read.</p>")
    if f.vlanconfigs:
        out.append(_table([("VLAN config", ""), ("cluster network", ""), ("uplink MTU", "num")],
                          ["<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(v.get("name", "")), e(v.get("cluster_network", "")),
                                                                         _num(v.get("mtu"), "%d")) for v in f.vlanconfigs],
                          cls="compact"))
    if f.cluster_networks:
        out.append("<p>Cluster networks: %s</p>" % ", ".join("<code>%s</code>" % e(x) for x in f.cluster_networks))
    out.append(_os_image_table(f.hosts))
    return "".join(out)


def _os_image_table(hosts) -> str:
    """OS image per node (0.11.0): kernel, microcode, image build date, packages differing."""
    if not any(h.os_packages for h in hosts):
        return ""
    rows = []
    for h in hosts:
        versions = (h.os_packages or {}).get("versions") or {}
        diff = h.packages_differing or []
        rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            e(h.name), e(h.kernel or versions.get("kernel-default", "")),
            e(", ".join("%s %s" % (n, v) for n, v in sorted(versions.items()) if n.startswith("ucode-"))),
            e(h.image_build_date), _num((h.os_packages or {}).get("count"), "%d"),
            e("" if h.packages_differing is None else ("%d: %s" % (h.packages_differing_count or len(diff), ", ".join(
                d["name"] for d in diff[:10])) + (", ..." if (h.packages_differing_count or 0) > 10 else "")
                if diff else "none"))))
    return "<h3>OS image</h3>" + _table([("node", ""), ("kernel", "ver"), ("microcode", ""), ("image build date", ""),
                                         ("packages", "num"), ("packages differing from the other nodes", "")], rows)


def _cluster_section(index) -> str:
    out = ["<h2>Cluster</h2>"]
    for ci, c in enumerate(index.result.clusters):
        out.append("<div class='scope' data-scope='%d'>%s%s</div>" % (
            ci, "<h3 class='cname'>Cluster %s</h3>" % e(c.name) if index.multi else "", _cluster_block(c)))
    return "".join(out)


# --- Collection ------------------------------------------------------------------------------

def _is_forbidden(err):
    return err.get("code") == "exec_forbidden" or "forbidden" in str(err.get("message", "")).lower()


def _exec_namespace(err):
    m = re.search(r"in namespace (.+)\)$", str(err.get("message", "")))
    if m:
        return m.group(1)
    return str(err.get("target", "")).split("/", 1)[0]


def _collection_block(c, vm_items) -> str:
    f = c.cluster
    out = ["<p class='meta'>Source %s, captured %s</p>" % (e(c.source), e(f.collected_at or "unknown"))]
    out.append(_bundle_incomplete_entry(f))
    if c.errors:
        out.append("<details open><summary>Data not collected (%d)</summary>" % len(c.errors))
        out.append(_table([("kind", ""), ("target", ""), ("message", ""), ("code", "")], [
            "<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % (
                e(x.get("kind", "")), e(x.get("target", "")), e(x.get("message", "")), e(x.get("code", "")))
            for x in c.errors]))
        out.append("</details>")
    else:
        out.append("<p class='badge ok'>Every kind was read, no partial error.</p>")
    kind_errors = {x["kind"]: x for x in c.errors if x.get("kind") and x.get("code") not in DRIVER_ERRORS
                   and not x.get("target")}
    forbidden = [k for k, _ in KINDS if k in kind_errors and _is_forbidden(kind_errors[k])]
    if forbidden:
        resources = dict(KINDS)
        out.append("<div class='hint'><p><b>Permission denied on %s.</b> The read-only role is missing or older than "
                   "this version (each version may read new kinds). Re-create it and check it with the access "
                   "assistant:</p><pre>harvester-reports access create --admin-kubeconfig ./admin.yaml\n"
                   "harvester-reports access check --kubeconfig ./audit.yaml</pre><p>Or by hand: re-apply the role, "
                   "then check each kind with the audit kubeconfig:</p>"
                   "<pre>kubectl apply -f examples/rbac-readonly.yaml\n%s</pre></div>" % (
                       ", ".join(e(k) for k in forbidden),
                       "\n".join("kubectl --kubeconfig ./audit.yaml auth can-i list %s %s" % (
                           e(resources[k]), "-n " + NAMESPACED[k] if k in NAMESPACED else "-A") for k in forbidden)))
    exec_ns = sorted({_exec_namespace(x) for x in c.errors if x.get("code") == "exec_forbidden"})
    if exec_ns:
        out.append("<div class='hint'><p><b>Exec forbidden in %s.</b> Guest driver collection needs "
                   "<code>create</code> on <code>pods/exec</code> in each VM namespace. The access assistant creates "
                   "the ClusterRole and one RoleBinding per VM namespace, then checks them:</p>"
                   "<pre>harvester-reports access create --admin-kubeconfig ./admin.yaml --guest-drivers\n"
                   "harvester-reports access check --kubeconfig ./audit.yaml --guest-drivers</pre><p>Or by hand: apply "
                   "<code>examples/rbac-guest-drivers.yaml</code> (it creates the ClusterRole), add its RoleBinding in "
                   "each namespace, then check:</p><pre>kubectl apply -f examples/rbac-guest-drivers.yaml\n%s</pre></div>"
                   % (_plural(len(exec_ns), "namespace"), "\n".join(
                       "kubectl -n %s create rolebinding harvester-reports-guest-drivers "
                       "--clusterrole=harvester-reports-guest-drivers --serviceaccount=default:harvester-reports\n"
                       "kubectl --kubeconfig ./audit.yaml auth can-i create pods --subresource=exec -n %s" % (e(ns), e(ns))
                       for ns in exec_ns)))
    rows = []
    collected = set(f.collected)
    for kind, resource in KINDS:
        err = kind_errors.get(kind)
        if err is not None:
            status = "forbidden" if _is_forbidden(err) else "error"
            msg = err.get("message", "")
        elif kind in collected:
            status, msg = "read", ""
            if kind in f.kinds_count:
                msg = _plural(f.kinds_count[kind], "object")
        elif getattr(f, "bundle_incomplete", False):
            status, msg = "absent", "not in the bundle (no yamls/ directory)"
        else:
            status = "absent" if collected else "not recorded"
            msg = "" if collected else "report written before 0.4.0"
        rows.append("<tr><td>%s</td><td><code>%s</code></td><td><span class='st %s'>%s</span></td><td>%s</td></tr>"
                    % (e(kind), e(resource), status.replace(" ", "-"), status, e(msg)))
    out.append("<h3>Known issues table</h3><p>%s</p>" % known_issues_text(f.known_issues))
    out.append("<h3>Kinds</h3>")
    out.append(_table([("kind", ""), ("resource", ""), ("status", ""), ("message", "")], rows))
    if f.event_namespaces is not None:
        out.append("<p class='note'>Warning events in the support bundle: %s (a bundle holds the events of some "
                   "namespaces only; the VMs of the others show no event data).</p>"
                   % (", ".join("<code>%s</code>" % e(ns) for ns in f.event_namespaces) or "no namespace"))
    if f.pdb_namespaces is not None:
        out.append("<p class='note'>PodDisruptionBudgets in the support bundle: read in %d namespace(s), %s (a namespace "
                   "the bundle did not collect, or failed to list, is unknown: PDB-BLOCKS-DRAIN is then not "
                   "evaluable).</p>" % (len(f.pdb_namespaces), ", ".join("<code>%s</code>" % e(ns)
                                                                        for ns in f.pdb_namespaces) or "none"))
    hosts = c.cluster.hosts
    if hosts:
        out.append("<h3>Host data sources</h3>")
        out.append(_table([("host", "")] + [(label, "") for _, label in SOURCE_LABELS], ctx="hostsources", rows=[
            "<tr><td>%s</td>%s</tr>" % (e(h.name), "".join(
                "<td><span class='st %s'>%s</span> %s%s</td>" % (
                    {"ok": "read", "partial": "error", "missing": "absent"}.get((h.sources.get(k) or {}).get("status"),
                                                                                "absent"),
                    e((h.sources.get(k) or {}).get("status", "missing")), e((h.sources.get(k) or {}).get("detail", "")),
                    " (%s)" % e(h.sources[k]["captured_at"]) if (h.sources.get(k) or {}).get("captured_at") else "")
                for k, _ in SOURCE_LABELS)) for h in hosts]))
    running = [(vi, vm) for vi, vm in vm_items if vm.running]
    no_agent = [vm for _, vm in running if vm.agent_connected is False]
    out.append("<h3>Guest agent</h3><p>%d of %s with the guest agent connected.</p>"
               % (sum(1 for _, vm in running if vm.agent_connected), _plural(len(running), "running VM")))
    if no_agent:
        out.append("<details><summary>Running VMs without guest agent: %d</summary><p>%s</p></details>" % (
            len(no_agent), ", ".join("<code>%s/%s</code>" % (e(vm.namespace), e(vm.name)) for vm in no_agent)))
    per_ns = defaultdict(lambda: defaultdict(int))
    for x in c.errors:
        if x.get("code") in DRIVER_ERRORS or (x.get("code") == "read_timeout" and "guest drivers" in x.get("message", "")):
            per_ns[_exec_namespace(x) if x.get("code") == "exec_forbidden"
                   else str(x.get("target", "")).split("/", 1)[0]][x["code"]] += 1
    if per_ns:
        out.append("<h3>Guest driver collection errors</h3>")
        out.append(_table([("namespace", ""), ("errors", "num"), ("codes", "")], [
            "<tr><td>%s</td><td>%d</td><td>%s</td></tr>" % (
                e(ns), sum(codes.values()), ", ".join("%s (%d)" % (e(k), v) for k, v in sorted(codes.items())))
            for ns, codes in sorted(per_ns.items())], cls="compact"))
    return "".join(out)


BANNER_LINES = 3  # generation error lines quoted in the banner (the Collection tab lists more)


def _generation_errors_block(f) -> str:
    """The distinct lines of bundleGenerationError.log (bounded at read time), folded; "" when none."""
    from harvester_reports.report.help import BANNER_HELP
    lines = getattr(f, "bundle_generation_errors", None) or []
    if not lines:
        return ""
    total = getattr(f, "bundle_generation_errors_total", None) or len(lines)
    more = " (first %d shown)" % len(lines) if total > len(lines) else ""
    return ("<details%s><summary tabindex='0' data-tip='%s'>Bundle generation errors: %s%s</summary><ul>%s</ul></details>"
            % (" open" if getattr(f, "bundle_incomplete", False) else "", e(BANNER_HELP["generation_errors"]),
               _plural(total, "distinct line"), more, "".join("<li><code>%s</code></li>" % e(x) for x in lines)))


def _bundle_incomplete_entry(f) -> str:
    """Collection tab, 0.14.0: the degraded mode of a bundle without resources, and the generation errors."""
    from harvester_reports.report.help import BANNER_HELP
    out = ""
    if getattr(f, "bundle_incomplete", False):
        out = ("<div class='hint' tabindex='0' data-tip='%s'><p><b>The support bundle holds no cluster resources</b> "
               "(no <code>yamls/</code> directory): only the host files and logs were read. Every check that needs "
               "cluster objects (VMs, nodes, Longhorn, upgrades...) is not evaluable. Generate a new support bundle "
               "a few minutes later, once the cluster API answers again.</p></div>" % e(BANNER_HELP["bundle_incomplete"]))
    return out + _generation_errors_block(f)


def _incomplete_banner(result) -> str:
    """0.14.0: a banner above the tabs for each cluster audited from a bundle without resources."""
    from harvester_reports.report.help import BANNER_HELP
    out = []
    for c in result.clusters:
        f = c.cluster
        if not getattr(f, "bundle_incomplete", False):
            continue
        lines = (getattr(f, "bundle_generation_errors", None) or [])[:BANNER_LINES]
        quote = ("<ul>%s</ul>" % "".join("<li><code>%s</code></li>" % e(x) for x in lines)) if lines else ""
        out.append("<div class='hint banner' role='note' tabindex='0' data-tip='%s'><p><b>%sThe support bundle holds no "
                   "cluster resources</b>: degraded audit, host checks only; every check that needs cluster objects "
                   "is not evaluable. The bundle collector said:</p>%s<p>Generate a new support bundle a few minutes "
                   "later (see the <a href='#p-collection'>Collection</a> tab).</p></div>"
                   % (e(BANNER_HELP["bundle_incomplete"]), "Cluster %s: " % e(c.name) if len(result.clusters) > 1 else "",
                      quote or "<p>(no bundleGenerationError.log)</p>"))
    return "".join(out)


def known_issues_text(info) -> str:
    """The known issues table an audit used (escaped markup)."""
    if not info:
        return "not recorded (report written before 0.13.0, or the table could not be loaded)"
    where = "built-in" if info.get("source") == "built-in" else "file <code>%s</code>" % e(info.get("file", ""))
    return "%s, version <code>%s</code>: %s%s." % (
        where, e(info.get("version") or "none"), "%d entr%s" % (int(info.get("entries") or 0),
                                                              "y" if info.get("entries") == 1 else "ies"),
        ", %d invalid entr%s skipped (see the errors above)" % (int(info["skipped"]), "y" if info["skipped"] == 1 else "ies")
        if info.get("skipped") else "")


def _collection_section(index) -> str:
    out = ["<h2>Collection</h2>"]
    for ci, c in enumerate(index.result.clusters):
        items = [(vi, vm) for vi, (i, _, vm) in enumerate(index.vms) if i == ci]
        out.append("<div class='scope' data-scope='%d'>%s%s</div>" % (
            ci, "<h3 class='cname'>Cluster %s</h3>" % e(c.name) if index.multi else "", _collection_block(c, items)))
    return "".join(out)


# --- Data block for the side panel -----------------------------------------------------------

def _vm_data(ci, vm, findings=()):
    """What the side panel needs beyond the VM table; its findings are read from the Findings
    table (target cells carry data-vm), so the large detail strings are not written twice."""
    return {
        "tip": vm_tip(vm, findings), "c": ci, "ns": vm.namespace, "n": vm.name, "os": vm.os_name or vm.os_family,
        "st": vm.printable_status
        or ("running" if vm.running else "stopped"), "node": vm.node, "cpu": [vm.vcpu, vm.sockets, vm.cores, vm.threads],
        "mem": round(vm.memory_gib or 0, 2), "model": vm.cpu_model, "ded": vm.dedicated_cpu,
        "mt": vm.machine_type, "fw": vm.firmware, "qos": vm.qos_class, "agent": vm.agent_connected,
        "disks": [[d.get("name") or "", d.get("bus") or "", d.get("kind") or "", d.get("storage_class") or ""]
                  for d in vm.disks or []],
        "nics": [[n.get("name") or "", n.get("model") or "", n.get("network") or ""] for n in vm.nics or []],
        "d": [[d.get("name", ""), d.get("version", ""), d.get("date", ""), d.get("source", ""), d.get("signature", "")]
              for d in vm.drivers],
        "why": vm.drivers_reason,
        # 0.9.0: Warning events (None: the events of its namespace were not read)
        "ev": None if vm.warning_events is None else [_event_row(x) for x in vm.warning_events],
        # 0.15.0: guest software (None: not collected, gsw says why)
        "gs": None if vm.guest_software is None else [_software_row(x) for x in vm.guest_software],
        "gsw": vm.guest_software_reason,
    }


def _software_row(x):
    """[label, text] of a guest software entry for the side panel."""
    kind, name, version, state, detail = (str(x.get(k) or "") for k in ("kind", "name", "version", "state", "detail"))
    if kind == "service":
        return ["service", "%s: %s" % (name, ", ".join(t for t in (state, detail) if t)) if state or detail else name]
    if kind == "config":
        return ["cloudbase-init.conf", "%s = %s" % (name, detail) if state == "set" else "%s: %s" % (name, state)]
    if kind == "ghost_device":
        return ["non-present device", ", ".join(t for t in ("%s (%s)" % (name, state) if state else name, detail) if t)]
    return [kind, " ".join(t for t in (name, version) if t)]


def _event_row(x):
    return [x.get("reason", ""), x.get("count", 1), (x.get("last") or "")[:19].replace("T", " "),
            ("%s %s" % (x.get("kind", ""), x.get("name", ""))).strip(), x.get("message", "")]


def _data(index) -> dict:
    return {
        "clusters": [c.name for c in index.result.clusters],
        "errs": [len(c.errors) for c in index.result.clusters],
        "vms": [_vm_data(ci, vm, index.by_vm.get(vi, [])) for vi, (ci, _, vm) in enumerate(index.vms)],
        "hosts": [_host_data(ci, h, index.by_host.get(hi, [])) for hi, (ci, _, h) in enumerate(index.hosts)],
        "help": {"sev": SEVERITY_HELP, "st": STATUS_HELP, "run": RUNNING_ONLY_HELP},
        "nf": sum(len(c.findings) for c in index.result.clusters),  # the default tab is Problems when > 0
    }


def render_html(result) -> str:
    """One self-contained page for one or more clusters; readable with scripts disabled."""
    index = _Index(result)
    n = len(result.clusters)
    title = e(result.clusters[0].name) if n == 1 else "%d clusters" % n
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>"
             "<meta name='viewport' content='width=device-width, initial-scale=1'><title>VM audit: %s</title>"
             "<style>%s</style><script>%s</script></head><body>" % (title, CSS, THEME_BOOT)]
    parts.append("<header><div><h1>VM and host hardware and performance audit</h1><div class='meta'>%d cluster%s (%s), "
                 "generated %s, harvester-reports %s</div></div></header>"
                 % (n, "s" if n != 1 else "", ", ".join(e(c.name) for c in result.clusters),
                    e(result.generated_at), e(result.tool_version)))
    parts.append(_incomplete_banner(result))
    parts.append("<nav class='toc' aria-label='Sections'>%s</nav><main>"
                 % "".join("<a href='#p-%s'>%s</a>" % (t, label) for t, label in TABS))
    sections = {"problems": lambda: _problems(index), "summary": lambda: "<h2>Summary</h2>" + _summary(index),
                "upgrade": lambda: _upgrade_section(index), "findings": lambda: _findings(index),
                "vms": lambda: _vm_table(index), "hosts": lambda: _hosts_section(index),
                "drivers": lambda: _drivers_section(index),
                "cluster": lambda: _cluster_section(index), "collection": lambda: _collection_section(index)}
    for t, label in TABS:
        parts.append("<section class='panel' id='p-%s' data-tab='%s' data-label='%s'>%s</section><!--/p-%s-->"
                     % (t, t, label, sections[t](), t))
    parts.append("</main><script type='application/json' id='hr-data'>%s</script><script>%s</script></body></html>"
                 % (_json_for_html(_data(index)), JS))
    return "".join(parts)
