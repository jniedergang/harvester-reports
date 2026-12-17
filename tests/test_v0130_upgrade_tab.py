"""0.13.0 Upgrade tab: the rules flagged upgrade_blocker, a go / no-go verdict per cluster, the current
version and the upgrade in progress, readable without the script."""
import json
import re

from bundle_ext import extended_bundle, obj
from conftest import EVIL, H
from harvester_reports import AuditResult, ClusterAudit, audit, render_html, render_json
from harvester_reports.api import rules_catalog
from harvester_reports.config import merge_config
from harvester_reports.model import ClusterFacts, build_model, upgrade_summary
from harvester_reports.report import assets
from harvester_reports.report.html import TABS
from harvester_reports.rules.base import Finding, Rule, all_rules
from harvester_reports.snapshot import Snapshot, slim_items

BLOCKERS = {"VM-NOT-MIGRATABLE", "PDB-BLOCKS-DRAIN", "EVICTION-STRATEGY-NONE", "VM-MIGRATION-TARGETS",
            "CLUSTER-N1-HEADROOM", "LONGHORN-REDUNDANCY", "MIGRATION-FAILURE-HISTORY",
            # 0.13.0 lot B
            "LONGHORN-MULTIPLE-ACTIVE-ENGINES", "LONGHORN-ORPHAN-INSTANCE", "LONGHORN-STUCK-MIGRATION",
            "LONGHORN-STALE-ATTACHMENT-TICKET", "LONGHORN-REBUILD-STALLED", "LONGHORN-BACKING-IMAGE-UNHEALTHY"}
# 0.13.0 lot A: every upgrade readiness rule
BLOCKERS |= {"UPGRADE-STALLED", "CLUSTER-RECONCILE-PAUSED", "CERT-EXPIRY", "MANAGEDCHART-NOT-READY",
             "LONGHORN-EXPANSION-ERROR", "CRD-ORPHANED-KNOWN", "HARVESTER-DEV-BUILD", "SYSTEM-PODS-UNHEALTHY",
             "INGRESS-NGINX-LEFTOVER", "UPGRADE-CLEANUP-PENDING"}
# 0.13.0 lot C
BLOCKERS |= {"QUOTA-BLOCKS-MIGRATION"}
# 0.15.0 lot U
BLOCKERS |= {"UPGRADE-PAUSE-NOT-APPLIED", "VM-UEFI-FLASH-SIZE"}


def _panel(html, tab):
    start = html.index("<section class='panel' id='p-%s'" % tab)
    return html[start:html.index("</section><!--/p-%s-->" % tab, start)]


def _rule(rid, severity="critical", blocker=True):
    return Rule(rid, "title of " + rid, severity, "cluster", "why", "fix", False, upgrade_blocker=blocker)


def _result(counts, findings, rules, cluster=None, name="demo"):
    c = ClusterAudit(name, "bundle", "v1.6.1", cluster=cluster or ClusterFacts(version="v1.6.1"),
                     findings=findings, counts=counts)
    return AuditResult("0.13.0", "2026-12-10T00:00:00Z", rules_catalog(rules), [c])


def _upgrade(name, version, state, created, latest=False, nodes=None, completed=None):
    labels = {"harvesterhci.io/upgradeState": state}
    if latest:
        labels["harvesterhci.io/latestUpgrade"] = "true"
    u = obj("HarvesterUpgrade")
    u["metadata"].update(name=name, labels=labels, creationTimestamp=created)
    u["spec"]["version"] = version
    u["status"]["nodeStatuses"] = {n: {"state": s} for n, s in (nodes or {}).items()}
    u["status"]["conditions"] = [] if completed is None else [{"type": "Completed", "status": completed}]
    return u


def test_drain_blockers_are_flagged():
    flagged = {r.id for r in all_rules() if r.upgrade_blocker}
    assert flagged == BLOCKERS
    assert all(r["upgrade_blocker"] == (r["id"] in BLOCKERS) for r in rules_catalog(all_rules()))


def test_upgrade_tab_comes_after_summary():
    assert [t for t, _ in TABS][:3] == ["problems", "summary", "upgrade"]


def test_upgrade_summary_prefers_the_latest_label_then_the_newest():
    assert upgrade_summary([]) == {"count": 0, "latest": None}
    old = _upgrade("hvst-upgrade-old", "v1.5.0", "Succeeded", "2026-01-01T00:00:00Z", completed="True")
    new = _upgrade("hvst-upgrade-new", "v1.6.0", "UpgradingNodes", "2026-06-01T00:00:00Z",
                   nodes={"a": "Succeeded", "b": "Upgrading", "c": "Upgrading"})
    s = upgrade_summary(slim_items("HarvesterUpgrade", [old, new]))
    assert s["count"] == 2 and s["latest"]["name"] == "hvst-upgrade-new" and s["latest"]["in_progress"] is True
    assert s["latest"]["nodes"] == {"Succeeded": 1, "Upgrading": 2}
    labelled = _upgrade("hvst-upgrade-old", "v1.5.0", "Failed", "2026-01-01T00:00:00Z", latest=True, completed="False")
    s = upgrade_summary(slim_items("HarvesterUpgrade", [labelled, new]))
    assert s["latest"]["name"] == "hvst-upgrade-old" and s["latest"]["in_progress"] is False
    assert s["latest"]["state"] == "Failed" and s["latest"]["version"] == "v1.5.0"


def test_upgrade_field_is_serialised_and_none_when_not_read(tmp_path):
    result = audit(bundle=extended_bundle(tmp_path), cluster_name="demo")
    data = json.loads(render_json(result))["clusters"][0]["cluster"]["upgrade"]
    assert data["count"] == 1 and data["latest"]["version"] == "v1.6.1" and data["latest"]["in_progress"] is False
    assert ClusterFacts().upgrade is None
    # a bundle without the file but with its API group read means no upgrade; not read gives None
    none = audit(bundle=extended_bundle(tmp_path / "x", drop=("HarvesterUpgrade",)), cluster_name="demo")
    assert none.clusters[0].cluster.upgrade == {"count": 0, "latest": None}
    assert "No Harvester upgrade recorded" in _panel(render_html(none), "upgrade")
    assert build_model(Snapshot(source="live"), merge_config({}))[1].upgrade is None
    tab = _panel(render_html(_result({}, [], [_rule("R-OK")])), "upgrade")
    assert "Upgrade history not read" in tab


def test_verdicts_and_row_states():
    rules = [_rule("R-CRIT"), _rule("R-WARN", "warning"), _rule("R-OK"), _rule("R-NA"), _rule("R-OFF", blocker=False)]
    counts = {"R-CRIT": {"finding": 2, "pass": 1}, "R-WARN": {"finding": 1}, "R-OK": {"pass": 3}, "R-NA": {"na": 1},
              "R-OFF": {"finding": 1}}
    findings = [Finding("R-CRIT", "critical", "ns/a", "d"), Finding("R-CRIT", "critical", "ns/b", "d"),
                Finding("R-WARN", "warning", "ns/a", "d"), Finding("R-OFF", "critical", "ns/a", "d")]
    tab = _panel(render_html(_result(counts, findings, rules)), "upgrade")
    assert "No-go" in tab and "1 blocker" in tab
    rows = dict(re.findall(r"<tr data-c='0' data-urule='([A-Z-]+)'.*?<td><span class='ust ([a-z]+)'", tab))
    assert rows == {"R-CRIT": "blocker", "R-WARN": "check", "R-OK": "ok", "R-NA": "na"}  # R-OFF not listed
    assert "href='#rule-R-CRIT'" in tab and "href='#p-problems' data-prule='R-CRIT'" in tab
    warn_only = _panel(render_html(_result({"R-WARN": {"finding": 1}, "R-OK": {"pass": 1}},
                                           [Finding("R-WARN", "info", "ns/a", "d")], rules[1:3])), "upgrade")
    assert "Check first" in warn_only
    go = _panel(render_html(_result({"R-OK": {"pass": 1}}, [], [rules[2]])), "upgrade")
    assert "Go:" in go and "No-go" not in go
    undecided = _panel(render_html(_result({"R-OK": {"pass": 1}, "R-NA": {"na": 2}}, [], rules[2:4])), "upgrade")
    assert "Not decided" in undecided


def test_passes_next_to_not_evaluable_parts_never_read_ok():
    # CERT-EXPIRY on real bundles: the custom certificate checked (pass), the node certificates never (na)
    rules = [_rule("R-PART"), _rule("R-OK")]
    tab = _panel(render_html(_result({"R-PART": {"pass": 1, "na": 1}, "R-OK": {"pass": 2}}, [], rules)), "upgrade")
    rows = dict(re.findall(r"<tr data-c='0' data-urule='([A-Z-]+)'.*?<td><span class='ust ([a-z]+)'", tab))
    assert rows == {"R-PART": "partial", "R-OK": "ok"}
    assert "partly evaluated" in tab and "Not decided" in tab and "Go:" not in tab
    assert "1 check partly evaluated" in tab


def test_a_known_issue_flagged_as_blocker_is_listed(tmp_path):
    path = tmp_path / "site.yaml"
    path.write_text("schema: 1\nentries:\n- {id: KI-SITE-AMD, severity: critical, title: t, condition: "
                    "{kind_present: {kind: HelmChart}}, upgrade_blocker: true}\n")
    tab = _panel(render_html(audit(bundle=extended_bundle(tmp_path), cluster_name="demo", known_issues=str(path))),
                 "upgrade")
    assert "data-urule='KI-SITE-AMD'" in tab and "class='ust blocker'" in tab


def test_current_version_and_upgrade_in_progress_are_escaped():
    f = ClusterFacts(version=H)
    f.set_kind("HarvesterUpgrade", slim_items("HarvesterUpgrade", [
        _upgrade(EVIL, H, "UpgradingNodes", "2026-06-01T00:00:00Z", latest=True, nodes={EVIL: "Upgrading"})]))
    f.upgrade = upgrade_summary(f.kind_items("HarvesterUpgrade"))
    tab = _panel(render_html(_result({}, [], [_rule("R-OK")], cluster=f)), "upgrade")
    assert EVIL not in tab and "&lt;img src=x" in tab and "in progress" in tab


def test_multi_cluster_gives_one_verdict_per_cluster():
    rules = [_rule("R-CRIT")]
    a = _result({"R-CRIT": {"finding": 1}}, [Finding("R-CRIT", "critical", "x", "d")], rules, name="a")
    b = _result({"R-CRIT": {"pass": 1}}, [], rules, name="b")
    a.clusters.append(b.clusters[0])
    tab = _panel(render_html(a), "upgrade")
    assert tab.count("data-scope='0'") == 1 and tab.count("data-scope='1'") == 1
    assert "No-go" in tab and "Go:" in tab


def test_script_routes_the_problems_link_on_its_rule():
    assert "data-prule" in assets.JS and "a.getAttribute('data-prule')" in assets.JS
    assert ".ust.blocker" in assets.CSS
