"""0.13.0 lot A: upgrade readiness rules (scope "cluster"), all flagged upgrade_blocker.

They read the 0.13.0 kinds through ClusterFacts.kind_items(); a kind that was not read (None) makes
the check not evaluable, never a pass. Ages are measured from the capture time of the data
(common.reference_time), so a bundle is judged at the time it was taken."""
import datetime
import re
from collections import defaultdict

from harvester_reports.model import upgrade_summary
from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import counts, parse_json, parse_time, reference_time
from harvester_reports.snapshot import PAUSE_MAP, SHUTDOWN_ON_FAILURE

GH = "https://github.com/harvester/harvester/"
HV_UPGRADE = "https://docs.harvesterhci.io/v1.8/upgrade/index"
PRECHECK = "https://github.com/harvester/upgrade-helpers/blob/main/pre-check/v1.x/check.sh"

UPGRADE_FINAL = ("Succeeded", "Failed")
NODE_DONE = "Succeeded"
NODE_PAUSED = "Node-upgrade paused"
DETAIL_ITEMS = 5  # names listed in a detail before "and N more"


def _txt(value) -> str:
    """A slim string field, "" for an absent or YAML-null value (some bundles write "null")."""
    text = "" if value is None else str(value)
    return "" if text == "null" else text


def _names(items, limit=DETAIL_ITEMS) -> str:
    items = list(items)
    head = ", ".join(items[:limit])
    return head + (" and %d more" % (len(items) - limit) if len(items) > limit else "")


def _age(delta, floor=False) -> str:
    """Hours below two days, else days; rounded, or rounded down for a lower bound ("at least")."""
    hours = delta.total_seconds() / 3600
    value, unit = (hours, "hours") if hours < 48 else (hours / 24, "days")
    return "%d %s" % (int(value), unit) if floor else "%.0f %s" % (value, unit)


def _cond_times(obj):
    """Every parseable lastUpdateTime / lastTransitionTime of an object's conditions."""
    out = []
    for c in (obj.get("status") or {}).get("conditions") or []:
        for key in ("lastUpdateTime", "lastTransitionTime"):
            t = parse_time(_txt(c.get(key)))
            if t:
                out.append(t)
    return out


def _cond(obj, ctype):
    return next((c for c in (obj.get("status") or {}).get("conditions") or [] if c.get("type") == ctype), None)


def _latest_upgrade(cluster):
    """(items, latest slim upgrade or None); items None when the upgrades were not read."""
    items = cluster.kind_items("HarvesterUpgrade")
    if not items:
        return items, None
    name = upgrade_summary(items)["latest"]["name"]
    return items, next(u for u in items if u["metadata"].get("name") == name)


def _state(u) -> str:
    return (u["metadata"].get("labels") or {}).get("harvesterhci.io/upgradeState", "")


def _in_progress(u) -> bool:
    completed = (_cond(u, "Completed") or {}).get("status")
    return _state(u) not in UPGRADE_FINAL and completed not in ("True", "False")


def upgrade_in_progress(cluster):
    """True / False, None when the upgrades were not read."""
    items, u = _latest_upgrade(cluster)
    if items is None:
        return None
    return bool(u and _in_progress(u))


def harvester_version(cluster):
    """The comparable Harvester version (major, minor, patch, release marker), None when unknown or a dev build."""
    from harvester_reports.known_issues import parse_version
    return parse_version(cluster.version) if cluster.version else None


# --- UPGRADE-STALLED ----------------------------------------------------------------------------

def _paused_nodes(u):
    """Nodes of the upgrade held by an administrative pause, sorted."""
    nodes = u["status"].get("nodeStatuses") or {}
    return sorted(n for n, s in nodes.items() if s.get("state") != NODE_DONE
                  and (s.get("state") == NODE_PAUSED or s.get("reason") == "AdministrativelyPaused"))


def _plan_incomplete(p) -> bool:
    """A plan with a Complete condition is judged by it; one without (older system-upgrade-controller) by
    the nodes it still applies to."""
    complete = _cond(p, "Complete")
    if complete is not None:
        return complete.get("status") != "True"
    return bool(p["status"].get("applying"))


def _suspended_pre_drain(cluster, name):
    """0.15.0: names of the suspended pre-drain Jobs of the upgrade (label harvesterhci.io/upgrade and job type
    pre-drain, else the name <upgrade>-pre-drain-<node>) not already Complete or Failed (the controller has
    reacted to those); [] when the Jobs were not read."""
    out = []
    for j in cluster.kind_items("SystemJob") or []:
        meta = j["metadata"]
        labels = meta.get("labels") or {}
        jname = meta.get("name", "")
        if labels.get("harvesterhci.io/upgrade"):
            ours = labels.get("harvesterhci.io/upgrade") == name and labels.get(
                "harvesterhci.io/upgradeJobType") == "pre-drain"
        else:
            ours = jname.startswith(name + "-pre-drain-")
        finished = any(c.get("type") in ("Complete", "Failed") and c.get("status") == "True"
                       for c in (j.get("status") or {}).get("conditions") or [] if isinstance(c, dict))
        if ours and (j.get("spec") or {}).get("suspend") and not finished:
            out.append(jname)
    return sorted(out)


def _upgrade_stalled(vms, cluster, cfg):
    items, u = _latest_upgrade(cluster)
    if items is None:
        return [], counts(n=1)
    if u is None or not _in_progress(u):
        return [], counts(p=1)
    name = u["metadata"].get("name", "")
    plans = [p for p in cluster.kind_items("UpgradePlan") or []
             if (p["metadata"].get("labels") or {}).get("harvesterhci.io/upgrade") == name]
    times = _cond_times(u) + [t for p in plans for t in _cond_times(p)]
    created = parse_time(u["metadata"].get("creationTimestamp"))
    if created:
        times.append(created)
    paused = _paused_nodes(u)
    suspended = _suspended_pre_drain(cluster, name)
    if not times and not paused and not suspended:
        return [], counts(n=1)
    ref = reference_time(cluster)
    last = max(times) if times else None
    base = datetime.timedelta(hours=cfg["upgrade_stall_hours"])
    nodes = u["status"].get("nodeStatuses") or {}
    phase = _state(u) or "unknown"
    limit = base
    if phase == "UpgradingNodes":
        # the conditions do not move while the nodes are upgraded one by one: allow time per node
        limit = max(base, datetime.timedelta(hours=cfg["upgrade_stall_hours_per_node"] * max(1, len(nodes))))
    stuck_plans = []
    for p in plans:
        if not _plan_incomplete(p):
            continue
        pt = _cond_times(p) or ([created] if created else [])
        if pt and ref - max(pt) > limit:
            stuck_plans.append(p["metadata"].get("name", ""))
    stalled = last is not None and ref - last > limit
    # a pause during an upgrade is abnormal (maintainer decision): critical whatever its age
    if not stalled and not stuck_plans and not paused and not suspended:
        return [], counts(p=1)
    pending = {n: s for n, s in nodes.items() if s.get("state") != NODE_DONE}
    active = sorted(n for n in pending if n not in paused)
    if stalled:
        head = "no progress for %s (last change %s)" % (_age(ref - last), last.strftime("%Y-%m-%d %H:%M"))
    elif last is not None:
        head = "last change %s ago" % _age(ref - last)
    else:
        head = "no timestamp on the upgrade"
    parts = ["upgrade %s to %s in phase %s, %s" % (name, u["spec"].get("version") or "?", phase, head)]
    if paused:
        changed = parse_time(u["metadata"].get("pauseMapChanged"))
        age = "paused for at least %s (node pause map last changed %s)" % (
            _age(ref - changed, floor=True), changed.strftime("%Y-%m-%d %H:%M")) if changed else "pause age unknown"
        parts.append("held by node(s) paused by the administrator: %s, %s; the upgrade cannot finish until they "
                     "are unpaused" % (_names(paused), age))
    if suspended:
        parts.append("pre-drain Job %s is suspended (spec.suspend true): the controller waits for it to complete "
                     "and the upgrade never moves on; set spec.suspend back to false on the same Job and never "
                     "delete it (it is not recreated)" % _names(suspended))
    if active and (stalled or stuck_plans):
        parts.append("nodes not done: %s" % _names("%s (%s)" % (n, pending[n].get("state") or "no state")
                                                  for n in active))
    if stuck_plans:
        parts.append("upgrade plans not complete: %s" % _names(stuck_plans))
    if nodes and not pending:
        parts.append("every node reports Succeeded but the upgrade did not complete")
    return [Finding("UPGRADE-STALLED", "critical", "upgrade/" + name, "; ".join(parts))], counts(f=1)


# --- CLUSTER-RECONCILE-PAUSED -------------------------------------------------------------------

def _reconcile_paused(vms, cluster, cfg):
    findings, c = [], counts()
    running = upgrade_in_progress(cluster)
    for kind, label in (("CapiCluster", "clusters.cluster.x-k8s.io"), ("FleetCluster", "clusters.fleet.cattle.io")):
        items = cluster.kind_items(kind)
        local = next((x for x in items or [] if x["metadata"].get("name") == "local"
                      and x["metadata"].get("namespace") == "fleet-local"), None)
        if local is None:
            c["na"] += 1  # not read, or no local cluster object: nothing to judge
            continue
        if not local["spec"].get("paused"):
            c["pass"] += 1
            continue
        c["finding"] += 1
        findings.append(Finding(
            "CLUSTER-RECONCILE-PAUSED", "critical" if running else "warning", "%s/fleet-local/local" % label,
            "spec.paused is true: the local cluster is not reconciled%s" % (
                ", and the upgrade in progress waits on it without an error" if running
                else "; an upgrade started now stalls at its manifests phase")))
    return findings, c


# --- CERT-EXPIRY --------------------------------------------------------------------------------

CERT_REASONS = ("CertificateExpirationWarning", "CACertificateExpirationWarning")
CERT_DATE_RE = re.compile(r"(expired|will expire within \d+ days) at (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(Z|[+-]\d\d:\d\d)?")


def _cert_dates(message):
    """[(expired keyword?, aware datetime)] read from an RKE2 certmonitor event message."""
    out = []
    for word, stamp, zone in CERT_DATE_RE.findall(message or ""):
        when = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S")
        offset = datetime.timedelta(0)
        if zone and zone != "Z":
            sign = 1 if zone[0] == "+" else -1
            offset = sign * datetime.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
        out.append((word == "expired", (when - offset).replace(tzinfo=datetime.timezone.utc)))
    return out


def _cert_expiry(vms, cluster, cfg):
    findings, c = [], counts()
    ref = reference_time(cluster)
    warn = datetime.timedelta(days=cfg["cert_expiry_warn_days"])

    def grade(when):
        if when <= ref:
            return "critical"
        return "warning" if when - ref <= warn else None

    events = cluster.all_warning_events()
    namespaces = cluster.event_namespaces
    if events is None or (namespaces is not None and "default" not in namespaces):
        c["na"] += 1  # the certmonitor writes its events in the default namespace
    else:
        by_node = defaultdict(list)
        for ev in events:
            if ev.get("reason") in CERT_REASONS:
                by_node[ev.get("name") or "?"].append(ev)
        if not by_node:
            # events live about an hour in the API: no warning seen proves nothing
            c["na"] += 1
        for node in sorted(by_node):
            evs = by_node[node]
            dates = [d for ev in evs for d in _cert_dates(ev.get("message"))]
            last = max(ev.get("last") or "" for ev in evs)[:16].replace("T", " ")
            ca = any(ev.get("reason") == CERT_REASONS[1] for ev in evs)
            if dates:
                soonest = min(w for _, w in dates)
                severity = "critical" if any(e for e, _ in dates) else grade(soonest)
                what = "expired at" if soonest <= ref else "expires on"
                detail = "%s certificate %s %s (event of %s)" % (
                    "a CA" if ca else "a node", what, soonest.strftime("%Y-%m-%d"), last or "unknown time")
            else:
                severity = "warning"
                detail = "%s (expiry date not readable in the event of %s)" % (
                    evs[0].get("reason"), last or "unknown time")
            if severity is None:
                c["pass"] += 1
                continue
            c["finding"] += 1
            findings.append(Finding("CERT-EXPIRY", severity, "node/" + node, detail + ": " +
                                    (evs[0].get("message") or "")[:160]))
    ssl = cluster.ssl_certificate
    if ssl is None or (ssl.get("set") and not ssl.get("readable")):
        c["na"] += 1
    elif not ssl.get("set"):
        c["pass"] += 1  # no custom certificate: Harvester's own one is renewed by its listener
    else:
        when = parse_time(ssl.get("not_after"))
        severity = grade(when) if when else None
        if when is None:
            c["na"] += 1
        elif severity is None:
            c["pass"] += 1
        else:
            c["finding"] += 1
            findings.append(Finding("CERT-EXPIRY", severity, "settings/ssl-certificates",
                                    "the UI and API certificate %s %s" % (
                                        "expired on" if when <= ref else "expires on", when.strftime("%Y-%m-%d"))))
    return findings, c


# --- MANAGEDCHART-NOT-READY ---------------------------------------------------------------------

def _bundle_state(summary) -> str:
    counters = ", ".join("%s %d" % (k, v) for k, v in summary.items()
                         if isinstance(v, int) and v and k not in ("desiredReady", "ready"))
    res = _names("%s %s" % (r.get("name"), r.get("bundleState")) for r in summary.get("nonReadyResources") or [])
    return "ready %s of %s%s%s" % (summary.get("ready", "?"), summary.get("desiredReady", "?"),
                                   ", " + counters if counters else "", "; not ready: " + res if res else "")


def _managedchart(vms, cluster, cfg):
    items = cluster.kind_items("FleetBundle")
    if items is None:
        return [], counts(n=1)
    severity = "critical" if upgrade_in_progress(cluster) else "warning"
    findings, c = [], counts()
    mcc = next((b for b in items if b["metadata"].get("name") == "mcc-harvester"
                and b["metadata"].get("namespace") == "fleet-local"), None)
    if mcc is None:
        c["na"] += 1
    else:
        s = mcc["status"].get("summary") or {}
        extra = any(isinstance(v, int) and v for k, v in s.items() if k not in ("desiredReady", "ready"))
        # the official pre-check wants exactly {desiredReady: 1, ready: 1}
        if s.get("desiredReady") == 1 and s.get("ready") == 1 and not extra:
            c["pass"] += 1
        else:
            c["finding"] += 1
            findings.append(Finding("MANAGEDCHART-NOT-READY", severity, "bundle/fleet-local/mcc-harvester",
                                    "Harvester managed chart bundle %s" % _bundle_state(s)))
    for b in items:
        name, ns = b["metadata"].get("name", ""), b["metadata"].get("namespace", "")
        if name == "mcc-harvester" or not b["spec"].get("helm"):
            continue
        s = b["status"].get("summary") or {}
        # pre-check: a Helm bundle with ready == 0; one that targets no cluster (desiredReady 0) is not
        # "not ready", it has nothing to deploy
        if s.get("ready") == 0 and s.get("desiredReady") != 0:
            c["finding"] += 1
            findings.append(Finding("MANAGEDCHART-NOT-READY", severity, "bundle/%s/%s" % (ns, name),
                                    "Helm bundle %s" % _bundle_state(s)))
        else:
            c["pass"] += 1
    return findings, c


# --- LONGHORN-EXPANSION-ERROR -------------------------------------------------------------------

def _int(value):
    text = _txt(value)
    return int(text) if text.isdigit() else None


def _expansion_error(vms, cluster, cfg):
    engines = cluster.kind_items("LonghornEngine")
    if engines is None:
        return [], counts(n=1)
    if not engines:
        return [], counts(p=1)  # no volume
    running = upgrade_in_progress(cluster)
    by_volume = defaultdict(list)
    for e in engines:
        by_volume[_txt(e["spec"].get("volumeName")) or e["metadata"].get("name", "")].append(e)
    findings, c = [], counts()
    for vol in sorted(by_volume):
        bad = [e for e in by_volume[vol] if _txt(e["status"].get("lastExpansionError")).strip()]
        if not bad:
            continue
        e = max(bad, key=lambda x: _txt(x["status"].get("lastExpansionFailedAt")))
        want, have = _int(e["spec"].get("volumeSize")), _int(e["status"].get("currentSize"))
        shrink = want is not None and have is not None and want < have
        failed_at = _txt(e["status"].get("lastExpansionFailedAt"))
        detail = "engine %s: %s%s%s" % (
            e["metadata"].get("name", ""), _txt(e["status"].get("lastExpansionError"))[:200],
            " (failed at %s)" % failed_at[:16].replace("T", " ") if failed_at else "",
            "; requested size %d is below the current size %d" % (want, have) if shrink else "")
        c["finding"] += 1
        findings.append(Finding("LONGHORN-EXPANSION-ERROR", "critical" if shrink or running else "warning",
                                "volume/" + vol, detail))
    if not findings:
        c["pass"] = 1  # one cluster-level pass, like the other cluster rules
    return findings, c


# --- CRD-ORPHANED-KNOWN -------------------------------------------------------------------------

# CRDs shipped by the harvester-crd chart from a given version: present earlier, or without Helm
# ownership, they make the harvester-crd bundle fail during an upgrade (PR 9925, v1.8.0)
KNOWN_CRDS = {"volumeremotebackups.harvesterhci.io": (1, 8, 0), "volumeremoterestores.harvesterhci.io": (1, 8, 0)}


def _crd_orphaned(vms, cluster, cfg):
    crds = cluster.kind_items("CustomResourceDefinition")
    if crds is None:
        return [], counts(n=1)
    present = {x["metadata"].get("name"): x for x in crds if x["metadata"].get("name") in KNOWN_CRDS}
    version = harvester_version(cluster)
    _, u = _latest_upgrade(cluster)
    from harvester_reports.known_issues import parse_version
    target = parse_version(u["spec"].get("version")) if u and _in_progress(u) else None
    findings, c = [], counts()
    for name in sorted(KNOWN_CRDS):
        crd = present.get(name)
        if crd is None:
            c["pass"] += 1
            continue
        meta = crd["metadata"]
        owned = ((meta.get("labels") or {}).get("app.kubernetes.io/managed-by") == "Helm"
                 and (meta.get("annotations") or {}).get("meta.helm.sh/release-name") == "harvester-crd")
        since = KNOWN_CRDS[name]
        notes = []
        if not owned:
            notes.append("not owned by the harvester-crd Helm release")
        if version is not None and version[:3] < since and not (target and target[:3] >= since):
            notes.append("present on Harvester %s, before v%s which ships it" % (cluster.version, ".".join(map(str, since))))
        if notes:
            c["finding"] += 1
            findings.append(Finding("CRD-ORPHANED-KNOWN", "warning", "crd/" + name, "; ".join(notes)))
        elif version is None:
            c["na"] += 1  # owned, but the version it must be compared with is unknown
        else:
            c["pass"] += 1
    return findings, c


# --- HARVESTER-DEV-BUILD ------------------------------------------------------------------------

# strict semantic version, as go-common's version package reads it (Masterminds StrictNewVersion)
_ID = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
STRICT_SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-%s(?:\.%s)*)?"
                              r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$" % (_ID, _ID))


def is_dev_version(text) -> bool:
    s = str(text or "").strip()
    return not STRICT_SEMVER_RE.match(s[1:] if s.startswith("v") else s)


def _dev_build(vms, cluster, cfg):
    version = (cluster.version or "").strip()
    if not version:
        return [], counts(n=1)
    if not is_dev_version(version):
        return [], counts(p=1)
    return [Finding("HARVESTER-DEV-BUILD", "warning", "settings/server-version",
                    "server version %s is not a semantic version (a development build): an upgrade to a release "
                    "is refused (upgrading from dev versions to non-dev versions is prohibited)" % version)], counts(f=1)


# --- SYSTEM-PODS-UNHEALTHY ----------------------------------------------------------------------

CORE_KUBEVIRT = ("virt-api", "virt-controller", "virt-handler", "virt-operator")
HARVESTER_OWNER_RE = re.compile(r"^harvester(-webhook)?-[0-9a-f]{6,10}$")
# 0.14.0: without them no volume can be attached, provisioned, expanded or snapshotted
LONGHORN_CSI_APPS = ("csi-attacher", "csi-provisioner", "csi-resizer", "csi-snapshotter", "longhorn-csi-plugin",
                     "longhorn-driver-deployer")


def _core(pod) -> bool:
    meta = pod["metadata"]
    labels = meta.get("labels") or {}
    owner = (meta.get("ownerReferences") or [{}])[0].get("name", "")
    if labels.get("longhorn.io/component") == "instance-manager" or labels.get("app") == "longhorn-manager":
        return True
    if meta.get("namespace") == "longhorn-system" and labels.get("app") in LONGHORN_CSI_APPS:
        return True
    if labels.get("kubevirt.io") in CORE_KUBEVIRT:
        return True
    return meta.get("namespace") == "harvester-system" and bool(HARVESTER_OWNER_RE.match(owner))


def _restarts(pod) -> int:
    return sum(x.get("restartCount", 0) for x in pod["status"].get("containerStatuses") or [])


def _rolling_out(pod, now, min_age) -> bool:
    """A pod created less than min_age before the capture that never restarted: being rolled out at
    capture time, left out (N5). Unknown creation time: counted."""
    created = parse_time(pod["metadata"].get("creationTimestamp"))
    return created is not None and now - created < min_age and not _restarts(pod)


def _system_pods(vms, cluster, cfg):
    pods = cluster.kind_items("SystemPod")
    if not pods:
        return [], counts(n=1)  # not read; a cluster without any system pod means they were not collected
    now = reference_time(cluster)
    min_age = datetime.timedelta(minutes=cfg.get("system_pods_min_age_minutes", 5))
    by_ns, bad = defaultdict(int), defaultdict(list)
    for p in pods:
        ns = p["metadata"].get("namespace", "")
        by_ns[ns] += 1
        ready = p["status"].get("ready") or {}
        # the official pre-check predicate: Ready False with a reason other than PodCompleted
        if ready.get("status") == "False" and ready.get("reason") != "PodCompleted" \
                and not _rolling_out(p, now, min_age):
            bad[ns].append(p)
    findings, c = [], counts()
    for ns in sorted(by_ns):
        if not bad[ns]:
            c["pass"] += 1
            continue
        items = []
        for p in sorted(bad[ns], key=lambda x: (not _core(x), x["metadata"].get("name", ""))):
            restarts = _restarts(p)
            items.append("%s (%s%s%s)" % (p["metadata"].get("name", ""), p["status"].get("ready", {}).get("reason") or
                                          p["status"].get("phase") or "not ready",
                                          ", %d restarts" % restarts if restarts else "",
                                          ", core" if _core(p) else ""))
        severity = "critical" if any(_core(p) for p in bad[ns]) else "warning"
        c["finding"] += 1
        findings.append(Finding("SYSTEM-PODS-UNHEALTHY", severity, "namespace/" + ns,
                                "%d pod(s) not Ready: %s" % (len(items), _names(items))))
    return findings, c


# --- INGRESS-NGINX-LEFTOVER ---------------------------------------------------------------------

def _ingress_leftover(vms, cluster, cfg):
    charts, classes = cluster.kind_items("HelmChart"), cluster.kind_items("IngressClass")
    if charts is None and classes is None:
        return [], counts(n=1)
    version = harvester_version(cluster)
    if version is None:
        return [], counts(n=1)
    if version[:3] < (1, 9, 0):
        return [], counts(p=1)  # ingress-nginx is the expected controller before 1.9.0
    chart_names = {x["metadata"].get("name") for x in charts or []}
    class_names = {x["metadata"].get("name") for x in classes or []}
    nginx = sorted(["HelmChart rke2-ingress-nginx"] * ("rke2-ingress-nginx" in chart_names)
                   + ["IngressClass nginx"] * ("nginx" in class_names))
    traefik = "rke2-traefik" in chart_names or "traefik" in class_names
    if not nginx or not traefik:
        # with one side not read, the leftover could be on that side
        return [], counts(n=1) if charts is None or classes is None else counts(p=1)
    running = upgrade_in_progress(cluster)
    return [Finding("INGRESS-NGINX-LEFTOVER", "warning" if running else "critical", "ingress/rke2-ingress-nginx",
                    "Harvester %s runs Traefik but %s is still present: both controllers bind ports 80 and 443%s"
                    % (cluster.version, " and ".join(nginx),
                       " (an upgrade is in progress: it may still remove it)" if running else ""))], counts(f=1)


# --- UPGRADE-CLEANUP-PENDING --------------------------------------------------------------------

def _cleanup_pending(vms, cluster, cfg):
    items, u = _latest_upgrade(cluster)
    if items is None:
        return [], counts(n=1)
    if u is None or _in_progress(u):
        return [], counts(p=1)  # nothing completed, or the cleanup is not due yet
    label = (u["metadata"].get("labels") or {}).get("harvesterhci.io/upgradeCleanup")
    if label is None:
        return [], counts(n=1)  # older versions do not set the cleanup label
    if label == "Succeeded":
        return [], counts(p=1)
    done = _cond(u, "Completed") or {}
    when = parse_time(_txt(done.get("lastUpdateTime")) or _txt(done.get("lastTransitionTime")))
    if when is None:
        return [], counts(n=1)
    ref = reference_time(cluster)
    if ref - when <= datetime.timedelta(hours=cfg["upgrade_cleanup_grace_hours"]):
        return [], counts(p=1)
    name = u["metadata"].get("name", "")
    return [Finding("UPGRADE-CLEANUP-PENDING", "warning", "upgrade/" + name,
                    "upgrade %s to %s ended %s (%s ago) but its cleanup label is still %s: the upgrade repository "
                    "and old images were not removed" % (name, u["spec"].get("version") or "?", _state(u) or "?",
                                                         _age(ref - when), label or "empty"))], counts(f=1)


# --- UPGRADE-PAUSE-NOT-APPLIED ------------------------------------------------------------------

def _pause_not_applied(vms, cluster, cfg):
    items, u = _latest_upgrade(cluster)
    if items is None:
        return [], counts(n=1)
    if u is None or not _in_progress(u):
        return [], counts(p=1)
    value = cluster.setting("harvester", "upgrade-config")
    if value is None:
        return [], counts(n=1)
    conf = parse_json(value) if value.strip() else {}
    if not isinstance(conf, dict):
        return [], counts(n=1)
    strategy = ((conf.get("nodeUpgradeOption") or {}).get("strategy") or {}) \
        if isinstance(conf.get("nodeUpgradeOption"), dict) else {}
    strategy = strategy if isinstance(strategy, dict) else {}
    mode, nodes = str(strategy.get("mode") or ""), [str(n) for n in strategy.get("pauseNodes") or []]
    annotations = u["metadata"].get("annotations") or {}
    parts = []
    # Harvester writes the pause map at creation only in manual mode, for the listed nodes that exist (all
    # nodes when none is listed); pauseNodes alone, or naming only missing nodes, never gives a map.
    known = {n.get("name") for n in cluster.nodes}
    listed_exist = not nodes or not known or any(n in known for n in nodes)
    if mode == "manual" and listed_exist and PAUSE_MAP not in annotations:
        parts.append("upgrade-config asks for manual mode%s but the upgrade has no %s annotation: the setting was "
                     "changed after the upgrade started and no node will be paused" % (
                         " with pauseNodes " + _names(nodes) if nodes else "", PAUSE_MAP))
    frozen = annotations.get(SHUTDOWN_ON_FAILURE)
    wanted = conf.get("shutdownVMOnMigrationFailure") is True
    if frozen in ("true", "false") and (frozen == "true") != wanted:
        parts.append("upgrade-config has shutdownVMOnMigrationFailure %s but the upgrade keeps %s (annotation %s): "
                     "this upgrade uses %s" % (str(wanted).lower(), frozen, SHUTDOWN_ON_FAILURE, frozen))
    if not parts:
        return [], counts(p=1)
    return [Finding("UPGRADE-PAUSE-NOT-APPLIED", "warning", "upgrade/" + u["metadata"].get("name", ""),
                    "; ".join(parts))], counts(f=1)


UPGRADE_RULES = [
    Rule("UPGRADE-STALLED", "Harvester upgrade stalled", "critical", "cluster",
         "The latest Harvester upgrade is neither Succeeded nor Failed and nothing moved for longer than "
         "upgrade_stall_hours (upgrade_stall_hours_per_node per node while the nodes are upgraded): no "
         "condition, node or upgrade plan change. An upgrade plan without a Complete condition (older "
         "system-upgrade-controller) is judged by the nodes it still applies to. An upgrade in progress held "
         "by nodes paused by the administrator (Node-upgrade paused) is critical whatever the pause age: the "
         "upgrade cannot finish while they are paused; the finding names them and how long they have been "
         "paused at least (the last write of the node pause map, from the managed fields of a bundle; unknown "
         "in live mode). A pre-drain Job of the upgrade suspended by hand (spec.suspend true, in the Jobs of "
         "harvester-system), not already complete or failed, is critical whatever its age too: the controller only reacts to a complete or failed "
         "Job, so the upgrade waits forever. A stall usually comes from a paused local cluster, expired "
         "certificates, a VM that cannot move or an image pull.",
         "Read the upgrade log and the nodes not done; check CLUSTER-RECONCILE-PAUSED, CERT-EXPIRY, "
         "MANAGEDCHART-NOT-READY and the drain blockers, fix the cause, or resume the paused nodes. For a "
         "suspended pre-drain Job, set spec.suspend back to false on the same Job (its steps can run again "
         "safely); never delete it: it is created only once per node and the node would stay in Pre-draining.",
         False, [HV_UPGRADE, GH + "pull/9512", GH + "issues/8240", GH + "issues/8203", GH + "issues/3863"],
         check_fleet=_upgrade_stalled, upgrade_blocker=True),
    Rule("CLUSTER-RECONCILE-PAUSED", "Local cluster reconciliation paused", "warning", "cluster",
         "clusters.cluster.x-k8s.io/local (or clusters.fleet.cattle.io/local) in fleet-local has spec.paused "
         "set: an upgrade stalls at its manifests phase without any error on the Upgrade object, and the "
         "automatic certificate rotation stops. Critical while an upgrade is in progress.",
         "Unless a documented procedure is running, clear spec.paused on the local cluster objects.",
         False, [GH + "issues/10713", "https://github.com/harvester/upgrade-helpers/pull/47"],
         check_fleet=_reconcile_paused, upgrade_blocker=True),
    Rule("CERT-EXPIRY", "Certificate expired or about to expire", "critical", "cluster",
         "RKE2 CertificateExpirationWarning (or CACertificateExpirationWarning) node events give the expiry of "
         "a node or CA certificate, and the ssl-certificates setting holds the UI and API certificate. "
         "Expired is critical, within cert_expiry_warn_days a warning. Expired certificates stall an upgrade "
         "(waiting for the local cluster to be provisioned). Events live about an hour: none seen is not "
         "evaluable, never a pass.",
         "Restart rke2 on the node (or rotate the certificates) and renew the ssl-certificates certificate "
         "before the upgrade; enable auto-rotate-rke2-certs.",
         False, [GH + "issues/3863", GH + "pull/4985", GH + "issues/10407", GH + "issues/9537"],
         check_fleet=_cert_expiry, upgrade_blocker=True),
    Rule("MANAGEDCHART-NOT-READY", "Managed chart bundle not ready", "warning", "cluster",
         "The fleet bundle mcc-harvester is not exactly ready 1 of 1, or a Helm bundle that targets a cluster "
         "has none ready (a bundle with no target, desiredReady 0, has nothing to deploy): the "
         "official pre-checks Harvester-Bundles and Helm-Bundles fail, and an upgrade waits on the "
         "ManagedChart. A Modified state often means an object of the chart was edited by hand. Critical "
         "while an upgrade is in progress.",
         "Look at the non-ready resources of the bundle; revert manual edits, or put the change in the "
         "ManagedChart values.",
         False, [GH + "issues/8655", GH + "pull/8567", GH + "issues/8240", PRECHECK],
         check_fleet=_managedchart, upgrade_blocker=True),
    Rule("LONGHORN-EXPANSION-ERROR", "Longhorn volume expansion error", "warning", "cluster",
         "An engine has status.lastExpansionError set: the volume expansion failed and the volume stays "
         "blocked, which can block an upgrade. Critical when the requested size is below the current size "
         "(the expansion can neither finish nor be cancelled) or while an upgrade is in progress.",
         "Read the error, retry the expansion to a size at least the current one, or cancel it as Longhorn "
         "documents; do not start an upgrade with the volume in this state.",
         False, ["https://github.com/longhorn/longhorn/issues/5513", "https://github.com/longhorn/longhorn/issues/9466"],
         check_fleet=_expansion_error, upgrade_blocker=True),
    Rule("CRD-ORPHANED-KNOWN", "Known CRD present too early or without its Helm owner", "warning", "cluster",
         "volumeremotebackups and volumeremoterestores (harvesterhci.io) come with the harvester-crd chart of "
         "v1.8.0. Present on an older version, or without the harvester-crd Helm ownership, they make the "
         "harvester-crd bundle fail during the upgrade.",
         "Check that nothing uses them, delete them and rerun the pre-check before the upgrade.",
         False, [GH + "pull/9925", GH + "pull/8567"], check_fleet=_crd_orphaned, upgrade_blocker=True),
    Rule("HARVESTER-DEV-BUILD", "Harvester development build", "warning", "cluster",
         "The server-version setting is not a semantic version (v1.2-head, a commit hash): Harvester treats "
         "it as a development build and refuses an upgrade to a release.",
         "Reinstall from a release, or upgrade only to another development build on a test cluster.",
         False, ["https://github.com/harvester/go-common/blob/main/version/version.go",
                 GH + "blob/master/pkg/upgradehelper/versionguard/version.go"],
         check_fleet=_dev_build, upgrade_blocker=True),
    Rule("SYSTEM-PODS-UNHEALTHY", "System pods not Ready", "warning", "cluster",
         "Pods of the system namespaces whose Ready condition is False for a reason other than PodCompleted, "
         "the predicate of the official Pod-Status pre-check. One finding per namespace; critical when a "
         "core component is among them (Longhorn instance manager, manager or CSI pods, Harvester, KubeVirt "
         "virt-*): without the Longhorn CSI pods no volume can be attached. A pod younger than "
         "system_pods_min_age_minutes (5) that never restarted is left out (rolled out at capture time). Like "
         "the pre-check, it does not see a pod with no Ready condition at all (Pending, unschedulable): look "
         "at those by hand.",
         "Find why each pod is not Ready (events, logs, restarts) and fix it before the upgrade.",
         False, [PRECHECK], check_fleet=_system_pods, upgrade_blocker=True),
    Rule("INGRESS-NGINX-LEFTOVER", "ingress-nginx left next to Traefik", "critical", "cluster",
         "From Harvester 1.9.0 the RKE2 ingress controller is Traefik. An rke2-ingress-nginx chart or nginx "
         "ingress class still present next to Traefik means the switch did not finish: both controllers "
         "want ports 80 and 443 and the UI can become unreachable. A warning while an upgrade is in progress. "
         "Not evaluable when one of the HelmChart or IngressClass lists was not read and the other shows no "
         "leftover.",
         "Finish the removal of rke2-ingress-nginx (its HelmChart, DaemonSet and ingress class) as the "
         "upgrade would.",
         False, [GH + "issues/10067", GH + "pull/10074", GH + "issues/12363"],
         check_fleet=_ingress_leftover, upgrade_blocker=True),
    Rule("UPGRADE-CLEANUP-PENDING", "Upgrade cleanup not finished", "warning", "cluster",
         "The latest upgrade ended more than upgrade_cleanup_grace_hours ago but its "
         "harvesterhci.io/upgradeCleanup label is still Pending: the upgrade repository and old images were "
         "not removed, and the next upgrade can trip on them. Not evaluable on versions that do not set the "
         "label.",
         "Read the harvester controller log for the cleanup error (for example a missing default storage "
         "class) and fix it.",
         False, [GH + "issues/8934", GH + "blob/master/pkg/controller/master/upgrade/upgrade_controller.go"],
         check_fleet=_cleanup_pending, upgrade_blocker=True),
    Rule("UPGRADE-PAUSE-NOT-APPLIED", "Upgrade setting changed after the upgrade started", "warning", "cluster",
         "Harvester reads the upgrade-config setting once, when the Upgrade object is created: in manual mode it "
         "copies the listed nodes that exist (all nodes when none is listed) into the "
         "harvesterhci.io/node-upgrade-pause-map annotation (pauseNodes is ignored in auto mode), and the "
         "shutdownVMOnMigrationFailure option is frozen into the harvesterhci.io/shutdown-vm-on-migration-failure "
         "annotation when the nodes start. Only the annotations count afterwards. While an upgrade is in progress, "
         "a setting in manual mode, naming at least one existing node or none, on an upgrade without the pause "
         "map, or a "
         "shutdownVMOnMigrationFailure that differs from its annotation, means the change has no effect on this "
         "upgrade: the nodes are not paused, and VMs are or are not shut down as the annotation says.",
         "To pause nodes that have not reached their pre-drain yet, write the pause map annotation on the Upgrade "
         "object (kubectl annotate upgrades.harvesterhci.io <name> -n harvester-system "
         "harvesterhci.io/node-upgrade-pause-map='{\"<node>\":\"pause\"}'); a node already in Pre-draining "
         "cannot be paused. Resume with \"unpause\". The setting applies to the next upgrade.",
         False, ["https://docs.harvesterhci.io/v1.9/upgrade/index", GH + "blob/v1.9.1/pkg/webhook/resources/"
                 "upgrade/mutator.go"], check_fleet=_pause_not_applied, upgrade_blocker=True),
]
