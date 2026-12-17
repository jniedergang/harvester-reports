"""0.13.0 lot B: Longhorn integrity rules (engines, replicas, attachments, backing images, instance
managers, storage network, backup target, RWX exports).

Every rule reads the slim 0.13.0 kinds through ClusterFacts.kind_items (None: not read, so na, never
pass). A large cluster has hundreds of volumes: a rule reports one finding per signal, whose detail
lists the first longhorn_detail_max_volumes volumes and how many there are in all.
"""
import datetime
import re

from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import counts, parse_time, reference_time

LH_ENGINES_6642 = "https://github.com/longhorn/longhorn/issues/6642"
HV_ENGINES_7679 = "https://github.com/harvester/harvester/issues/7679"
LH_STRAY_14798 = "https://github.com/longhorn/longhorn/issues/14798"
LH_STRAY_7833 = "https://github.com/longhorn/longhorn/issues/7833"
LH_ORPHAN_6764 = "https://github.com/longhorn/longhorn/issues/6764"
HV_ORPHAN_7325 = "https://github.com/harvester/harvester/issues/7325"
LH_ORPHAN_11605 = "https://github.com/longhorn/longhorn/issues/11605"
LH_IM_PDB_12821 = "https://github.com/longhorn/longhorn/issues/12821"
HV_UI_TICKET_6264 = "https://github.com/harvester/harvester/issues/6264"
LH_MIGRATION_11479 = "https://github.com/longhorn/longhorn/issues/11479"
LH_MIGRATION_14153 = "https://github.com/longhorn/longhorn/issues/14153"
LH_TICKET_10258 = "https://github.com/longhorn/longhorn/issues/10258"
HV_BACKING_10453 = "https://github.com/harvester/harvester/issues/10453"
LH_BACKING_11455 = "https://github.com/longhorn/longhorn/issues/11455"
LH_STORAGE_NET = "https://longhorn.io/docs/1.10.0/advanced-resources/deploy/storage-network/"
HV_RWX_NET_10082 = "https://github.com/harvester/harvester/pull/10082"
LH_STORAGE_NET_7017 = "https://github.com/longhorn/longhorn/issues/7017"
HV_BACKUP_TARGET = "https://docs.harvesterhci.io/v1.8/vm/backup-restore"
LH_REBUILD_13914 = "https://github.com/longhorn/longhorn/issues/13914"
LH_REBUILD_12969 = "https://github.com/longhorn/longhorn/issues/12969"
LH_REBUILD_13629 = "https://github.com/longhorn/longhorn/issues/13629"
HV_NFS_12081 = "https://github.com/harvester/harvester/issues/12081"
HV_NFS_9806 = "https://github.com/harvester/harvester/issues/9806"
LH_IM_PROBE_9851 = "https://github.com/longhorn/longhorn/issues/9851"
LH_IM_PROBE_PR = "https://github.com/longhorn/longhorn-manager/pull/3339"
KV_HOTPLUG_DOC = "https://kubevirt.io/user-guide/storage/hotplug_volumes/"

FAILED_COPY_STATES = ("failed", "failed-and-cleanup", "unknown")
# Longhorn settings that carry a storage network: storage-network, and the RWX one under both names
# (storage-network-for-rwx-volume-enabled was replaced upstream by endpoint-network-for-rwx-volume)
LONGHORN_NETWORK_SETTINGS = ("storage-network", "storage-network-for-rwx-volume-enabled",
                             "endpoint-network-for-rwx-volume")
HARVESTER_NETWORK_SETTINGS = ("storage-network", "rwx-network")
URL_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{0,15})://\S+")


def _v(value) -> str:
    """A string field: "" for None and for the "null" text some bundles write."""
    text = "" if value is None else str(value)
    return "" if text == "null" else text


def _name(o) -> str:
    return _v((o.get("metadata") or {}).get("name"))


def _redact(text) -> str:
    """A message without the URLs it may carry (endpoint, bucket, credentials): the scheme only."""
    return URL_RE.sub(lambda m: m.group(1) + "://...", _v(text))


def _listing(items, cfg) -> str:
    """The first longhorn_detail_max_volumes entries joined, and how many more."""
    limit = max(1, int(cfg.get("longhorn_detail_max_volumes", 10)))
    head = "; ".join(items[:limit])
    return head + ("; and %d more" % (len(items) - limit) if len(items) > limit else "")


def _cordoned(cluster) -> set:
    return {n.get("name") for n in cluster.nodes if n.get("unschedulable")}


def _upgrade_in_progress(cluster) -> bool:
    latest = (cluster.upgrade or {}).get("latest") or {}
    return bool(latest.get("in_progress"))


def _result(findings, gap=False):
    """Counts of a cluster-level rule: its findings, else one pass, plus one na when part of the data was missing."""
    return findings, counts(f=len(findings), n=1 if gap else 0, p=1 if not findings and not gap else 0)


# --- LONGHORN-MULTIPLE-ACTIVE-ENGINES ----------------------------------------------------------

def _multiple_active_engines(vms, cluster, cfg):
    engines = cluster.kind_items("LonghornEngine")
    if engines is None:
        return [], counts(n=1)
    active = {}
    for e in engines:
        spec = e.get("spec") or {}
        if spec.get("active") is True and _v(spec.get("volumeName")):
            active.setdefault(spec["volumeName"], []).append(e)
    bad = sorted((vol, es) for vol, es in active.items() if len(es) > 1)
    findings = []
    if bad:
        items = ["%s (%s)" % (vol, ", ".join("%s on %s" % (_name(e), _v(e["spec"].get("nodeID")) or "no node")
                                              for e in sorted(es, key=_name))) for vol, es in bad]
        findings.append(Finding("LONGHORN-MULTIPLE-ACTIVE-ENGINES", "critical", "longhorn/engines",
                                "%d volume(s) with more than one active engine: %s" % (len(bad), _listing(items, cfg))))
    stray, gap = _stray_engines(engines, cluster.kind_items("LonghornVolume"), reference_time(cluster),
                                datetime.timedelta(minutes=cfg["longhorn_stray_engine_min_minutes"]))
    if stray:
        blocked = [x for x in stray if x[2]]
        items = ["%s (engine %s inactive, stopped, without a node%s)" % (
            vol, ", ".join(names), "; engine upgrade waiting: %s -> %s" % up if up else "") for vol, names, up in stray]
        findings.append(Finding(
            "LONGHORN-MULTIPLE-ACTIVE-ENGINES", "critical" if blocked else "warning", "longhorn/stray-engines",
            "%d volume(s) with an extra engine left by a migration while no migration is requested or running%s: %s"
            % (len(stray), ", %d of them blocking their engine upgrade (and any migration) for good" % len(blocked)
               if blocked else "", _listing(items, cfg))))
    return _result(findings, gap=gap and not findings)


def _stray(e, ref, min_age) -> bool:
    """Inactive, stopped, without a node, not being deleted, and older than min_age (an engine without a creation
    time is not reported)."""
    meta = e.get("metadata") or {}
    created = parse_time(_v(meta.get("creationTimestamp")))
    return ((e.get("spec") or {}).get("active") is not True and not _v(e["spec"].get("nodeID"))
            and _v((e.get("status") or {}).get("currentState")) == "stopped" and not _v(meta.get("deletionTimestamp"))
            and created is not None and ref - created >= min_age)


def _stray_engines(engines, volumes, ref, min_age):
    """0.15.0 (longhorn#14798): [(volume, stray engine names, (current image, wanted image) or None)] of the
    volumes with more than one engine, one of them inactive, stopped and without a node, while neither migration
    field of the volume is set (an engine being deleted, or younger than min_age, is the normal end of a
    migration); the volume image pair is set when its engine upgrade has not finished (the live
    engine upgrade and the migration then wait on each other). gap: such an engine exists but the volumes were
    not read."""
    by_volume = {}
    for e in engines:
        vol = _v((e.get("spec") or {}).get("volumeName"))
        if vol:
            by_volume.setdefault(vol, []).append(e)
    vols = None if volumes is None else {_name(v): v for v in volumes}
    out, gap = [], False
    for vol in sorted(by_volume):
        es = by_volume[vol]
        names = sorted(_name(e) for e in es if len(es) > 1 and _stray(e, ref, min_age))
        if not names:
            continue
        if vols is None:
            gap = True
            continue
        v = vols.get(vol)
        if v is None or _v((v.get("spec") or {}).get("migrationNodeID")) \
                or _v((v.get("status") or {}).get("currentMigrationNodeID")):
            continue
        want, have = _v(v["spec"].get("image")), _v((v.get("status") or {}).get("currentImage"))
        out.append((vol, names, (have, want) if want and have and want != have else None))
    return out, gap


# --- LONGHORN-ORPHAN-INSTANCE -------------------------------------------------------------------

def _orphan_instances(cluster):
    """{node: [description]} of engine and replica processes without their object, or None when
    neither the Orphan objects nor the instance managers with engines and replicas were read."""
    orphans = cluster.kind_items("LonghornOrphan")
    ims = cluster.kind_items("LonghornInstanceManager")
    engines = cluster.kind_items("LonghornEngine")
    replicas = cluster.kind_items("LonghornReplica")
    if orphans is None and (ims is None or engines is None or replicas is None):
        return None
    out = {}
    # Longhorn 1.9 and later records them as Orphan objects (orphan types engine-instance and
    # replica-instance); orphans of type replica are replica data left on a disk, not a process
    for o in orphans or []:
        kind = _v((o.get("spec") or {}).get("orphanType"))
        if kind in ("engine-instance", "replica-instance"):
            out.setdefault(_v(o["spec"].get("nodeID")) or "unknown node", []).append(
                "%s %s" % (kind, _name(o)))
    # any version: a process an instance manager runs whose Engine or Replica object is gone (or, for
    # an engine, stopped and detached from any node)
    if ims is not None and engines is not None and replicas is not None:
        eng = {_name(e): e for e in engines}
        rep = {_name(r) for r in replicas}
        for im in ims:
            node = _v((im.get("spec") or {}).get("nodeID")) or "unknown node"
            st = im.get("status") or {}
            for n in st.get("instanceEngineNames") or []:
                e = eng.get(n)
                if e is None:
                    out.setdefault(node, []).append("engine process %s without an Engine object" % n)
                elif _v((e.get("status") or {}).get("currentState")) == "stopped" \
                        and not _v((e.get("spec") or {}).get("nodeID")):
                    out.setdefault(node, []).append("engine process %s whose Engine is stopped and detached" % n)
            for n in st.get("instanceReplicaNames") or []:
                if n not in rep:
                    out.setdefault(node, []).append("replica process %s without a Replica object" % n)
    return out


def _stale_instance_managers(ims):
    """Names of instance managers left from a previous Longhorn version: on a node that also runs an
    instance manager of the same type, with an image other than the one most instance managers use."""
    images = {}
    for im in ims:
        img = _v((im.get("spec") or {}).get("image"))
        if img:
            images[img] = images.get(img, 0) + 1
    if len(images) < 2:
        return {}
    current = max(images, key=lambda k: (images[k], k))
    per_node = {}
    for im in ims:
        spec = im.get("spec") or {}
        per_node.setdefault((_v(spec.get("nodeID")), _v(spec.get("type"))), []).append(im)
    out = {}
    for (node, _), group in per_node.items():
        if len(group) < 2:
            continue
        for im in group:
            img = _v(im["spec"].get("image"))
            if img and img != current:
                out[_name(im)] = img
    return out


def _orphan_instance(vms, cluster, cfg):
    by_node = _orphan_instances(cluster)
    findings, gap = [], by_node is None
    cordoned = _cordoned(cluster)
    upgrading = _upgrade_in_progress(cluster)
    for node in sorted(by_node or {}):
        items = by_node[node]
        critical = node in cordoned or upgrading
        why = " (node cordoned)" if node in cordoned else (" (an upgrade is in progress)" if upgrading else "")
        findings.append(Finding("LONGHORN-ORPHAN-INSTANCE", "critical" if critical else "warning", "node/" + node,
                                "%d orphaned Longhorn instance(s)%s, a drain of this node waits on them: %s"
                                % (len(items), why, _listing(items, cfg))))
    # critical variant: an instance manager budget that blocks the drain of a cordoned node while the
    # node only holds orphaned instances, a manual (longhorn-api) attachment, or an instance manager
    # left from a previous Longhorn version
    ims = cluster.kind_items("LonghornInstanceManager")
    if cluster.pdbs is None or ims is None:
        gap = True
    elif cordoned:
        im_by_name = {_name(im): im for im in ims}
        stale = _stale_instance_managers(ims)
        api_nodes = {}
        for va in cluster.kind_items("LonghornVolumeAttachment") or []:
            for t in ((va.get("spec") or {}).get("attachmentTickets") or {}).values():
                if _v(t.get("type")) == "longhorn-api":
                    api_nodes.setdefault(_v(t.get("nodeID")), []).append(_name(va))
        for p in sorted(cluster.pdbs, key=lambda x: x.get("name", "")):
            if p.get("namespace") != "longhorn-system" or p.get("disruptions_allowed") != 0:
                continue
            im = im_by_name.get(p.get("name", ""))
            node = _v(((im or {}).get("spec") or {}).get("nodeID"))
            if im is None or node not in cordoned:
                continue
            st = im.get("status") or {}
            reasons = []
            if p["name"] in stale:
                reasons.append("instance manager of a previous Longhorn version (%s) still running %d engine(s) "
                               "and %d replica(s): the engines need a live upgrade or their volumes a detach"
                               % (stale[p["name"]], st.get("instanceEngines") or 0, st.get("instanceReplicas") or 0))
            if (by_node or {}).get(node):
                reasons.append("%d orphaned instance(s) on the node" % len(by_node[node]))
            if api_nodes.get(node):
                reasons.append("manual longhorn-api attachment of %s" % ", ".join(sorted(api_nodes[node])[:5]))
            if reasons:
                findings.append(Finding("LONGHORN-ORPHAN-INSTANCE", "critical", "pdb/longhorn-system/" + p["name"],
                                        "PodDisruptionBudget of instance manager on cordoned node %s allows no "
                                        "disruption, the drain waits: %s" % (node, "; ".join(reasons))))
    return _result(findings, gap)


# --- LONGHORN-STUCK-MIGRATION -------------------------------------------------------------------

def _stuck_migration(vms, cluster, cfg):
    volumes = cluster.kind_items("LonghornVolume")
    if volumes is None:
        return [], counts(n=1)
    stuck = []
    for v in volumes:
        current = _v((v.get("status") or {}).get("currentMigrationNodeID"))
        if current and not _v((v.get("spec") or {}).get("migrationNodeID")):
            stuck.append("%s (migration node %s, state %s)" % (_name(v), current,
                                                              _v(v["status"].get("state")) or "unknown"))
    if not stuck:
        return _result([])
    return _result([Finding("LONGHORN-STUCK-MIGRATION", "critical", "longhorn/volumes",
                            "%d volume(s) keep a migration state while no migration is requested: %s"
                            % (len(stuck), _listing(sorted(stuck), cfg)))])


# --- LONGHORN-STALE-ATTACHMENT-TICKET -----------------------------------------------------------

def _stale_attachment_ticket(vms, cluster, cfg):
    vas = cluster.kind_items("LonghornVolumeAttachment")
    if vas is None:
        return [], counts(n=1)
    blocked, conflicting = [], []
    for va in vas:
        tickets = (va.get("spec") or {}).get("attachmentTickets") or {}
        statuses = (va.get("status") or {}).get("attachmentTicketStatuses") or {}
        api = {k: _v(t.get("nodeID")) for k, t in tickets.items() if _v(t.get("type")) == "longhorn-api"}
        csi = {k: _v(t.get("nodeID")) for k, t in tickets.items() if _v(t.get("type")) == "csi-attacher"}
        other = sorted({n for n in api.values() if n} - set(csi.values()))
        if not csi or not other:
            continue
        unsatisfied = [k for k in csi if (statuses.get(k) or {}).get("satisfied") is False]
        text = "%s (longhorn-api ticket on %s, CSI on %s%s)" % (
            _name(va), ", ".join(other), ", ".join(sorted(set(csi.values()))),
            ", CSI ticket unsatisfied" if unsatisfied else "")
        (blocked if unsatisfied else conflicting).append(text)
    findings = []
    if blocked:
        findings.append(Finding("LONGHORN-STALE-ATTACHMENT-TICKET", "critical", "longhorn/attachments-blocked",
                                "%d volume(s) held on another node by a manual attachment, the VM cannot attach "
                                "them: %s" % (len(blocked), _listing(sorted(blocked), cfg))))
    if conflicting:
        findings.append(Finding("LONGHORN-STALE-ATTACHMENT-TICKET", "warning", "longhorn/attachments",
                                "%d volume(s) with a manual attachment on another node than the VM's: %s"
                                % (len(conflicting), _listing(sorted(conflicting), cfg))))
    return _result(findings)


# --- LONGHORN-BACKING-IMAGE-UNHEALTHY -----------------------------------------------------------

def _image_classes(name):
    """The storage class names Harvester gives the VM image of a backing image: lh-<uid> for vmi-<uid>
    (recent releases), longhorn-<image> for <namespace>-<image> (older ones)."""
    out = set()
    if name.startswith("vmi-"):
        out.add("lh-" + name[4:])
    m = re.search(r"-(image-[a-z0-9]+)$", name)
    if m:
        out.add("longhorn-" + m.group(1))
    return out


def _backing_image_unhealthy(vms, cluster, cfg):
    images = cluster.kind_items("LonghornBackingImage")
    if images is None:
        return [], counts(n=1)
    used = {}
    for vm in vms:
        for d in vm.disks:
            if d.get("storage_class"):
                used.setdefault(d["storage_class"], []).append("%s/%s" % vm.key)
    by_severity = {"critical": [], "warning": []}
    for bi in images:
        spec, st = bi.get("spec") or {}, bi.get("status") or {}
        copies = st.get("diskFileStatusMap") or {}
        states = {_v(c.get("state")) for c in copies.values()}
        if copies:
            if not states <= set(FAILED_COPY_STATES):
                continue  # a ready copy, or one being downloaded, uploaded or synced
        elif not spec.get("diskFileSpecMap"):
            continue  # no copy wanted yet
        name = _name(bi)
        vms_using = sorted({x for sc in _image_classes(name) for x in used.get(sc, [])})
        msg = next((_redact(c.get("message")) for c in copies.values() if _v(c.get("message"))), "")
        source = _v(spec.get("sourceType"))
        text = "%s (%s%s%s%s)" % (
            name, "copies " + "/".join(sorted(states)) if copies else "no copy on any disk",
            ", source " + source if source else "",
            ", used by " + ", ".join(vms_using[:3]) + (" and %d more" % (len(vms_using) - 3) if len(vms_using) > 3
                                                         else "") if vms_using else "",
            ": " + msg if msg else "")
        if source == "upload":
            text += " [uploaded image: Longhorn cannot fetch it again, upload it again or restore it]"
        by_severity["critical" if vms_using else "warning"].append(text)
    findings = []
    if by_severity["critical"]:
        findings.append(Finding("LONGHORN-BACKING-IMAGE-UNHEALTHY", "critical", "longhorn/backing-images-in-use",
                                "%d backing image(s) used by VMs without a ready copy on any disk: %s"
                                % (len(by_severity["critical"]), _listing(sorted(by_severity["critical"]), cfg))))
    if by_severity["warning"]:
        findings.append(Finding("LONGHORN-BACKING-IMAGE-UNHEALTHY", "warning", "longhorn/backing-images",
                                "%d backing image(s) without a ready copy on any disk (no VM disk found on them): %s"
                                % (len(by_severity["warning"]), _listing(sorted(by_severity["warning"]), cfg))))
    return _result(findings)


# --- LONGHORN-STORAGE-NETWORK-NOT-APPLIED -------------------------------------------------------

def _age(cluster, when):
    t = parse_time(when)
    if t is None:
        return ""
    days = (reference_time(cluster) - t).total_seconds() / 86400.0
    return " since %s (%s before the capture)" % (when, "%.1f days" % days if days >= 1 else
                                                  "%d minutes" % max(0, int(days * 1440)))


def _storage_network_not_applied(vms, cluster, cfg):
    lh = [(n, cluster.setting_status("longhorn", n)) for n in LONGHORN_NETWORK_SETTINGS]
    hv = [(n, cluster.setting_status("harvester", n)) for n in HARVESTER_NETWORK_SETTINGS]
    if all(s is None for _, s in lh + hv):
        return [], counts(n=1)
    items = []
    for name, st in lh:
        if st and st.get("applied") is False:
            items.append("Longhorn %s=%s not applied" % (name, cluster.setting("longhorn", name) or "(empty)"))
    for name, st in hv:
        cond = next((c for c in (st or {}).get("conditions") or [] if c.get("type") == "configured"), None)
        if cond and cond.get("status") != "True":
            items.append("Harvester %s not configured (%s%s)%s" % (
                name, cond.get("reason") or "no reason", ": " + _redact(cond["message"]) if cond.get("message") else "",
                _age(cluster, cond.get("time"))))
    gap = any(s is None for _, s in lh + hv)
    if not items:
        return _result([], gap)
    return _result([Finding("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", "warning", "settings/storage-network",
                            "; ".join(items))], gap)


# --- BACKUP-TARGET-UNAVAILABLE ------------------------------------------------------------------

def _backup_target_unavailable(vms, cluster, cfg):
    targets = cluster.kind_items("LonghornBackupTarget")
    if targets is None:
        return [], counts(n=1)
    findings = []
    for bt in sorted(targets, key=_name):
        spec, st = bt.get("spec") or {}, bt.get("status") or {}
        if not spec.get("backupTargetSet"):
            continue  # no backup target configured: BACKUP-COVERAGE covers it
        cond = next((c for c in st.get("conditions") or [] if c.get("type") == "Unavailable"), None)
        unavailable = (cond is not None and cond.get("status") == "True") or st.get("available") is False
        if not unavailable:
            continue
        msg = _redact((cond or {}).get("message"))
        findings.append(Finding("BACKUP-TARGET-UNAVAILABLE", "warning", "backuptarget/" + _name(bt),
                                "%s backup target unavailable%s%s" % (
                                    _v(spec.get("backupTargetScheme")) or "the", ": " + msg if msg else "",
                                    _age(cluster, (cond or {}).get("lastTransitionTime")) if cond else "")))
    return _result(findings)


# --- LONGHORN-REBUILD-STALLED -------------------------------------------------------------------

LOWER = {"critical": "warning", "warning": "info", "info": "info"}


def _rebuild_age(err, stopped_reps, replicas_by_name, now):
    """Time since the last sign of the rebuild: the newest of the failedAt of the ERR replicas (when their
    object still exists) and the creation of the stopped replacements (created when the rebuild was
    scheduled); None when no time is known."""
    times = [parse_time(_v(((replicas_by_name.get(k) or {}).get("spec") or {}).get("failedAt"))) for k in err]
    times += [parse_time(_v((r.get("metadata") or {}).get("creationTimestamp"))) for r in stopped_reps]
    times = [t for t in times if t]
    return now - max(times) if times else None


REBUILD_NODES_MAX = 5  # nodes named in the per-node count of replicas stopped while desired running


def _stopped_per_node(replicas) -> str:
    """0.14.0: the replicas stopped while desired running counted per node (the figure Longhorn engineering
    quotes for a rebuild that cannot start), top nodes first; "" when there is none."""
    per = {}
    for r in replicas:
        spec = r.get("spec") or {}
        if _v((r.get("status") or {}).get("currentState")) == "stopped" and _v(spec.get("desireState")) == "running":
            node = _v(spec.get("nodeID")) or "no node"
            per[node] = per.get(node, 0) + 1
    if not per:
        return ""
    ranked = sorted(per.items(), key=lambda x: (-x[1], x[0]))
    more = len(ranked) - REBUILD_NODES_MAX
    return "; replicas stopped while desired running: %d on %d node(s), %s%s" % (
        sum(per.values()), len(per), ", ".join("%s %d" % x for x in ranked[:REBUILD_NODES_MAX]),
        " and %d more node(s)" % more if more > 0 else "")


def _rebuild_stalled(vms, cluster, cfg):
    engines = cluster.kind_items("LonghornEngine")
    replicas = cluster.kind_items("LonghornReplica")
    if engines is None or replicas is None:
        return [], counts(n=1)
    robustness = {_name(v): _v((v.get("status") or {}).get("robustness"))
                  for v in cluster.kind_items("LonghornVolume") or []}
    by_volume, by_name = {}, {}
    for r in replicas:
        by_volume.setdefault(_v((r.get("spec") or {}).get("volumeName")), []).append(r)
        by_name[_name(r)] = r
    now = reference_time(cluster)
    limit = datetime.timedelta(hours=cfg["longhorn_rebuild_stalled_hours"])
    outside, err_old, err_recent, errored = [], [], [], []
    for e in engines:
        spec, st = e.get("spec") or {}, e.get("status") or {}
        if spec.get("active") is not True or _v(st.get("currentState")) != "running":
            continue  # a detached volume or a migration engine
        vol = _v(spec.get("volumeName"))
        in_map = set(spec.get("replicaAddressMap") or [])
        modes = st.get("replicaModeMap") or {}
        reps = by_volume.get(vol, [])
        live = [r for r in reps if not _v((r.get("spec") or {}).get("failedAt"))]
        stopped_reps = [r for r in live if _v((r.get("status") or {}).get("currentState")) == "stopped"]
        stopped = [_name(r) for r in stopped_reps]
        running_out = [_name(r) for r in live
                       if _v((r.get("status") or {}).get("currentState")) == "running" and _name(r) not in in_map]
        err = sorted(k for k, m in modes.items() if _v(m) == "ERR")
        rebuild_err = sorted(k for k, s in (st.get("rebuildStatus") or {}).items()
                             if _v((s or {}).get("state")) == "error" or _v((s or {}).get("error")))
        label = vol + (" (%s)" % robustness[vol] if robustness.get(vol) else "")
        if running_out and stopped:
            outside.append("%s: running %s outside the engine replica map, replacement %s stopped"
                           % (label, ", ".join(running_out), ", ".join(stopped)))
        elif err and stopped:
            age = _rebuild_age(err, stopped_reps, by_name, now)
            text = "%s: %s in ERR, replacement %s stopped%s" % (
                label, ", ".join(err), ", ".join(stopped), " for %s" % _hours(age) if age is not None else
                " (age unknown)")
            # a recent one may only wait for a rebuild slot (concurrent-replica-rebuild-per-node-limit)
            (err_recent if age is not None and age <= limit else err_old).append(text)
        elif rebuild_err:
            errored.append("%s: rebuild of %s failed" % (label, ", ".join(rebuild_err)))
    severity = "critical" if _upgrade_in_progress(cluster) else "warning"
    note = " (an upgrade is in progress: the drain of their nodes waits)" if severity == "critical" else ""
    queued = err_recent
    if outside:
        # the deadlocked rebuilds hold their rebuild slots: every other ERR rebuild waits behind them
        queued, err_old = err_recent + err_old, []
        why = "queued behind the %d deadlocked rebuild(s), which hold the rebuild slots: fix those first" % len(outside)
    else:
        why = "replacement created within longhorn_rebuild_stalled_hours (%g): probably waiting for a rebuild slot " \
              "(concurrent-replica-rebuild-per-node-limit), recheck later" % cfg["longhorn_rebuild_stalled_hours"]
    findings = []
    for target, items, sev, text in (
            ("longhorn/rebuild-deadlock", outside, severity, "%d volume(s) whose rebuild is deadlocked, a running "
             "replica the engine does not use and its replacement stopped%s: %s"),
            ("longhorn/rebuild-err", err_old, severity, "%d volume(s) with a replica in ERR and its replacement "
             "stopped for longer than longhorn_rebuild_stalled_hours, the rebuild does not start%s: %s"),
            ("longhorn/rebuild-queued", queued, LOWER[severity], "%d volume(s) with a replica in ERR and its "
             "replacement stopped, " + why.replace("%", "%%") + ": %s"),
            ("longhorn/rebuild-error", errored, severity, "%d volume(s) whose replica rebuild failed%s: %s")):
        if items:
            args = (len(items), _listing(sorted(items), cfg)) if target == "longhorn/rebuild-queued" else \
                (len(items), note, _listing(sorted(items), cfg))
            findings.append(Finding("LONGHORN-REBUILD-STALLED", sev, target, text % args))
    if findings:  # next to the volume counts of the first finding
        findings[0].detail += _stopped_per_node(replicas)
    return _result(findings)


def _hours(delta):
    hours = delta.total_seconds() / 3600
    return "%.0f hours" % hours if hours < 48 else "%.0f days" % (hours / 24)


# --- LONGHORN-SHAREMANAGER-UNHEALTHY ------------------------------------------------------------

def _sharemanager_unhealthy(vms, cluster, cfg):
    exports = cluster.kind_items("NetworkFilesystem")
    if exports is None:
        return [], counts(n=1)
    bad = []
    for nfs in exports:
        spec, st = nfs.get("spec") or {}, nfs.get("status") or {}
        if _v(spec.get("desiredState")) != "Enabled":
            continue  # a Disabled export with its share manager stopped is normal when no pod uses the volume
        state = _v(st.get("state"))
        if state in ("Disabled", "Disabling", "Unknown") or (state == "Enabled" and not st.get("endpointSet")):
            bad.append("%s (state %s%s)" % (_name(nfs), state, ", no endpoint" if state == "Enabled" else ""))
    if not bad:
        return _result([])
    return _result([Finding("LONGHORN-SHAREMANAGER-UNHEALTHY", "warning", "longhorn/rwx-exports",
                            "%d RWX export(s) wanted Enabled by the CSI driver but not served: %s"
                            % (len(bad), _listing(sorted(bad), cfg)))])


# --- LONGHORN-IM-RESTARTS -----------------------------------------------------------------------

def _is_instance_manager(name, labels):
    return name.startswith("instance-manager-") or (labels or {}).get("longhorn.io/component") == "instance-manager"


def _im_restarts(vms, cluster, cfg):
    pods = cluster.kind_items("SystemPod")
    if pods is None:
        return [], counts(n=1)
    ims = [p for p in pods if (p.get("metadata") or {}).get("namespace") == "longhorn-system"
           and _is_instance_manager(_name(p), (p.get("metadata") or {}).get("labels"))]
    if not ims and cluster.kind_items("LonghornInstanceManager") != []:
        # no instance-manager pod read (longhorn-system not collected, a partial bundle) while instance
        # managers exist or are unknown: nothing to judge, not a pass
        return [], counts(n=1)
    now = reference_time(cluster)
    window = datetime.timedelta(days=cfg["longhorn_im_restart_recent_days"])
    per_node = {}
    for p in pods:
        meta = p.get("metadata") or {}
        if meta.get("namespace") != "longhorn-system" or not _is_instance_manager(_name(p), meta.get("labels")):
            continue
        node = _v((p.get("spec") or {}).get("nodeName")) or "unknown node"
        for c in (p.get("status") or {}).get("containerStatuses") or []:
            term = (c.get("lastState") or {}).get("terminated") or {}
            finished = parse_time(term.get("finishedAt"))
            # reason Unknown: the container died with its node (a reboot), not a probe or crash
            if not c.get("restartCount") or finished is None or _v(term.get("reason")) == "Unknown":
                continue
            if now - finished <= window:
                per_node.setdefault(node, []).append("%s restarted %d time(s), last end %s (%s)" % (
                    _name(p), c["restartCount"], term.get("finishedAt"), _v(term.get("reason")) or "no reason"))
    for ev in cluster.all_warning_events() or []:
        if ev.get("namespace") == "longhorn-system" and ev.get("reason") == "Unhealthy" \
                and _is_instance_manager(ev.get("name", ""), None) and "liveness" in ev.get("message", "").lower():
            pod = next((p for p in pods if _name(p) == ev.get("name")), None)
            node = _v(((pod or {}).get("spec") or {}).get("nodeName")) or "unknown node"
            per_node.setdefault(node, []).append("%s liveness probe failed %d time(s)" % (ev.get("name"),
                                                                                       ev.get("count", 1)))
    if not per_node:
        return _result([])
    severity = "critical" if len(per_node) > 1 else "warning"
    items = ["%s: %s" % (n, ", ".join(per_node[n])) for n in sorted(per_node)]
    return _result([Finding("LONGHORN-IM-RESTARTS", severity, "longhorn/instance-managers",
                            "instance manager restarts or liveness failures in the last %d days on %d node(s), each "
                            "restart stops every engine and replica of its node: %s"
                            % (cfg["longhorn_im_restart_recent_days"], len(per_node), _listing(items, cfg)))])


# --- LONGHORN-HOTPLUG-ORPHAN (0.14.0) -----------------------------------------------------------

def _hotplug_orphan(vms, cluster, cfg):
    pods = cluster.kind_items("HotplugPod")
    launchers = cluster.kind_items("LauncherPod")
    if pods is None or launchers is None:
        return [], counts(n=1)
    running = {(_v(p["metadata"].get("namespace")), _name(p)) for p in launchers}
    claims = cluster.kind_items("PersistentVolumeClaim")
    known = None if claims is None else {(_v(c["metadata"].get("namespace")), _name(c)) for c in claims}
    # a namespace with a hotplug pod holds claims; none known there means its PVC list was not read
    claim_namespaces = {ns for ns, _ in known or ()}
    now = reference_time(cluster)
    pending_limit = datetime.timedelta(minutes=cfg.get("longhorn_hotplug_pending_minutes", 10))
    bad, unknown = [], 0
    for p in pods:
        meta, st = p.get("metadata") or {}, p.get("status") or {}
        ns, phase = _v(meta.get("namespace")), _v(st.get("phase"))
        if phase not in ("Running", "Pending", "Failed"):
            continue  # Succeeded: a finished pod holds nothing
        if meta.get("deletionTimestamp"):
            continue  # being deleted: garbage collection after a VM stop or a migration is under way
        owner = next((o for o in meta.get("ownerReferences") or [] if _v(o.get("kind")) == "Pod"), None)
        owner_running = owner is not None and (ns, _v(owner.get("name"))) in running
        why = []
        if phase == "Failed":
            if not owner_running:
                continue  # a failed leftover of a gone VM pod: harmless
            why.append("Failed")
        elif owner is None:
            why.append("no owner virt-launcher pod (never garbage collected)")
        elif not owner_running:
            # the owner stopped (VM stop, migration source) or is gone: KubeVirt removes the hotplug pod shortly
            # after, so only a pod left longer than the delay is an orphan
            state = st.get("owner") or {}
            since = parse_time(state.get("finishedAt") if state else meta.get("creationTimestamp"))
            if since is None:
                unknown += 1
            elif now - since > pending_limit:
                why.append("owner virt-launcher pod %s not running%s" % (
                    _v(owner.get("name")),
                    " (%s for %s)" % (_v(state.get("phase")) or "stopped", _hours(now - since)) if state else ""))
        if phase == "Pending":
            created = parse_time(meta.get("creationTimestamp"))
            age = None if created is None else now - created
            if age is None or age > pending_limit:
                reason = _v(st.get("unscheduledReason"))
                why.append("Pending for %s%s" % (_hours(age) if age is not None else "an unknown time",
                                                 " (%s)" % reason if reason else ""))
        if known is not None and ns in claim_namespaces:
            why += ["claim %s missing" % c for c in (p.get("spec") or {}).get("claims") or [] if (ns, c) not in known]
        if why:
            bad.append("%s/%s: %s" % (ns, _name(p), ", ".join(why)))
    if not bad:
        return ([], counts(n=1)) if unknown else _result([])
    return _result([Finding("LONGHORN-HOTPLUG-ORPHAN", "warning", "longhorn/hotplug-pods",
                            "%d hotplug attachment pod(s) orphaned or failing: %s" % (len(bad), _listing(sorted(bad), cfg)))])


LONGHORN_RULES = [
    Rule("LONGHORN-MULTIPLE-ACTIVE-ENGINES", "Longhorn volume with more than one active engine", "critical",
         "Longhorn volumes",
         "Two Engine objects with spec.active true for the same volume is a known Longhorn race (migration, "
         "snapshot cleanup during an upgrade): the volume cannot attach or detach cleanly and an upgrade stalls "
         "in its pre-drain step. A live migration has two engines too, but its migration engine is not active, "
         "so it is not counted. A bundle is one point in time: a switch-over at the very end of a migration can "
         "show two active engines for a moment. Since 0.15.0 also (longhorn/stray-engines): a volume with more "
         "than one engine, one of them inactive, stopped and without a node (a migration engine just created), "
         "while the volume has neither spec.migrationNodeID nor status.currentMigrationNodeID set, not being "
         "deleted and older than longhorn_stray_engine_min_minutes (10; the end of a normal migration deletes "
         "the extra engine, and an engine without a creation time is not reported). A migration "
         "created then cancelled can leave it behind; the automatic engine upgrade then waits for one engine and "
         "the migration waits for the upgrade, forever (longhorn#14798). Critical when the volume "
         "status.currentImage differs from spec.image (that engine upgrade is already blocked), a warning "
         "otherwise. Not evaluable when such an engine exists and the volumes were not read.",
         "Identify the engine that is not on the volume's current node or has no active replica and delete that "
         "Engine object only (Longhorn workaround in longhorn#6642); never delete replicas first. Upgrade to a "
         "fixed release (Longhorn 1.5.x/1.6.0, Harvester 1.4.2). For a stray engine: delete only the Engine object "
         "that is inactive, stopped and without a node (check spec.active, spec.nodeID and status.currentState "
         "first, with a resourceVersion precondition), never the active one; Longhorn then finishes the engine "
         "upgrade. Before raising concurrent-automatic-engine-upgrade-per-node-limit, check that no volume has one.",
         False, [LH_ENGINES_6642, HV_ENGINES_7679, LH_STRAY_14798, LH_STRAY_7833],
         check_fleet=_multiple_active_engines, upgrade_blocker=True),
    Rule("LONGHORN-ORPHAN-INSTANCE", "Orphaned Longhorn engine or replica process", "warning",
         "Longhorn instance managers, nodes",
         "An engine or replica process that runs without its Engine or Replica object keeps the instance "
         "manager busy, so a node drain (maintenance mode, upgrade) waits on it. Longhorn 1.9 and later records "
         "them as Orphan objects of type engine-instance or replica-instance (Orphans of type replica are data "
         "left on a disk and are not counted); for any version the rule also compares the processes each "
         "instance manager runs with the Engine and Replica objects. Critical on a cordoned node or during an "
         "upgrade. Critical variant: the PodDisruptionBudget of an instance manager on a cordoned node allows no "
         "disruption while the node holds only orphaned instances, a manual longhorn-api attachment, or an "
         "instance manager left from a previous Longhorn version. A budget that protects running engines or "
         "the last healthy replica is expected and not reported.",
         "Delete the Orphan objects (or set orphan-resource-auto-deletion), or delete the instance manager pod "
         "once no workload uses the node; detach a manual attachment from the Longhorn UI. For a previous-version "
         "instance manager, live-upgrade the engines of its volumes or detach them. Harvester 1.6.0 rejects an "
         "upgrade while orphan engines exist.",
         False, [LH_ORPHAN_6764, HV_ORPHAN_7325, LH_ORPHAN_11605, LH_IM_PDB_12821, HV_UI_TICKET_6264],
         check_fleet=_orphan_instance, upgrade_blocker=True),
    Rule("LONGHORN-STUCK-MIGRATION", "Longhorn volume stuck in a migration", "critical", "Longhorn volumes",
         "A volume whose status.currentMigrationNodeID is set while spec.migrationNodeID is empty (no migration "
         "requested) keeps a dangling migration state: it flaps between detached and detaching, the VM cannot "
         "start or migrate, and a drain waits. During a real live migration both fields are set, which is not "
         "reported.",
         "Clear status.currentMigrationNodeID of the volume (a status subresource patch, see longhorn#11479), "
         "then check that the volume attaches. Fixed in Longhorn 1.10.0, 1.9.2 and 1.8.3.",
         False, [LH_MIGRATION_11479, LH_MIGRATION_14153], check_fleet=_stuck_migration, upgrade_blocker=True),
    Rule("LONGHORN-STALE-ATTACHMENT-TICKET", "Manual Longhorn attachment on another node than the VM", "warning",
         "Longhorn volume attachments",
         "A longhorn-api attachment ticket (a volume attached from the Longhorn UI or API) has a higher priority "
         "than the CSI ticket of the VM: when it points at another node, the volume stays there and the VM "
         "cannot attach it (critical when the CSI ticket is unsatisfied), and maintenance mode cannot move it. "
         "A lone longhorn-api ticket can be intentional (data recovery) and is not reported; two CSI tickets "
         "during a migration and the share-manager ticket of an RWX volume are normal.",
         "Remove the longhorn-api ticket from spec.attachmentTickets of the VolumeAttachment, or detach the "
         "volume from the Longhorn UI, once the manual operation is over.",
         False, [HV_UI_TICKET_6264, LH_TICKET_10258], check_fleet=_stale_attachment_ticket, upgrade_blocker=True),
    Rule("LONGHORN-BACKING-IMAGE-UNHEALTHY", "Longhorn backing image without a ready copy", "warning",
         "Longhorn backing images (VM images)",
         "A backing image (a Harvester VM image) whose copies are all failed or unknown, or which has no copy "
         "while disks are assigned to it, cannot back a new volume: VMs created from it, restores and some "
         "rebuilds fail. Critical when a VM disk uses it (matched through the image storage class), warning "
         "otherwise. An image being downloaded or uploaded is not failed. An uploaded image cannot be fetched "
         "again by Longhorn.",
         "Delete the failed copies so that Longhorn syncs them again from a ready one; with no ready copy left, "
         "download or upload the image again, or restore it from a backup. Check the disks of the copies "
         "(harvester#10453: an image lost after a reboot when a disk UUID changes).",
         False, [HV_BACKING_10453, LH_BACKING_11455], check_fleet=_backing_image_unhealthy, upgrade_blocker=True),
    Rule("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", "Storage network setting not applied", "warning", "cluster",
         "Longhorn applies storage-network (and the RWX network setting, storage-network-for-rwx-volume-enabled "
         "or its newer name endpoint-network-for-rwx-volume) only when no volume is attached: until then "
         "status.applied stays false and replication keeps using the old network. On the Harvester side the "
         "storage-network and rwx-network settings report a configured condition that stays In Progress "
         "(waiting for volumes to detach, IP allocation failure). Expected for a few minutes after a change, "
         "and as long as VMs keep running.",
         "Stop the VMs (detach every Longhorn volume) in a maintenance window so the setting is applied, then "
         "check status.applied and the configured condition.",
         False, [LH_STORAGE_NET, HV_RWX_NET_10082, LH_STORAGE_NET_7017], check_fleet=_storage_network_not_applied),
    Rule("BACKUP-TARGET-UNAVAILABLE", "Backup target unavailable", "warning", "cluster",
         "A backup target is configured but Longhorn reports it unavailable (status.available false or the "
         "Unavailable condition true): scheduled and manual VM backups fail, and restores cannot list backups. "
         "No backup target configured is reported by BACKUP-COVERAGE, not here. The backup schedules are not "
         "read, so the rule does not rise to critical when schedules exist. The condition message is shown "
         "without its URL.",
         "Check the endpoint, its credentials secret, the network path and certificates from the cluster, then "
         "check that the backup target becomes available.",
         False, [HV_BACKUP_TARGET], check_fleet=_backup_target_unavailable),
    Rule("LONGHORN-REBUILD-STALLED", "Longhorn replica rebuild stalled", "warning", "Longhorn volumes",
         "The engine of an attached volume keeps a replica in ERR, or does not use a running replica (absent "
         "from its replica map), while the replacement replica is stopped: the rebuild never starts and the "
         "volume stays degraded (longhorn#13914 during a Harvester 1.7 to 1.8 upgrade, longhorn#13629). A "
         "rebuild that reports an error is listed too. A rebuild in progress (replica in WO) is not reported. "
         "Critical while an upgrade is in progress, since the drain of the nodes waits. A bundle is one point "
         "in time: a replica that failed seconds before has no replacement started yet, and after a node reboot "
         "rebuilds queue behind concurrent-replica-rebuild-per-node-limit. So an ERR rebuild whose replacement is "
         "younger than longhorn_rebuild_stalled_hours (6), or any ERR rebuild while deadlocked rebuilds hold the "
         "rebuild slots, is listed apart as queued, one severity lower. The first line also counts, per node, "
         "the replicas stopped while desired running (top nodes): a node holding most of them is where the "
         "rebuilds are stuck.",
         "Raise concurrent-replica-rebuild-per-node-limit and replica-rebuild-concurrent-sync-limit, delete the "
         "stopped replacement replica so Longhorn schedules a new one, and upgrade to a fixed Longhorn (1.12.2, "
         "1.13.1).",
         False, [LH_REBUILD_13914, LH_REBUILD_12969, LH_REBUILD_13629], check_fleet=_rebuild_stalled,
         upgrade_blocker=True),
    Rule("LONGHORN-SHAREMANAGER-UNHEALTHY", "RWX export wanted but not served", "warning", "RWX volumes",
         "The Harvester CSI driver sets a NetworkFilesystem to desiredState Enabled when a pod needs the RWX "
         "volume: a state of Disabled, Disabling or Unknown, or Enabled without an endpoint, means the NFS "
         "export is not served and the pods cannot mount it. A Disabled export with its share manager stopped "
         "is normal when no pod uses the volume and is not reported, nor is the transient Enabling state.",
         "Check the share-manager pod of the volume and its events; set desiredState Enabled again or restart "
         "the consumer (harvester#12081 workaround), and upgrade the CSI driver.",
         False, [HV_NFS_12081, HV_NFS_9806], check_fleet=_sharemanager_unhealthy),
    Rule("LONGHORN-IM-RESTARTS", "Longhorn instance manager restarts", "warning", "Longhorn instance managers",
         "An instance manager restart stops every engine and replica of its node at once (VM I/O errors, "
         "rebuilds everywhere). Container restarts that ended within longhorn_im_restart_recent_days (7) of the "
         "capture, and liveness probe failures, are reported; a restart whose reason is Unknown (the container "
         "died with its node, a reboot) is left out. Critical when several nodes are concerned. An aggressive "
         "liveness probe caused cascades on busy disks before Longhorn 1.8.0, 1.7.3 and 1.6.4. Not evaluable when "
         "no instance-manager pod was read (longhorn-system pods not collected).",
         "Read the previous logs of the instance manager and the node load; upgrade Longhorn, reduce the "
         "replicas per disk, and check the network of the storage path.",
         False, [LH_IM_PROBE_9851, LH_IM_PROBE_PR], check_fleet=_im_restarts),
    Rule("LONGHORN-HOTPLUG-ORPHAN", "Hotplug volume attachment pod orphaned or failing", "warning",
         "Longhorn volumes",
         "KubeVirt mounts a hotplugged volume through an attachment pod (hp-volume-*) owned by the VM's "
         "virt-launcher pod. A Running or Pending one whose owner pod is gone or no longer running was never "
         "garbage collected and keeps its volumes attached to the node; a pod being deleted is left out, and an "
         "owner that stopped (VM stop, source pod of a finished migration) counts only once it has been stopped "
         "for longer than longhorn_hotplug_pending_minutes (10), measured from its stop time (from the attachment "
         "pod creation when the owner is gone), not evaluable without that time. One Pending for longer than "
         "longhorn_hotplug_pending_minutes (10), or Failed while its VM runs, means the hotplugged volumes are not "
         "available to the guest; a claim it mounts that no longer exists is reported too (only in a namespace "
         "whose claims were read). Not evaluable when the hotplug or virt-launcher pods were not read.",
         "Check the events of the attachment pod (scheduling, volume attach), detach and re-attach the hotplugged "
         "volume, and delete an orphaned attachment pod once its VM is stopped or gone.",
         False, [KV_HOTPLUG_DOC], check_fleet=_hotplug_orphan),
]
