"""0.13.0 lot B: Longhorn integrity rules (rules/longhorn_rules.py)."""
import copy
import time

from bundle_ext import extended_bundle, obj
from harvester_reports import audit
from harvester_reports.config import merge_config
from harvester_reports.model import ClusterFacts, VMRecord, setting_status_of, slim_longhorn_volume
from harvester_reports.rules.longhorn_rules import LONGHORN_RULES
from harvester_reports.snapshot import slim_items

CFG = merge_config({})
RULES = {r.id: r for r in LONGHORN_RULES}
LOT_B = set(RULES)


def run(rule_id, facts, vms=(), cfg=CFG):
    findings, c = RULES[rule_id].check_fleet(list(vms), facts, cfg)
    return findings, c


def state(rule_id, facts, vms=(), cfg=CFG):
    findings, c = run(rule_id, facts, vms, cfg)
    if findings:
        return "finding"
    return "na" if c["na"] else "pass"


def facts(nodes=None, upgrade=None, pdbs=None, **kinds):
    f = ClusterFacts(nodes=nodes or [{"name": "node-a"}, {"name": "node-b"}], collected_at="2026-11-30T09:15:00Z")
    for kind, items in kinds.items():
        if kind == "LonghornVolume":
            f.set_kind(kind, [slim_longhorn_volume(v) for v in items])
        else:
            f.set_kind(kind, slim_items(kind, items))
    f.upgrade = upgrade
    f.pdbs = pdbs
    return f


def engine(name, volume, node="node-a", active=True, state_="running", amap=None, modes=None, rebuild=None):
    e = obj("LonghornEngine")
    e["metadata"]["name"] = name
    e["spec"].update(volumeName=volume, nodeID=node, active=active,
                     replicaAddressMap={r: "10.0.0.1:1" for r in (amap or [])})
    e["status"].update(currentState=state_, replicaModeMap=modes or {}, rebuildStatus=rebuild or {})
    return e


def replica(name, volume, state_="running", failed="", created=None):
    r = obj("LonghornReplica")
    r["metadata"]["name"] = name
    if created:
        r["metadata"]["creationTimestamp"] = created
    r["spec"].update(volumeName=volume, failedAt=failed)
    r["status"]["currentState"] = state_
    return r


def volume(name, current="", wanted="", robustness="healthy"):
    return {"metadata": {"name": name, "namespace": "longhorn-system"},
            "spec": {"migrationNodeID": wanted, "accessMode": "rwx", "migratable": True},
            "status": {"currentMigrationNodeID": current, "state": "attached", "robustness": robustness}}


IN_PROGRESS = {"count": 1, "latest": {"in_progress": True}}


# --- registration --------------------------------------------------------------------------------

def test_rules_have_text_refs_and_the_designed_blockers():
    blockers = {"LONGHORN-MULTIPLE-ACTIVE-ENGINES", "LONGHORN-ORPHAN-INSTANCE", "LONGHORN-STUCK-MIGRATION",
                "LONGHORN-STALE-ATTACHMENT-TICKET", "LONGHORN-REBUILD-STALLED", "LONGHORN-BACKING-IMAGE-UNHEALTHY"}
    for r in LONGHORN_RULES:
        assert r.rationale and r.fix and r.scope and r.references, r.id
        assert r.upgrade_blocker == (r.id in blockers), r.id


def test_every_rule_is_na_when_its_kinds_were_not_read():
    f = ClusterFacts(nodes=[{"name": "node-a"}])
    for rid in LOT_B:
        assert state(rid, f) == "na", rid


# --- LONGHORN-MULTIPLE-ACTIVE-ENGINES ------------------------------------------------------------

def test_multiple_active_engines():
    two = facts(LonghornEngine=[engine("v1-e-0", "v1"), engine("v1-e-1", "v1", node="node-b")])
    findings, _ = run("LONGHORN-MULTIPLE-ACTIVE-ENGINES", two)
    assert findings[0].severity == "critical" and "v1-e-0 on node-a" in findings[0].detail
    assert state("LONGHORN-MULTIPLE-ACTIVE-ENGINES", facts(LonghornEngine=[engine("v1-e-0", "v1")])) == "pass"


def test_migration_engine_is_not_counted():
    # a live migration has a second engine, created inactive
    f = facts(LonghornEngine=[engine("v1-e-0", "v1"), engine("v1-e-1", "v1", node="node-b", active=False)])
    assert state("LONGHORN-MULTIPLE-ACTIVE-ENGINES", f) == "pass"


# --- LONGHORN-ORPHAN-INSTANCE --------------------------------------------------------------------

def orphan(name, kind, node="node-a"):
    o = obj("LonghornBackupTarget")  # any healthy object for the metadata shape
    return {"metadata": dict(o["metadata"], name=name), "spec": {"orphanType": kind, "nodeID": node}}


def im(name, node, image="lh-im:v2", engines=(), replicas=()):
    i = obj("LonghornInstanceManager")
    i["metadata"]["name"] = name
    i["spec"].update(nodeID=node, image=image)
    i["status"].update(instanceEngines={e: {} for e in engines}, instanceReplicas={r: {} for r in replicas})
    return i


def test_orphan_instance_from_orphan_objects_and_severity():
    f = facts(LonghornOrphan=[orphan("o1", "engine-instance")])
    findings, _ = run("LONGHORN-ORPHAN-INSTANCE", f)
    assert findings[0].severity == "warning" and findings[0].target == "node/node-a"
    f = facts(nodes=[{"name": "node-a", "unschedulable": True}], LonghornOrphan=[orphan("o1", "replica-instance")])
    assert run("LONGHORN-ORPHAN-INSTANCE", f)[0][0].severity == "critical"
    f = facts(upgrade=IN_PROGRESS, LonghornOrphan=[orphan("o1", "engine-instance")])
    assert run("LONGHORN-ORPHAN-INSTANCE", f)[0][0].severity == "critical"


def test_replica_data_orphans_are_not_counted():
    # orphans of type replica are data left on a disk, not a running process
    f = facts(LonghornOrphan=[orphan("o1", "replica")], pdbs=[], LonghornInstanceManager=[])
    assert state("LONGHORN-ORPHAN-INSTANCE", f) == "pass"


def test_orphan_process_without_its_object():
    base = dict(LonghornEngine=[engine("v1-e-0", "v1")], LonghornReplica=[replica("v1-r-a", "v1")], pdbs=[])
    f = facts(LonghornInstanceManager=[im("im-1", "node-a", engines=["v1-e-0", "gone-e-0"], replicas=["v1-r-a"])],
              **base)
    findings, _ = run("LONGHORN-ORPHAN-INSTANCE", f)
    assert "gone-e-0" in findings[0].detail and "v1-r-a" not in findings[0].detail
    healthy = facts(LonghornInstanceManager=[im("im-1", "node-a", engines=["v1-e-0"], replicas=["v1-r-a"])], **base)
    assert state("LONGHORN-ORPHAN-INSTANCE", healthy) == "pass"


def _pdb(name, allowed=0):
    return {"namespace": "longhorn-system", "name": name, "owners": [], "selector": {},
            "disruptions_allowed": allowed, "expected_pods": 1, "current_healthy": 1, "desired_healthy": 1}


def test_instance_manager_pdb_on_cordoned_node_left_from_a_previous_version():
    nodes = [{"name": "node-a", "unschedulable": True}, {"name": "node-b"}]
    ims = [im("im-old", "node-a", image="lh-im:v1", engines=["v1-e-0"]), im("im-new", "node-a"),
           im("im-b", "node-b")]
    f = facts(nodes=nodes, pdbs=[_pdb("im-old"), _pdb("im-new"), _pdb("im-b")], LonghornInstanceManager=ims,
              LonghornEngine=[engine("v1-e-0", "v1")], LonghornReplica=[], LonghornOrphan=[])
    findings, _ = run("LONGHORN-ORPHAN-INSTANCE", f)
    assert [x.target for x in findings] == ["pdb/longhorn-system/im-old"]
    assert findings[0].severity == "critical" and "lh-im:v1" in findings[0].detail


def test_instance_manager_pdb_protecting_running_engines_is_expected():
    # false positive guard: a budget that protects live engines on a cordoned node is Longhorn's own
    nodes = [{"name": "node-a", "unschedulable": True}]
    f = facts(nodes=nodes, pdbs=[_pdb("im-1")], LonghornInstanceManager=[im("im-1", "node-a", engines=["v1-e-0"])],
              LonghornEngine=[engine("v1-e-0", "v1")], LonghornReplica=[], LonghornOrphan=[])
    assert state("LONGHORN-ORPHAN-INSTANCE", f) == "pass"
    # not cordoned: never the PDB variant
    f = facts(pdbs=[_pdb("im-old")], LonghornInstanceManager=[im("im-old", "node-a", image="v1"), im("im-n", "node-a")],
              LonghornEngine=[], LonghornReplica=[], LonghornOrphan=[])
    assert state("LONGHORN-ORPHAN-INSTANCE", f) == "pass"


def test_instance_manager_pdb_with_a_manual_attachment():
    nodes = [{"name": "node-a", "unschedulable": True}]
    va = obj("LonghornVolumeAttachment")
    va["spec"]["attachmentTickets"] = {"longhorn-ui": {"id": "longhorn-ui", "type": "longhorn-api", "nodeID": "node-a"}}
    f = facts(nodes=nodes, pdbs=[_pdb("im-1")], LonghornInstanceManager=[im("im-1", "node-a")],
              LonghornVolumeAttachment=[va], LonghornEngine=[], LonghornReplica=[], LonghornOrphan=[])
    findings, _ = run("LONGHORN-ORPHAN-INSTANCE", f)
    assert findings and "longhorn-api" in findings[0].detail


# --- LONGHORN-STUCK-MIGRATION --------------------------------------------------------------------

def test_stuck_migration():
    f = facts(LonghornVolume=[volume("v1", current="node-b")])
    findings, _ = run("LONGHORN-STUCK-MIGRATION", f)
    assert findings[0].severity == "critical" and "v1 (migration node node-b" in findings[0].detail
    assert state("LONGHORN-STUCK-MIGRATION", facts(LonghornVolume=[volume("v1")])) == "pass"


def test_active_migration_and_null_text_are_not_stuck():
    # a live migration sets both fields; some bundles write "null" for an empty field
    f = facts(LonghornVolume=[volume("v1", current="node-b", wanted="node-b"), volume("v2", current="null")])
    assert state("LONGHORN-STUCK-MIGRATION", f) == "pass"


# --- LONGHORN-STALE-ATTACHMENT-TICKET ------------------------------------------------------------

def attachment(name, tickets, satisfied=True):
    va = obj("LonghornVolumeAttachment")
    va["metadata"]["name"] = name
    va["spec"]["attachmentTickets"] = {k: {"id": k, "type": t, "nodeID": n} for k, (t, n) in tickets.items()}
    va["status"]["attachmentTicketStatuses"] = {k: {"id": k, "satisfied": satisfied if t == "csi-attacher" else True}
                                                for k, (t, n) in tickets.items()}
    return va


def test_stale_attachment_ticket():
    blocked = attachment("v1", {"csi-1": ("csi-attacher", "node-a"), "longhorn-ui": ("longhorn-api", "node-b")},
                         satisfied=False)
    findings, _ = run("LONGHORN-STALE-ATTACHMENT-TICKET", facts(LonghornVolumeAttachment=[blocked]))
    assert findings[0].severity == "critical"
    held = attachment("v2", {"csi-1": ("csi-attacher", "node-a"), "longhorn-ui": ("longhorn-api", "node-b")})
    findings, _ = run("LONGHORN-STALE-ATTACHMENT-TICKET", facts(LonghornVolumeAttachment=[held]))
    assert findings[0].severity == "warning"
    assert state("LONGHORN-STALE-ATTACHMENT-TICKET", facts(LonghornVolumeAttachment=[obj("LonghornVolumeAttachment")])) \
        == "pass"


def test_migration_rwx_and_lone_manual_tickets_are_normal():
    vas = [attachment("v1", {"csi-1": ("csi-attacher", "node-a"), "csi-2": ("csi-attacher", "node-b")}),
           attachment("v2", {"sm": ("share-manager-controller", "node-b"), "csi-1": ("csi-attacher", "node-a")}),
           attachment("v3", {"longhorn-ui": ("longhorn-api", "node-b")}),
           attachment("v4", {"csi-1": ("csi-attacher", "node-a"), "longhorn-ui": ("longhorn-api", "node-a")})]
    assert state("LONGHORN-STALE-ATTACHMENT-TICKET", facts(LonghornVolumeAttachment=vas)) == "pass"


# --- LONGHORN-BACKING-IMAGE-UNHEALTHY ------------------------------------------------------------

def backing(name, states, source="download", message="failed to process sync file: http://u:pw@h/x.img 404"):
    b = obj("LonghornBackingImage")
    b["metadata"]["name"] = name
    b["spec"]["sourceType"] = source
    b["spec"]["diskFileSpecMap"] = {"d%d" % i: {} for i in range(len(states))}
    b["status"]["diskFileStatusMap"] = {"d%d" % i: {"state": s, "message": message} for i, s in enumerate(states)}
    return b


def _vm_on(storage_class):
    vm = VMRecord("demo", "vm1")
    vm.disks = [{"name": "root", "storage_class": storage_class, "claim": "c"}]
    return vm


def test_backing_image_without_a_ready_copy():
    f = facts(LonghornBackingImage=[backing("vmi-1234", ["failed", "failed-and-cleanup"], source="upload")])
    findings, _ = run("LONGHORN-BACKING-IMAGE-UNHEALTHY", f)
    assert findings[0].severity == "warning" and "uploaded image" in findings[0].detail
    assert "u:pw" not in findings[0].detail and "http://..." in findings[0].detail  # URL redacted
    findings, _ = run("LONGHORN-BACKING-IMAGE-UNHEALTHY", f, vms=[_vm_on("lh-1234")])
    assert findings[0].severity == "critical" and "demo/vm1" in findings[0].detail
    old = facts(LonghornBackingImage=[backing("default-image-abcde", ["failed"])])
    assert run("LONGHORN-BACKING-IMAGE-UNHEALTHY", old, vms=[_vm_on("longhorn-image-abcde")])[0][0].severity == "critical"


def test_backing_image_with_one_ready_or_syncing_copy_passes():
    f = facts(LonghornBackingImage=[backing("a", ["failed", "ready"]), backing("b", ["in-progress"]),
                                    backing("c", ["pending", "failed"]), obj("LonghornBackingImage")])
    assert state("LONGHORN-BACKING-IMAGE-UNHEALTHY", f) == "pass"


# --- LONGHORN-STORAGE-NETWORK-NOT-APPLIED --------------------------------------------------------

def _setting(name, value="", applied=None, conditions=None):
    s = {"metadata": {"name": name}, "value": value, "status": {}}
    if applied is not None:
        s["status"]["applied"] = applied
    if conditions is not None:
        s["status"]["conditions"] = conditions
    return s


def net_facts(longhorn=(), harvester=()):
    f = facts()
    if longhorn is not None:
        f.set_settings("longhorn", {s["metadata"]["name"]: s["value"] for s in longhorn})
        f.set_setting_status("longhorn", {s["metadata"]["name"]: setting_status_of(s) for s in longhorn})
    if harvester is not None:
        f.set_settings("harvester", {s["metadata"]["name"]: s["value"] for s in harvester})
        f.set_setting_status("harvester", {s["metadata"]["name"]: setting_status_of(s) for s in harvester})
    return f


def test_storage_network_not_applied_both_rwx_names():
    for name in ("storage-network", "storage-network-for-rwx-volume-enabled", "endpoint-network-for-rwx-volume"):
        f = net_facts([_setting(name, "harvester-system/net", applied=False)], [])
        findings, _ = run("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", f)
        assert findings and name in findings[0].detail, name


def test_harvester_rwx_network_in_progress_with_age():
    cond = [{"type": "configured", "status": "False", "reason": "In Progress",
             "message": "waiting for all volumes detached: pvc-1", "lastUpdateTime": "2026-11-28T09:15:00Z"}]
    f = net_facts([], [_setting("rwx-network", '{"share-storage-network":true}', conditions=cond)])
    findings, _ = run("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", f)
    assert "rwx-network" in findings[0].detail and "2.0 days" in findings[0].detail


def test_storage_network_applied_passes_and_unread_is_na():
    done = [{"type": "configured", "status": "True", "reason": "Completed", "lastUpdateTime": "2026-11-01T00:00:00Z"}]
    f = net_facts([_setting("storage-network", "x", applied=True)], [_setting("storage-network", conditions=done),
                                                                     _setting("rwx-network")])
    assert state("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", f) == "pass"
    assert state("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", net_facts(None, None)) == "na"
    # only one of the two sources read: evaluated but marked partly not evaluable
    _, c = run("LONGHORN-STORAGE-NETWORK-NOT-APPLIED", net_facts([_setting("storage-network", applied=True)], None))
    assert c["na"] == 1 and c["finding"] == 0


# --- BACKUP-TARGET-UNAVAILABLE -------------------------------------------------------------------

def target(available, url="s3://b@r/", conditions=None):
    b = obj("LonghornBackupTarget")
    b["spec"]["backupTargetURL"] = url
    b["status"].update(available=available, conditions=conditions or [])
    return b


def test_backup_target_unavailable():
    cond = [{"type": "Unavailable", "status": "True", "reason": "Unavailable",
             "message": "failed to list nfs://10.0.0.5:/backups: timeout", "lastTransitionTime": "2026-11-30T08:15:00Z"}]
    findings, _ = run("BACKUP-TARGET-UNAVAILABLE", facts(LonghornBackupTarget=[target(False, conditions=cond)]))
    assert findings[0].severity == "warning" and "10.0.0.5" not in findings[0].detail and "60 minutes" in \
        findings[0].detail
    assert state("BACKUP-TARGET-UNAVAILABLE", facts(LonghornBackupTarget=[target(True)])) == "pass"


def test_no_backup_target_configured_is_not_unavailable():
    # an empty URL reports available false: BACKUP-COVERAGE covers the missing target
    assert state("BACKUP-TARGET-UNAVAILABLE", facts(LonghornBackupTarget=[target(False, url="")])) == "pass"


# --- LONGHORN-REBUILD-STALLED --------------------------------------------------------------------

OLD_REPLACEMENT = "2026-11-29T09:00:00Z"  # created a day before the capture: the rebuild never started


def test_rebuild_stalled_err_replica_with_stopped_replacement():
    e = engine("v1-e-0", "v1", amap=["v1-r-a", "v1-r-x"], modes={"v1-r-a": "RW", "v1-r-x": "ERR"})
    f = facts(LonghornEngine=[e], LonghornReplica=[replica("v1-r-a", "v1"),
                                                   replica("v1-r-n", "v1", "stopped", created=OLD_REPLACEMENT)],
              LonghornVolume=[volume("v1", robustness="degraded")])
    findings, _ = run("LONGHORN-REBUILD-STALLED", f)
    assert findings[0].target == "longhorn/rebuild-err"
    assert findings[0].severity == "warning" and "v1 (degraded): v1-r-x in ERR" in findings[0].detail
    assert "for 24 hours" in findings[0].detail
    f.upgrade = IN_PROGRESS
    assert run("LONGHORN-REBUILD-STALLED", f)[0][0].severity == "critical"


def test_recent_err_rebuild_is_queued_not_stalled():
    # the replacement was created 75 minutes ago (after a node reboot rebuilds queue behind the per-node limit)
    e = engine("v1-e-0", "v1", amap=["v1-r-a", "v1-r-x"], modes={"v1-r-a": "RW", "v1-r-x": "ERR"})
    f = facts(LonghornEngine=[e], LonghornReplica=[replica("v1-r-a", "v1"), replica("v1-r-n", "v1", "stopped")],
              upgrade=IN_PROGRESS)
    (finding,), _ = run("LONGHORN-REBUILD-STALLED", f)
    assert finding.target == "longhorn/rebuild-queued" and finding.severity == "warning"  # one step below critical
    f.upgrade = None
    assert run("LONGHORN-REBUILD-STALLED", f)[0][0].severity == "info"
    # the threshold is configurable
    cfg = dict(CFG, longhorn_rebuild_stalled_hours=1)
    assert run("LONGHORN-REBUILD-STALLED", f, cfg=cfg)[0][0].target == "longhorn/rebuild-err"


def test_err_rebuilds_behind_a_deadlock_are_queued_and_the_deadlock_stays():
    # the deadlocked rebuilds hold the rebuild slots: the others wait behind them, however old
    dead = engine("v1-e-0", "v1", amap=["v1-r-a"], modes={"v1-r-a": "RW", "v1-r-x": "ERR"})
    err = engine("v2-e-0", "v2", amap=["v2-r-a", "v2-r-x"], modes={"v2-r-a": "RW", "v2-r-x": "ERR"})
    f = facts(LonghornEngine=[dead, err], upgrade=IN_PROGRESS,
              LonghornReplica=[replica("v1-r-a", "v1"), replica("v1-r-b", "v1"),
                               replica("v1-r-n", "v1", "stopped", created=OLD_REPLACEMENT),
                               replica("v2-r-a", "v2"), replica("v2-r-n", "v2", "stopped", created=OLD_REPLACEMENT)])
    findings, _ = run("LONGHORN-REBUILD-STALLED", f)
    by = {x.target: x for x in findings}
    assert sorted(by) == ["longhorn/rebuild-deadlock", "longhorn/rebuild-queued"]
    assert by["longhorn/rebuild-deadlock"].severity == "critical" and by["longhorn/rebuild-queued"].severity == "warning"
    assert "behind the 1 deadlocked" in by["longhorn/rebuild-queued"].detail


def test_rebuild_deadlock_running_replica_outside_the_map():
    e = engine("v1-e-0", "v1", amap=["v1-r-a"], modes={"v1-r-a": "RW", "v1-r-x": "ERR"})
    f = facts(LonghornEngine=[e], LonghornReplica=[replica("v1-r-a", "v1"), replica("v1-r-b", "v1"),
                                                   replica("v1-r-n", "v1", "stopped")])
    findings, _ = run("LONGHORN-REBUILD-STALLED", f)
    assert [x.target for x in findings] == ["longhorn/rebuild-deadlock"] and "running v1-r-b" in findings[0].detail


def test_rebuild_in_progress_and_detached_volumes_are_not_stalled():
    rebuilding = engine("v1-e-0", "v1", amap=["v1-r-a", "v1-r-b"], modes={"v1-r-a": "RW", "v1-r-b": "WO"},
                        rebuild={"10.0.0.1:1": {"state": "in_progress", "isRebuilding": True, "progress": 40}})
    detached = engine("v2-e-0", "v2", state_="stopped")
    f = facts(LonghornEngine=[rebuilding, detached],
              LonghornReplica=[replica("v1-r-a", "v1"), replica("v1-r-b", "v1"), replica("v2-r-a", "v2", "stopped"),
                               replica("v1-r-old", "v1", "stopped", failed="2026-11-29T00:00:00Z")])
    assert state("LONGHORN-REBUILD-STALLED", f) == "pass"


def test_rebuild_reporting_an_error():
    e = engine("v1-e-0", "v1", amap=["v1-r-a"], modes={"v1-r-a": "RW"},
               rebuild={"10.0.0.2:1": {"state": "error", "error": "sync failed"}})
    f = facts(LonghornEngine=[e], LonghornReplica=[replica("v1-r-a", "v1")])
    assert run("LONGHORN-REBUILD-STALLED", f)[0][0].target == "longhorn/rebuild-error"


# --- LONGHORN-SHAREMANAGER-UNHEALTHY -------------------------------------------------------------

def nfs(name, desired, current, endpoint="10.0.0.20"):
    n = obj("NetworkFilesystem")
    n["metadata"]["name"] = name
    n["spec"]["desiredState"] = desired
    n["status"].update(state=current, endpoint=endpoint)
    return n


def test_sharemanager_unhealthy():
    for bad in (nfs("v1", "Enabled", "Disabled"), nfs("v1", "Enabled", "Unknown"), nfs("v1", "Enabled", "Enabled", "")):
        findings, _ = run("LONGHORN-SHAREMANAGER-UNHEALTHY", facts(NetworkFilesystem=[bad]))
        assert findings and findings[0].severity == "warning"
    assert state("LONGHORN-SHAREMANAGER-UNHEALTHY", facts(NetworkFilesystem=[nfs("v1", "Enabled", "Enabled")])) == "pass"


def test_disabled_export_and_enabling_are_normal():
    # false positive guard: a stopped share manager with a Disabled export has no consumer
    f = facts(NetworkFilesystem=[nfs("v1", "Disabled", "Disabled", ""), nfs("v2", "Enabled", "Enabling", "")])
    assert state("LONGHORN-SHAREMANAGER-UNHEALTHY", f) == "pass"


# --- LONGHORN-IM-RESTARTS ------------------------------------------------------------------------

def im_pod(name, node, restarts=0, reason="Error", finished="2026-11-29T09:00:00Z"):
    p = obj("SystemPod")
    p["metadata"].update(name=name, namespace="longhorn-system", labels={"longhorn.io/component": "instance-manager"})
    p["spec"]["nodeName"] = node
    p["status"]["containerStatuses"] = [{"name": "instance-manager", "ready": True, "restartCount": restarts,
                                         "lastState": {"terminated": {"reason": reason, "finishedAt": finished}}
                                         if restarts else {}}]
    return p


def test_im_restarts_recent_and_on_several_nodes():
    f = facts(SystemPod=[im_pod("instance-manager-a", "node-a", restarts=2)])
    findings, _ = run("LONGHORN-IM-RESTARTS", f)
    assert findings[0].severity == "warning"
    f = facts(SystemPod=[im_pod("instance-manager-a", "node-a", 1), im_pod("instance-manager-b", "node-b", 1)])
    assert run("LONGHORN-IM-RESTARTS", f)[0][0].severity == "critical"


def test_im_restarts_old_or_from_a_reboot_are_left_out():
    f = facts(SystemPod=[im_pod("instance-manager-a", "node-a", 3, finished="2026-09-01T00:00:00Z"),
                         im_pod("instance-manager-b", "node-b", 1, reason="Unknown"),
                         im_pod("instance-manager-c", "node-b")])
    assert state("LONGHORN-IM-RESTARTS", f) == "pass"


def test_im_restarts_na_without_any_instance_manager_pod():
    other = obj("SystemPod")
    other["metadata"].update(name="x", namespace="kube-system", labels={})
    # longhorn-system not collected (or a partial bundle): not a pass
    assert run("LONGHORN-IM-RESTARTS", facts(SystemPod=[other]))[1] == {"pass": 0, "finding": 0, "na": 1}
    im = obj("LonghornInstanceManager")
    assert run("LONGHORN-IM-RESTARTS", facts(SystemPod=[other], LonghornInstanceManager=[im]))[1]["na"] == 1
    # no instance manager at all (no Longhorn node), read as such: nothing can restart
    assert run("LONGHORN-IM-RESTARTS", facts(SystemPod=[other], LonghornInstanceManager=[]))[1]["pass"] == 1


def test_im_liveness_events():
    f = facts(SystemPod=[im_pod("instance-manager-a", "node-a")])
    f._raw_warning_events = [{"namespace": "longhorn-system", "reason": "Unhealthy", "kind": "Pod",
                              "name": "instance-manager-a", "count": 4, "message": "Liveness probe failed: timeout"}]
    findings, _ = run("LONGHORN-IM-RESTARTS", f)
    assert "node-a" in findings[0].detail and "liveness" in findings[0].detail


# --- scale, bundle and live paths ----------------------------------------------------------------

def test_800_volumes_stay_fast_and_the_detail_is_bounded():
    n = 800
    engines, replicas, volumes, vas = [], [], [], []
    for i in range(n):
        v = "pvc-%04d" % i
        engines.append(engine(v + "-e-0", v, amap=[v + "-r-a", v + "-r-x"], modes={v + "-r-a": "RW", v + "-r-x": "ERR"}))
        replicas += [replica(v + "-r-a", v), replica(v + "-r-n", v, "stopped")]
        volumes.append(volume(v, current="node-b"))
        vas.append(attachment(v, {"csi-1": ("csi-attacher", "node-a")}))
    ims = [im("im-%d" % k, "node-a", engines=[e["metadata"]["name"] for e in engines[k::4]],
              replicas=[r["metadata"]["name"] for r in replicas[k::4]]) for k in range(4)]
    f = facts(LonghornEngine=engines, LonghornReplica=replicas, LonghornVolume=volumes, LonghornVolumeAttachment=vas,
              LonghornInstanceManager=ims, LonghornOrphan=[], pdbs=[])
    start = time.monotonic()
    for rid in LOT_B:
        run(rid, f)
    assert time.monotonic() - start < 2.0
    findings, _ = run("LONGHORN-REBUILD-STALLED", f)
    assert findings[0].detail.startswith("800 volume(s)") and "and 790 more" in findings[0].detail
    assert len(findings[0].detail) < 2000


def test_healthy_extended_bundle_gives_no_lot_b_finding(tmp_path):
    result = audit(bundle=extended_bundle(tmp_path), cluster_name="demo")
    c = result.clusters[0]
    assert not [f for f in c.findings if f.rule_id in LOT_B]
    for rid in ("LONGHORN-MULTIPLE-ACTIVE-ENGINES", "LONGHORN-ORPHAN-INSTANCE", "LONGHORN-STALE-ATTACHMENT-TICKET",
                "LONGHORN-BACKING-IMAGE-UNHEALTHY", "BACKUP-TARGET-UNAVAILABLE", "LONGHORN-REBUILD-STALLED",
                "LONGHORN-SHAREMANAGER-UNHEALTHY", "LONGHORN-IM-RESTARTS"):
        assert c.counts[rid]["pass"] == 1, rid


def test_bundle_findings_end_to_end(tmp_path):
    e2 = copy.deepcopy(obj("LonghornEngine"))
    e2["metadata"]["name"] = "pvc-0001-e-1"
    e2["spec"]["nodeID"] = "node-b"
    bi = backing("default-image-abcde", ["failed"])
    bt = target(False, conditions=[{"type": "Unavailable", "status": "True", "message": "boom"}])
    path = extended_bundle(tmp_path, overrides={"LonghornEngine": [obj("LonghornEngine"), e2],
                                                "LonghornBackingImage": [bi], "LonghornBackupTarget": [bt]})
    c = audit(bundle=path, cluster_name="demo").clusters[0]
    got = {f.rule_id for f in c.findings}
    assert {"LONGHORN-MULTIPLE-ACTIVE-ENGINES", "LONGHORN-BACKING-IMAGE-UNHEALTHY", "BACKUP-TARGET-UNAVAILABLE"} <= got

