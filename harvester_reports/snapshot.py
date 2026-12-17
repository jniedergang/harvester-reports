from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

KINDS = (
    "VirtualMachine", "VirtualMachineInstance", "NetworkAttachmentDefinition",
    "Node", "Setting", "KubeVirt",
    # 0.4.0
    "VirtualMachineInstanceMigration", "PersistentVolumeClaim", "StorageClass", "VirtualMachineBackup",
    "LonghornVolume", "LonghornSetting", "VlanConfig", "ClusterNetwork", "LauncherPod",
    # 0.8.0
    "LonghornNode", "VlanStatus",
    # 0.9.0: Warning events (core v1) and PodDisruptionBudgets
    "Event", "PodDisruptionBudget",
    # 0.12.0: KSM per node (Harvester ksmtuned)
    "Ksmtuned",
    # 0.13.0: upgrade, Rancher and Longhorn objects, all optional and trimmed at read time (SLIMMERS)
    "HarvesterUpgrade", "UpgradePlan", "CapiMachine", "CapiCluster", "FleetCluster", "FleetBundle",
    "CustomResourceDefinition", "LonghornEngine", "LonghornReplica", "LonghornVolumeAttachment",
    "LonghornBackingImage", "LonghornInstanceManager", "LonghornOrphan", "LonghornBackupTarget",
    "NetworkFilesystem", "Addon", "PciDeviceClaim", "BlockDevice", "ResourceQuota", "HelmChart", "IngressClass",
    "SystemPod",
    # 0.14.0: KubeVirt hotplug attachment pods (hp-volume-*) of the VM namespaces
    "HotplugPod",
    # 0.15.0: the Jobs of harvester-system (the upgrade pre-drain and post-drain Jobs)
    "SystemJob",
)
# 0.13.0 kinds: every object is reduced by its slimmer (below) as soon as it is read, live or from a
# bundle, so that only the fields the rules use are ever held. Each slim object keeps the Kubernetes
# shape (metadata / spec / status) with only the listed keys, so that a dotted path such as
# "spec.enabled" means the same thing on the slim object as on the cluster.
SLIM_KINDS = KINDS[KINDS.index("HarvesterUpgrade"):]
# namespaces whose pods are read as SystemPod (exact names, or prefixes ending with "-")
SYSTEM_NAMESPACES = ("harvester-system", "longhorn-system", "kube-system", "cattle-", "fleet-")
MESSAGE_MAX = 300  # characters kept of a condition or status message
LIST_MAX = 50  # entries kept of a list inside one object (conditions, non-ready resources...)
EVENT_MESSAGE_MAX = 300  # characters of an event message kept

# Only these fields of a virt-launcher pod are kept (never its env or volumes; of its containers, only the image
# and the volume mount paths of the compute container, 0.15.0).
LAUNCHER_LABELS = ("vm.kubevirt.io/name", "kubevirt.io/created-by", "kubevirt.io/migrationJobUID")


def slim_launcher_pod(pod: dict) -> dict:
    """Reduce a virt-launcher pod to what the scheduling rules need: name, namespace, VM label,
    node, nodeSelector, required node affinity and phase; 0.15.0: the image and the volume mount paths of the
    compute container (VM-UEFI-FLASH-SIZE), never its environment."""
    meta, spec = pod.get("metadata") or {}, pod.get("spec") or {}
    labels = meta.get("labels") or {}
    required = (((spec.get("affinity") or {}).get("nodeAffinity") or {})
                .get("requiredDuringSchedulingIgnoredDuringExecution") or {})
    out_meta = {"name": meta.get("name", ""), "namespace": meta.get("namespace", ""),
                "labels": {k: str(labels[k]) for k in LAUNCHER_LABELS if k in labels}}
    # 0.13.0: uid (VM-QEMU-OOM), creation and deletion times (VMI-STATE-DESYNC), when present
    out_meta.update({k: str(meta[k]) for k in ("uid", "creationTimestamp", "deletionTimestamp") if meta.get(k)})
    compute = next((c for c in spec.get("containers") or [] if isinstance(c, dict) and c.get("name") == "compute"), {})
    return {
        "metadata": out_meta,
        "spec": {"nodeName": spec.get("nodeName", ""),
                 "nodeSelector": {str(k): str(v) for k, v in (spec.get("nodeSelector") or {}).items()},
                 "nodeSelectorTerms": required.get("nodeSelectorTerms") or [],
                 "image": str(compute.get("image") or ""),
                 "mountPaths": [str(m.get("mountPath") or "") for m in compute.get("volumeMounts") or []
                                if isinstance(m, dict)][:LIST_MAX]},
        "status": {"phase": (pod.get("status") or {}).get("phase", "")},
    }


def slim_event(ev: dict) -> dict:
    """A Warning event reduced to reason, involved object, count, times, source and the start of
    its message (the rest of the object is dropped). Events created through events.k8s.io carry
    their count and last time in series and eventTime."""
    meta, inv, series = ev.get("metadata") or {}, ev.get("involvedObject") or ev.get("regarding") or {}, \
        ev.get("series") or {}
    count = ev.get("count") or ev.get("deprecatedCount") or series.get("count") or 1
    last = (ev.get("lastTimestamp") or ev.get("deprecatedLastTimestamp") or series.get("lastObservedTime")
            or ev.get("eventTime") or meta.get("creationTimestamp") or "")
    first = ev.get("firstTimestamp") or ev.get("deprecatedFirstTimestamp") or ev.get("eventTime") or meta.get(
        "creationTimestamp") or ""
    source = ev.get("source") or ev.get("deprecatedSource") or {}
    return {"metadata": {"namespace": str(meta.get("namespace") or ""), "name": str(meta.get("name") or "")},
            "type": str(ev.get("type") or ""), "reason": str(ev.get("reason") or ""),
            "message": str(ev.get("message") or ev.get("note") or "")[:EVENT_MESSAGE_MAX],
            "count": int(count) if str(count).isdigit() else 1,
            "firstTimestamp": "" if str(first) == "null" else str(first),
            "lastTimestamp": "" if str(last) == "null" else str(last),
            "involvedObject": {"kind": str(inv.get("kind") or ""), "name": str(inv.get("name") or ""),
                               "namespace": str(inv.get("namespace") or "")},
            "source": {"component": str(source.get("component") or ev.get("reportingController")
                                        or ev.get("reportingComponent") or ""), "host": str(source.get("host") or "")}}


def slim_pdb(pdb: dict) -> dict:
    """A PodDisruptionBudget reduced to its name, owners, selector, budget and status counters."""
    meta, spec, status = pdb.get("metadata") or {}, pdb.get("spec") or {}, pdb.get("status") or {}
    return {"metadata": {"namespace": str(meta.get("namespace") or ""), "name": str(meta.get("name") or ""),
                         "ownerReferences": [{"kind": str(o.get("kind") or ""), "name": str(o.get("name") or "")}
                                             for o in meta.get("ownerReferences") or [] if isinstance(o, dict)]},
            "spec": {k: spec[k] for k in ("selector", "minAvailable", "maxUnavailable") if k in spec},
            "status": {k: status[k] for k in ("disruptionsAllowed", "expectedPods", "currentHealthy", "desiredHealthy")
                       if k in status}}


def is_system_namespace(ns: str) -> bool:
    return any(ns == p or (p.endswith("-") and ns.startswith(p)) for p in SYSTEM_NAMESPACES)


def _d(value) -> dict:
    return value if isinstance(value, dict) else {}


def _l(value) -> list:
    return value if isinstance(value, list) else []


def _s(value, limit: int = MESSAGE_MAX) -> str:
    return "" if value is None else str(value)[:limit]


def _meta(obj: dict, labels=(), annotations=(), annotation_prefixes=(), created: bool = False) -> dict:
    meta = _d(obj.get("metadata"))
    out = {"name": _s(meta.get("name")), "namespace": _s(meta.get("namespace"))}
    lab, ann = _d(meta.get("labels")), _d(meta.get("annotations"))
    if labels:
        out["labels"] = {k: _s(lab[k]) for k in labels if k in lab}
    if annotations or annotation_prefixes:
        out["annotations"] = {str(k): _s(v) for k, v in ann.items()
                              if k in annotations or any(str(k).startswith(p) for p in annotation_prefixes)}
    if created:
        out["creationTimestamp"] = _s(meta.get("creationTimestamp"))
    return out


def _conditions(conds) -> List[dict]:
    return [{"type": _s(c.get("type")), "status": _s(c.get("status")), "reason": _s(c.get("reason")),
             "message": _s(c.get("message")), "lastTransitionTime": _s(c.get("lastTransitionTime"))}
            for c in _l(conds)[:LIST_MAX] if isinstance(c, dict)]


def _conditions_updated(conds) -> List[dict]:
    """_conditions plus lastUpdateTime: wrangler-managed objects (Harvester upgrades, upgrade plans) set
    only that time on their conditions."""
    out = _conditions(conds)
    raw = [c for c in _l(conds)[:LIST_MAX] if isinstance(c, dict)]
    for slim, c in zip(out, raw):
        slim["lastUpdateTime"] = _s(c.get("lastUpdateTime"))
    return out


def _pick(src: dict, keys) -> dict:
    return {k: src[k] for k in keys if k in src}


PAUSE_MAP = "harvesterhci.io/node-upgrade-pause-map"
# 0.15.0: the shutdownVMOnMigrationFailure option of upgrade-config, frozen on the upgrade when the nodes start
SHUTDOWN_ON_FAILURE = "harvesterhci.io/shutdown-vm-on-migration-failure"


def _pause_map_changed(o: dict) -> str:
    """The time of the last write of the node pause map annotation, from metadata.managedFields (the
    entries that own that annotation), "" when unknown (live reads drop managedFields)."""
    times = []
    for entry in _l(_d(o.get("metadata")).get("managedFields")):
        fields = _d(_d(_d(entry).get("fieldsV1")).get("f:metadata")).get("f:annotations")
        if isinstance(fields, dict) and "f:" + PAUSE_MAP in fields:
            times.append(_s(entry.get("time")))
    return max(times) if times else ""


def slim_upgrade(o: dict) -> dict:
    """upgrades.harvesterhci.io: labels latestUpgrade, upgradeState, upgradeCleanup; the node pause map and
    shutdown-vm-on-migration-failure annotations and the time the pause map was last written (pauseMapChanged);
    spec.version; status conditions (with lastUpdateTime), per-node state, previous version."""
    st = _d(o.get("status"))
    nodes = {str(n): {"state": _s(_d(v).get("state")), "reason": _s(_d(v).get("reason")),
                      "message": _s(_d(v).get("message"))} for n, v in list(_d(st.get("nodeStatuses")).items())[:500]}
    meta = _meta(o, labels=("harvesterhci.io/latestUpgrade", "harvesterhci.io/upgradeState",
                            "harvesterhci.io/upgradeCleanup"), annotations=(PAUSE_MAP, SHUTDOWN_ON_FAILURE),
                 created=True)
    meta["pauseMapChanged"] = _pause_map_changed(o)
    return {"metadata": meta,
            "spec": {"version": _s(_d(o.get("spec")).get("version"))},
            "status": {"conditions": _conditions_updated(st.get("conditions")), "nodeStatuses": nodes,
                       "previousVersion": _s(st.get("previousVersion"))}}


def slim_plan(o: dict) -> dict:
    """plans.upgrade.cattle.io: the Harvester upgrade labels, spec.version or upgrade image, conditions (with
    lastUpdateTime), nodes applying, latest version and hash."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o, labels=("harvesterhci.io/upgrade", "harvesterhci.io/upgradeComponent")),
            "spec": {"version": _s(spec.get("version")), "image": _s(_d(spec.get("upgrade")).get("image"))},
            "status": {"conditions": _conditions_updated(st.get("conditions")),
                       "applying": [_s(x) for x in _l(st.get("applying"))[:500]],
                       "latestVersion": _s(st.get("latestVersion")), "latestHash": _s(st.get("latestHash"))}}


def slim_machine(o: dict) -> dict:
    """machines.cluster.x-k8s.io: nodeRef name, phase, conditions (v1beta2, else the deprecated v1beta1 ones)."""
    st = _d(o.get("status"))
    conds = st.get("conditions") or _d(_d(st.get("deprecated")).get("v1beta1")).get("conditions")
    return {"metadata": _meta(o),
            "status": {"nodeRef": {"name": _s(_d(st.get("nodeRef")).get("name"))}, "phase": _s(st.get("phase")),
                       "conditions": _conditions(conds)}}


def slim_cluster(o: dict) -> dict:
    """clusters.cluster.x-k8s.io and clusters.fleet.cattle.io: spec.paused and the conditions."""
    st = _d(o.get("status"))
    return {"metadata": _meta(o), "spec": {"paused": _d(o.get("spec")).get("paused") is True},
            "status": {"conditions": _conditions(st.get("conditions"))}}


BUNDLE_SUMMARY_KEYS = ("desiredReady", "ready", "notReady", "modified", "waitApplied", "errApplied", "outOfSync",
                       "pending", "unknown")


def slim_fleet_bundle(o: dict) -> dict:
    """bundles.fleet.cattle.io: status.summary counters and non-ready resources; whether spec.helm is set."""
    summary = _d(_d(o.get("status")).get("summary"))
    out = {k: summary[k] for k in BUNDLE_SUMMARY_KEYS if isinstance(summary.get(k), int)}
    out["nonReadyResources"] = [{"name": _s(r.get("name")), "bundleState": _s(r.get("bundleState"))}
                                for r in _l(summary.get("nonReadyResources"))[:LIST_MAX] if isinstance(r, dict)]
    return {"metadata": _meta(o), "spec": {"helm": bool(_d(o.get("spec")).get("helm"))},
            "status": {"summary": out}}


def slim_crd(o: dict) -> dict:
    """customresourcedefinitions: the name and the Helm ownership label and annotation only."""
    return {"metadata": _meta(o, labels=("app.kubernetes.io/managed-by",),
                              annotations=("meta.helm.sh/release-name",))}


def slim_engine(o: dict) -> dict:
    """engines.longhorn.io: volume, node, active, size, state, expansion error, replica modes, rebuild
    status and the replica names of spec.replicaAddressMap (keys only, the addresses are dropped); 0.15.0: the
    engine image wanted and running (spec.image, status.currentImage), the creation and deletion times (an extra
    engine being deleted at the end of a migration is not a stray one)."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    meta = _meta(o, created=True)
    if _d(o.get("metadata")).get("deletionTimestamp"):
        meta["deletionTimestamp"] = _s(o["metadata"]["deletionTimestamp"])
    rebuild = {str(k): {"state": _s(_d(v).get("state")), "isRebuilding": _d(v).get("isRebuilding") is True,
                        "progress": _d(v).get("progress") if isinstance(_d(v).get("progress"), int) else None,
                        "error": _s(_d(v).get("error"))} for k, v in list(_d(st.get("rebuildStatus")).items())[:LIST_MAX]}
    return {"metadata": meta,
            "spec": {"volumeName": _s(spec.get("volumeName")), "nodeID": _s(spec.get("nodeID")),
                     "active": spec.get("active") is True, "volumeSize": _s(spec.get("volumeSize")),
                     "replicaAddressMap": sorted(str(k) for k in _d(spec.get("replicaAddressMap")))[:LIST_MAX],
                     "image": _s(spec.get("image"))},
            "status": {"currentState": _s(st.get("currentState")), "currentSize": _s(st.get("currentSize")),
                       "currentImage": _s(st.get("currentImage")),
                       "lastExpansionError": _s(st.get("lastExpansionError")),
                       "lastExpansionFailedAt": _s(st.get("lastExpansionFailedAt")),
                       "replicaModeMap": {str(k): _s(v) for k, v in list(_d(st.get("replicaModeMap")).items())[:LIST_MAX]},
                       "rebuildStatus": rebuild}}


def slim_replica(o: dict) -> dict:
    """replicas.longhorn.io: volume, node, disk, failedAt, desired and current state; the creation time (a replacement replica
    is created when its rebuild is scheduled: LONGHORN-REBUILD-STALLED dates a rebuild that does not start)."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o, created=True),
            "spec": {k: _s(spec.get(k)) for k in ("volumeName", "nodeID", "diskID", "failedAt", "desireState")},
            "status": {"currentState": _s(st.get("currentState"))}}


def slim_volume_attachment(o: dict) -> dict:
    """volumeattachments.longhorn.io: the tickets (id, type, node) and whether each is satisfied."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    tickets = {str(k): {"id": _s(_d(v).get("id")), "type": _s(_d(v).get("type")), "nodeID": _s(_d(v).get("nodeID"))}
               for k, v in list(_d(spec.get("attachmentTickets")).items())[:LIST_MAX]}
    statuses = {str(k): {"satisfied": _d(v).get("satisfied") is True,
                         "conditions": _conditions(_d(v).get("conditions"))}
                for k, v in list(_d(st.get("attachmentTicketStatuses")).items())[:LIST_MAX]}
    return {"metadata": _meta(o), "spec": {"attachmentTickets": tickets},
            "status": {"attachmentTicketStatuses": statuses}}


def slim_backing_image(o: dict) -> dict:
    """backingimages.longhorn.io: the source type (download, upload...), the disks it should be on (keys
    only) and each copy's state and message."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o),
            "spec": {"sourceType": _s(spec.get("sourceType")),
                     "diskFileSpecMap": sorted(str(k) for k in _d(spec.get("diskFileSpecMap")))[:LIST_MAX]},
            "status": {"diskFileStatusMap": {str(k): {"state": _s(_d(v).get("state")),
                                                      "message": _s(_d(v).get("message"))}
                                             for k, v in list(_d(st.get("diskFileStatusMap")).items())[:LIST_MAX]}}}


def _count(value) -> int:
    return len(value) if isinstance(value, (dict, list)) else 0


INSTANCE_NAMES_MAX = 5000  # instance names kept per instance manager (a busy node runs several hundred)


def _names(value) -> List[str]:
    return sorted(str(k) for k in _d(value))[:INSTANCE_NAMES_MAX]


def slim_instance_manager(o: dict) -> dict:
    """instancemanagers.longhorn.io: node, type, image, state, how many engine and replica instances it
    runs and their names (the keys of instanceEngines and instanceReplicas, which are the Engine and
    Replica object names: LONGHORN-ORPHAN-INSTANCE looks for a running process without its object)."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o), "spec": {"nodeID": _s(spec.get("nodeID")), "type": _s(spec.get("type")),
                                           "image": _s(spec.get("image"))},
            "status": {"currentState": _s(st.get("currentState")),
                       "instanceEngines": _count(st.get("instanceEngines")),
                       "instanceReplicas": _count(st.get("instanceReplicas")),
                       "instances": _count(st.get("instances")),
                       "instanceEngineNames": _names(st.get("instanceEngines")),
                       "instanceReplicaNames": _names(st.get("instanceReplicas"))}}


def slim_orphan(o: dict) -> dict:
    """orphans.longhorn.io: orphan type and node."""
    spec = _d(o.get("spec"))
    return {"metadata": _meta(o), "spec": {"orphanType": _s(spec.get("orphanType")), "nodeID": _s(spec.get("nodeID"))}}


def url_scheme(url) -> str:
    """The scheme of a URL ("s3", "nfs"...), "" when none: never the rest (host, bucket, credentials)."""
    text = str(url or "").strip()
    head, sep, _ = text.partition("://")
    return head.lower()[:16] if sep and head.isalnum() else ""


def slim_backup_target(o: dict) -> dict:
    """backuptargets.longhorn.io: the URL scheme only (never the URL), availability, conditions, last sync."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o), "spec": {"backupTargetScheme": url_scheme(spec.get("backupTargetURL")),
                                           "backupTargetSet": bool(str(spec.get("backupTargetURL") or "").strip())},
            "status": {"available": st.get("available") is True, "conditions": _conditions(st.get("conditions")),
                       "lastSyncedAt": _s(st.get("lastSyncedAt"))}}


def slim_network_filesystem(o: dict) -> dict:
    """networkfilesystems.harvesterhci.io: desired and current state, whether an endpoint is set
    (upstream spells the preferred nodes key perferredNodes)."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o),
            "spec": {"desiredState": _s(spec.get("desiredState")),
                     "perferredNodes": [_s(x) for x in _l(spec.get("perferredNodes"))[:LIST_MAX]]},
            "status": {"state": _s(st.get("state")), "endpointSet": bool(str(st.get("endpoint") or "").strip())}}


def slim_addon(o: dict) -> dict:
    """addons.harvesterhci.io: enabled, version, chart and status."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o),
            "spec": {"enabled": spec.get("enabled") is True, "version": _s(spec.get("version")),
                     "chart": _s(spec.get("chart"))},
            "status": {"status": _s(st.get("status"))}}


def slim_pci_claim(o: dict) -> dict:
    """pcideviceclaims.devices.harvesterhci.io: user, node and whether passthrough is enabled."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o), "spec": {"userName": _s(spec.get("userName")), "nodeName": _s(spec.get("nodeName"))},
            "status": {"passthroughEnabled": st.get("passthroughEnabled") is True}}


def slim_block_device(o: dict) -> dict:
    """blockdevices.harvesterhci.io: node, drive type, device path and whether it is provisioned."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    dev = _d(st.get("deviceStatus"))
    provision = spec.get("provision")
    if not isinstance(provision, bool):
        provision = _d(spec.get("fileSystem")).get("provisioned") is True
    return {"metadata": _meta(o), "spec": {"nodeName": _s(spec.get("nodeName")), "provisioned": provision},
            "status": {"deviceStatus": {"devPath": _s(dev.get("devPath")),
                                        "details": {"driveType": _s(_d(dev.get("details")).get("driveType"))}},
                       "provisionPhase": _s(st.get("provisionPhase"))}}


QUOTA_KEYS = ("limits.cpu", "limits.memory", "requests.cpu", "requests.memory", "cpu", "memory")


def slim_resource_quota(o: dict) -> dict:
    """resourcequotas: hard and used cpu and memory (limits and requests), harvesterhci.io/migrating* annotations."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o, annotation_prefixes=("harvesterhci.io/migrating",)),
            "spec": {"hard": {k: _s(v) for k, v in _pick(_d(spec.get("hard")), QUOTA_KEYS).items()}},
            "status": {"used": {k: _s(v) for k, v in _pick(_d(st.get("used")), QUOTA_KEYS).items()}}}


def slim_name(o: dict) -> dict:
    """helmcharts.helm.cattle.io (kube-system) and ingressclasses: the name only."""
    return {"metadata": _meta(o)}


SYSTEM_POD_LABELS = ("app", "longhorn.io/component", "kubevirt.io")


def slim_system_pod(o: dict) -> dict:
    """A pod of a system namespace: node, phase, Ready condition, per container restarts and last
    termination, owner, creation time, uid, and the labels app, longhorn.io/component and kubevirt.io."""
    meta, spec, st = _d(o.get("metadata")), _d(o.get("spec")), _d(o.get("status"))
    ready = next((c for c in _l(st.get("conditions")) if isinstance(c, dict) and c.get("type") == "Ready"), None)
    containers = []
    for c in _l(st.get("containerStatuses"))[:LIST_MAX]:
        if not isinstance(c, dict):
            continue
        term = _d(_d(c.get("lastState")).get("terminated"))
        containers.append({"name": _s(c.get("name")), "ready": c.get("ready") is True,
                           "restartCount": c.get("restartCount") if isinstance(c.get("restartCount"), int) else 0,
                           "lastState": {"terminated": {"reason": _s(term.get("reason")),
                                                        "finishedAt": _s(term.get("finishedAt"))}} if term else {}})
    owner = next((r for r in _l(meta.get("ownerReferences")) if isinstance(r, dict)), {})
    out = _meta(o, labels=SYSTEM_POD_LABELS, created=True)  # 0.14.0: creation time, for the age gate
    out["uid"] = _s(meta.get("uid"))  # 0.14.0: names the pod of a memory cgroup OOM kill (HOST-KERNEL-ERRORS)
    out["ownerReferences"] = [{"kind": _s(owner.get("kind")), "name": _s(owner.get("name"))}] if owner else []
    return {"metadata": out, "spec": {"nodeName": _s(spec.get("nodeName"))},
            "status": {"phase": _s(st.get("phase")),
                       "ready": None if ready is None else {"status": _s(ready.get("status")),
                                                            "reason": _s(ready.get("reason"))},
                       "containerStatuses": containers}}


HOTPLUG_LABEL = "hotplug-disk"  # kubevirt.io label of the hotplug attachment pods


def slim_hotplug_pod(o: dict) -> dict:
    """A KubeVirt hotplug attachment pod (hp-volume-*): name, namespace, creation time, owner (the virt-launcher
    pod), node, the claims it mounts (names only), phase and the reason of a PodScheduled condition that is
    False."""
    meta, spec, st = _d(o.get("metadata")), _d(o.get("spec")), _d(o.get("status"))
    owner = next((r for r in _l(meta.get("ownerReferences")) if isinstance(r, dict)), {})
    sched = next((c for c in _l(st.get("conditions")) if isinstance(c, dict) and c.get("type") == "PodScheduled"
                  and c.get("status") == "False"), {})
    out = _meta(o, created=True)
    if meta.get("deletionTimestamp"):  # fix round: a pod being deleted is waiting for garbage collection
        out["deletionTimestamp"] = _s(meta.get("deletionTimestamp"))
    out["ownerReferences"] = [{"kind": _s(owner.get("kind")), "name": _s(owner.get("name"))}] if owner else []
    claims = [_s(_d(v.get("persistentVolumeClaim")).get("claimName")) for v in _l(spec.get("volumes"))
              if isinstance(v, dict) and _d(v.get("persistentVolumeClaim")).get("claimName")]
    return {"metadata": out, "spec": {"nodeName": _s(spec.get("nodeName")), "claims": claims[:LIST_MAX]},
            "status": {"phase": _s(st.get("phase")), "unscheduledReason": _s(sched.get("reason"))}}


JOB_LABELS = ("harvesterhci.io/upgrade", "harvesterhci.io/upgradeJobType", "harvesterhci.io/upgradeComponent",
              "harvesterhci.io/node")


def slim_job(o: dict) -> dict:
    """jobs.batch of harvester-system (0.15.0): name, the Harvester upgrade labels, spec.suspend, the
    conditions and the start time (never the pod template: its command, environment and image)."""
    spec, st = _d(o.get("spec")), _d(o.get("status"))
    return {"metadata": _meta(o, labels=JOB_LABELS, created=True), "spec": {"suspend": spec.get("suspend") is True},
            "status": {"conditions": _conditions(st.get("conditions")), "startTime": _s(st.get("startTime"))}}


def _owner_finished_at(pod: dict) -> str:
    """When a virt-launcher pod that is not running stopped: the latest end of its containers, else the last
    change of its Ready condition to False; empty when the pod records neither."""
    st = _d(pod.get("status"))
    ends = [_s(_d(_d(c.get("state")).get("terminated")).get("finishedAt")) for c in _l(st.get("containerStatuses"))
            if isinstance(c, dict)]
    ends = [t for t in ends if t and t != "null"]
    if ends:
        return max(ends)  # RFC 3339 UTC times sort as text
    ready = next((c for c in _l(st.get("conditions")) if isinstance(c, dict) and c.get("type") == "Ready"
                  and c.get("status") == "False"), {})
    t = _s(ready.get("lastTransitionTime"))
    return "" if t == "null" else t


def launcher_owner_states(pods) -> Dict[Tuple[str, str], dict]:
    """(namespace, name) -> phase and stop time of the virt-launcher pods that are not Running, for the hotplug
    pods they own (a VM just stopped, the source pod of a finished migration)."""
    out = {}
    for p in pods or []:
        if not isinstance(p, dict):
            continue
        meta, st = _d(p.get("metadata")), _d(p.get("status"))
        if _d(meta.get("labels")).get("kubevirt.io") != "virt-launcher" or st.get("phase") == "Running":
            continue
        out[(_s(meta.get("namespace")), _s(meta.get("name")))] = {"phase": _s(st.get("phase")),
                                                                   "finishedAt": _owner_finished_at(p)}
    return out


def attach_owner_states(hotplug_pods: List[dict], states: Dict[Tuple[str, str], dict]) -> List[dict]:
    """Record on each slim hotplug pod the state of its owner pod when that pod exists but is not Running
    (status.owner); the rule then waits the configured delay after the owner stopped."""
    for p in hotplug_pods:
        meta = p.get("metadata") or {}
        owner = next((o for o in meta.get("ownerReferences") or [] if o.get("kind") == "Pod"), None)
        state = owner and states.get((meta.get("namespace", ""), owner.get("name", "")))
        if state:
            p["status"]["owner"] = dict(state)
    return hotplug_pods


SLIMMERS = {
    "HarvesterUpgrade": slim_upgrade, "UpgradePlan": slim_plan, "CapiMachine": slim_machine,
    "CapiCluster": slim_cluster, "FleetCluster": slim_cluster, "FleetBundle": slim_fleet_bundle,
    "CustomResourceDefinition": slim_crd, "LonghornEngine": slim_engine, "LonghornReplica": slim_replica,
    "LonghornVolumeAttachment": slim_volume_attachment, "LonghornBackingImage": slim_backing_image,
    "LonghornInstanceManager": slim_instance_manager, "LonghornOrphan": slim_orphan,
    "LonghornBackupTarget": slim_backup_target, "NetworkFilesystem": slim_network_filesystem, "Addon": slim_addon,
    "PciDeviceClaim": slim_pci_claim, "BlockDevice": slim_block_device, "ResourceQuota": slim_resource_quota,
    "HelmChart": slim_name, "IngressClass": slim_name, "SystemPod": slim_system_pod,
    "HotplugPod": slim_hotplug_pod, "SystemJob": slim_job,
}


def keep_item(kind: str, obj: dict) -> bool:
    """Objects of a listed kind that are kept at all: system pods of the system namespaces only (never
    a virt-launcher pod), Helm charts of kube-system only, hotplug pods labelled kubevirt.io=hotplug-disk, Jobs of
    harvester-system only."""
    ns = str(_d(obj.get("metadata")).get("namespace") or "")
    if kind == "SystemPod":
        labels = _d(_d(obj.get("metadata")).get("labels"))
        return is_system_namespace(ns) and labels.get("kubevirt.io") != "virt-launcher"
    if kind == "HelmChart":
        return ns == "kube-system"
    if kind == "SystemJob":
        return ns == "harvester-system"
    if kind == "HotplugPod":
        return _d(_d(obj.get("metadata")).get("labels")).get("kubevirt.io") == HOTPLUG_LABEL
    return True


def slim_items(kind: str, items) -> List[dict]:
    """The kept objects of a 0.13.0 kind, each reduced by its slimmer; an object that is not a mapping is dropped."""
    fn = SLIMMERS[kind]
    return [fn(o) for o in items or [] if isinstance(o, dict) and keep_item(kind, o)]


@dataclass
class Snapshot:
    """Raw objects read from one cluster, whatever the source."""
    source: str
    objects: Dict[str, List[dict]] = field(default_factory=dict)
    guest: Dict[Tuple[str, str], dict] = field(default_factory=dict)
    errors: List[dict] = field(default_factory=list)  # structured errors, see errors.py
    # kinds known to have been read, even when they had no object (a bundle omits empty lists)
    collected: Set[str] = field(default_factory=set)
    collected_at: Optional[str] = None  # ISO UTC time of the capture when known
    # 0.6.0: guest drivers read through the guest agent (live, opt-in), and per VM the reason they
    # could not be read
    drivers_collection: bool = False
    drivers: Dict[Tuple[str, str], List[dict]] = field(default_factory=dict)
    drivers_reason: Dict[Tuple[str, str], str] = field(default_factory=dict)
    # 0.8.0: host files of a support bundle (supportconfig, OEM files, kernel log) per host name as
    # written in the bundle, their capture time, and whether a bundle was given for them at all
    host_files: Dict[str, dict] = field(default_factory=dict)
    host_files_at: Optional[str] = None
    host_files_read: bool = False
    # 0.9.0: namespaces whose events a bundle holds (a bundle collects the events of some
    # namespaces only); None for a live read, where every namespace's events are listed
    event_namespaces: Optional[Set[str]] = None
    # namespaces whose PodDisruptionBudgets a bundle holds (read, or collected with none); None for
    # a live read, where every namespace's budgets are listed
    pdb_namespaces: Optional[Set[str]] = None
    # 0.14.0: a support bundle without yamls/ (no Kubernetes object at all), and the distinct lines of its
    # bundleGenerationError.log (first ones) with their number; None for a live read
    bundle_incomplete: bool = False
    generation_errors: Optional[List[str]] = None
    generation_errors_total: Optional[int] = None

    def add(self, kind: str, items: List[dict]) -> None:
        self.objects.setdefault(kind, []).extend(items)
        self.collected.add(kind)
