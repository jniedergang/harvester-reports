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
)
EVENT_MESSAGE_MAX = 300  # characters of an event message kept

# Only these fields of a virt-launcher pod are kept (never its containers, env or volumes).
LAUNCHER_LABELS = ("vm.kubevirt.io/name", "kubevirt.io/created-by", "kubevirt.io/migrationJobUID")


def slim_launcher_pod(pod: dict) -> dict:
    """Reduce a virt-launcher pod to what the scheduling rules need: name, namespace, VM label,
    node, nodeSelector, required node affinity and phase."""
    meta, spec = pod.get("metadata") or {}, pod.get("spec") or {}
    labels = meta.get("labels") or {}
    required = (((spec.get("affinity") or {}).get("nodeAffinity") or {})
                .get("requiredDuringSchedulingIgnoredDuringExecution") or {})
    return {
        "metadata": {"name": meta.get("name", ""), "namespace": meta.get("namespace", ""),
                     "labels": {k: str(labels[k]) for k in LAUNCHER_LABELS if k in labels}},
        "spec": {"nodeName": spec.get("nodeName", ""),
                 "nodeSelector": {str(k): str(v) for k, v in (spec.get("nodeSelector") or {}).items()},
                 "nodeSelectorTerms": required.get("nodeSelectorTerms") or []},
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

    def add(self, kind: str, items: List[dict]) -> None:
        self.objects.setdefault(kind, []).extend(items)
        self.collected.add(kind)
