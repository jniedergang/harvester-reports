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
)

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

    def add(self, kind: str, items: List[dict]) -> None:
        self.objects.setdefault(kind, []).extend(items)
        self.collected.add(kind)
