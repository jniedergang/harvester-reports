"""Load a Harvester support bundle (directory or zip) into a Snapshot."""
import os
import re
import tempfile
import zipfile

from harvester_reports.config import YAML_REQUIRED
from harvester_reports.errors import SourceError, make_error, read_error_reason
from harvester_reports.snapshot import Snapshot, slim_event, slim_launcher_pod, slim_pdb

# (file name in a bundle, api group directory) -> kind
FILES = {
    ("virtualmachines.yaml", "kubevirt.io"): "VirtualMachine",
    ("virtualmachineinstances.yaml", "kubevirt.io"): "VirtualMachineInstance",
    ("kubevirts.yaml", "kubevirt.io"): "KubeVirt",
    ("nodes.yaml", "v1"): "Node",
    ("network-attachment-definitions.yaml", "k8s.cni.cncf.io"): "NetworkAttachmentDefinition",
    ("settings.yaml", "harvesterhci.io"): "Setting",
    # 0.4.0
    ("virtualmachineinstancemigrations.yaml", "kubevirt.io"): "VirtualMachineInstanceMigration",
    ("persistentvolumeclaims.yaml", "v1"): "PersistentVolumeClaim",
    ("storageclasses.yaml", "storage.k8s.io"): "StorageClass",
    ("virtualmachinebackups.yaml", "harvesterhci.io"): "VirtualMachineBackup",
    ("volumes.yaml", "longhorn.io"): "LonghornVolume",
    ("settings.yaml", "longhorn.io"): "LonghornSetting",
    ("vlanconfigs.yaml", "network.harvesterhci.io"): "VlanConfig",
    ("clusternetworks.yaml", "network.harvesterhci.io"): "ClusterNetwork",
    ("pods.yaml", "v1"): "LauncherPod",
    # 0.8.0: host analysis
    ("nodes.yaml", "longhorn.io"): "LonghornNode",
    ("vlanstatuses.yaml", "network.harvesterhci.io"): "VlanStatus",
    # 0.9.0: core v1 events (the events.k8s.io copies of the same objects are not read) and PDBs
    ("events.yaml", "v1"): "Event",
    ("poddisruptionbudgets.yaml", "policy"): "PodDisruptionBudget",
    # 0.12.0: KSM per node (cluster/node.harvesterhci.io/v1beta1/ksmtuneds.yaml)
    ("ksmtuneds.yaml", "node.harvesterhci.io"): "Ksmtuned",
}
FILE_NAMES = {name for name, _ in FILES}
STAMP_RE = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d)-(\d\d)-(\d\d)Z")
# metadata.yaml at the root of a bundle (support bundle kit): bundlecreatedat: "2026-03-17T13:56:01Z"
METADATA = "metadata.yaml"
CREATED_RE = re.compile(r"^bundle_?created_?at:\s*[\"']?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", re.I | re.M)
# bundleGenerationError.log next to yamls/: one line per list the bundle could not read, for example
# "Failed to get /apis/policy/v1/namespaces/<ns>/poddisruptionbudgets: <reason>"
GENERATION_ERRORS = "bundleGenerationError.log"
PDB_ERROR_RE = re.compile(r"/apis/policy/v1(?:beta1)?/namespaces/([^/\s:]+)/poddisruptionbudgets\b")
# metadata, spec and status keys kept from a virt-launcher pod (see slim_launcher_pod)
# metadata.managedFields of a list item in block style: about half of the lines of a bundle file,
# never used; removed before parsing to halve the YAML load time
MANAGED_FIELDS_RE = re.compile(r"^    managedFields:\n(?:(?: {5,}|    - ).*\n|\n)*", re.M)
POD_KEEP = {("metadata", "name"), ("metadata", "namespace"), ("metadata", "labels"),
            ("spec", "nodeName"), ("spec", "nodeSelector"), ("spec", "affinity"), ("status", "phase")}


def _find_yamls(root: str):
    for dirpath, dirnames, _ in os.walk(root):
        if os.path.basename(dirpath) == "yamls" and {"cluster", "namespaced"} & set(dirnames):
            return dirpath
    return None


def _group_of_parts(parts):
    # cluster/<group>/<version>/<file> or namespaced/<ns>/<group>/<version>/<file>
    if parts[0] == "cluster" and len(parts) > 1:
        return parts[1]
    if parts[0] == "namespaced" and len(parts) > 2:
        return parts[2]
    return None


def _group_of(path: str, yamls: str) -> str:
    return _group_of_parts(os.path.relpath(path, yamls).split(os.sep))


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _slim_item_text(lines):
    """Keep only the POD_KEEP blocks of one list item written in block style (2-space indent)."""
    kept, top, sub = [], None, None
    for line in lines:
        ind = _indent(line)
        if line.strip() and ind == 2:
            top, sub = line.strip().rstrip(":").split(":")[0], None
            if top in ("metadata", "spec", "status"):
                kept.append(line[2:].split(":")[0] + ":")
            continue
        if line.strip() and ind == 4 and not line.lstrip().startswith("- "):
            sub = line.strip().split(":")[0]
        if (top, sub) in POD_KEEP:
            kept.append(line[2:])
    return "\n".join(kept)


def _launcher_pods(text: str, yaml, loader):
    """virt-launcher pods in Running phase, slimmed; scans the text so that the (large) pods of the
    rest of the cluster are never parsed. Falls back to a full parse when the layout is not the
    usual block style."""
    head, sep, body = text.partition("\nitems:\n")
    if not sep or not body.startswith("- "):
        doc = yaml.load(text, Loader=loader) or {}
        return [slim_launcher_pod(p) for p in doc.get("items") or []
                if ((p.get("metadata") or {}).get("labels") or {}).get("kubevirt.io") == "virt-launcher"
                and (p.get("status") or {}).get("phase") == "Running"]
    pods = []
    for chunk in ("\n" + body).split("\n- ")[1:]:
        if "kubevirt.io: virt-launcher" not in chunk or "\n    phase: Running" not in chunk:
            continue
        lines = chunk.split("\n")
        end = next((i for i, l in enumerate(lines[1:], 1) if l and not l.startswith(" ")), len(lines))
        item = ["  " + lines[0]] + lines[1:end]
        pod = yaml.load(_slim_item_text(item), Loader=loader) or {}
        if ((pod.get("metadata") or {}).get("labels") or {}).get("kubevirt.io") == "virt-launcher" \
                and (pod.get("status") or {}).get("phase") == "Running":
            pods.append(slim_launcher_pod(pod))
    return pods


def _collected_at(path: str):
    m = STAMP_RE.search(path)
    return "%sT%s:%s:%sZ" % m.groups() if m else None


def _metadata_time(yamls: str):
    """bundlecreatedat of the metadata.yaml next to yamls/ (a renamed bundle keeps it)."""
    try:
        with open(os.path.join(os.path.dirname(yamls), METADATA), encoding="utf-8") as fh:
            m = CREATED_RE.search(fh.read(65536))
    except (OSError, UnicodeDecodeError):
        return None
    return m.group(1) + "Z" if m else None


def _collected_namespaces(names):
    """Namespaces with at least one file under yamls/namespaced/<ns>/ (paths with "/" separators)."""
    out = set()
    for member in names:
        path = "/" + member
        if "/yamls/namespaced/" in path:
            parts = path.split("/yamls/namespaced/", 1)[1].split("/")
            if len(parts) > 1 and parts[0] and parts[-1]:
                out.add(parts[0])
    return out


def _pdb_unreadable(yamls: str):
    """Namespaces whose PodDisruptionBudgets the bundle failed to list (bundleGenerationError.log)."""
    try:
        with open(os.path.join(os.path.dirname(yamls), GENERATION_ERRORS), encoding="utf-8", errors="replace") as fh:
            return set(PDB_ERROR_RE.findall(fh.read(16 * 1024 * 1024)))
    except OSError:
        return set()


def _load_dir(root: str, groups=None, stamp_source=None, namespaces=None) -> Snapshot:
    try:
        import yaml
    except ImportError:
        raise ImportError(YAML_REQUIRED)
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    snap = Snapshot(source="bundle")
    yamls = _find_yamls(root)
    if yamls is None:
        raise SourceError("no yamls/ directory found in the bundle", code="bundle_no_yamls")
    snap.collected_at = _collected_at(stamp_source or yamls) or _metadata_time(yamls)
    seen_groups = set(groups or ())
    snap.event_namespaces = set()
    pdb_files = set()
    if namespaces is None:
        namespaces = _collected_namespaces(
            os.path.relpath(os.path.join(d, f), os.path.dirname(yamls)).replace(os.sep, "/")
            for d, _, fs in os.walk(os.path.join(yamls, "namespaced")) for f in fs)
    for dirpath, _, files in os.walk(yamls):
        rel = os.path.relpath(dirpath, yamls)
        if rel != ".":
            group = _group_of_parts(rel.split(os.sep))
            if group:
                seen_groups.add(group)
        for name in files:
            if name not in FILE_NAMES:
                continue
            path = os.path.join(dirpath, name)
            kind = FILES.get((name, _group_of(path, yamls)))
            if kind is None:
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                if kind == "LauncherPod":
                    items = _launcher_pods(text, yaml, loader)
                else:
                    items = (yaml.load(MANAGED_FIELDS_RE.sub("", text), Loader=loader) or {}).get("items") or []
            except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                relf = os.path.relpath(path, yamls).replace(os.sep, "/")
                snap.errors.append(make_error("bundle_file_unreadable", "cannot read %s: %s" % (relf, read_error_reason(exc)),
                                              kind=kind, target=relf))
                continue
            if kind == "Event":
                items = [slim_event(x) for x in items if x.get("type") == "Warning"]
                parts = os.path.relpath(path, yamls).split(os.sep)
                if parts[0] == "namespaced" and len(parts) > 1:
                    snap.event_namespaces.add(parts[1])
            elif kind == "PodDisruptionBudget":
                items = [slim_pdb(x) for x in items]
                parts = os.path.relpath(path, yamls).split(os.sep)
                if parts[0] == "namespaced" and len(parts) > 1:
                    pdb_files.add(parts[1])
            snap.add(kind, items)
    # a bundle omits empty lists: a kind whose API group was collected but has no file has no object
    for (_, group), kind in FILES.items():
        if group in seen_groups and kind not in snap.collected and kind not in {e.get("kind") for e in snap.errors}:
            snap.collected.add(kind)
    if "PodDisruptionBudget" in snap.collected:
        # a bundle omits empty lists: a namespace it collected (its directory holds files) without
        # a poddisruptionbudgets file has none, unless the bundle logged that it failed to list them
        snap.pdb_namespaces = pdb_files | (set(namespaces) - _pdb_unreadable(yamls))
    return snap


def _zip_groups(names):
    groups = set()
    for member in names:
        path = "/" + member
        if "/yamls/" not in path:
            continue
        parts = [p for p in path.split("/yamls/", 1)[1].split("/") if p]
        group = _group_of_parts(parts) if parts else None
        if group and not group.endswith(".yaml"):
            groups.add(group)
    return groups


def load_bundle(path: str, host_files: bool = True) -> Snapshot:
    """The Kubernetes objects of a bundle, and (host_files) the host files of each node."""
    if not os.path.exists(path):
        raise SourceError("bundle not found: %s" % path, code="bundle_no_yamls")
    if zipfile.is_zipfile(path):
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
                for member in names:
                    if (("/yamls/" in "/" + member and member.endswith(".yaml")
                            and os.path.basename(member) in FILE_NAMES)
                            or (os.path.basename(member) in (METADATA, GENERATION_ERRORS) and member.count("/") <= 1)):
                        zf.extract(member, tmp)
            stamp = next((n for n in names if STAMP_RE.search(n)), None) or os.path.basename(path)
            snap = _load_dir(tmp, groups=_zip_groups(names), stamp_source=stamp, namespaces=_collected_namespaces(names))
    else:
        snap = _load_dir(path)
    if host_files:
        attach_host_files(snap, path, snap.collected_at)
    return snap


def bundle_time(path: str):
    """Capture time of a bundle (its name, else metadata.yaml), without reading its objects."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            stamp = next((n for n in names if STAMP_RE.search(n)), None)
            if stamp or _collected_at(path):
                return _collected_at(stamp or path)
            meta = next((n for n in names if os.path.basename(n) == METADATA and n.count("/") <= 1), None)
            if meta:
                m = CREATED_RE.search(zf.read(meta)[:65536].decode("utf-8", "replace"))
                return m.group(1) + "Z" if m else None
        return None
    yamls = _find_yamls(path)
    return _collected_at(yamls or path) or (_metadata_time(yamls) if yamls else None)


def attach_host_files(snap: Snapshot, path: str, capture=None) -> None:
    """Read the host files of every node of a bundle into the snapshot (live + bundle combined
    mode calls this on a live snapshot); partial errors are added to the snapshot errors."""
    from harvester_reports.sources.nodes import load_bundle_hosts
    hosts, errors = load_bundle_hosts(path, capture)
    snap.host_files, snap.host_files_at, snap.host_files_read = hosts, capture, True
    snap.errors.extend(errors)
