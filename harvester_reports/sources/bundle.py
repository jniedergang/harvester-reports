"""Load a Harvester support bundle (directory or zip) into a Snapshot."""
import os
import re
import tempfile
import zipfile

from harvester_reports.config import YAML_REQUIRED
from harvester_reports.errors import SourceError, make_error, read_error_reason
from harvester_reports.snapshot import (HOTPLUG_LABEL, SLIM_KINDS, Snapshot, attach_owner_states, is_system_namespace,
                                       launcher_owner_states, slim_event, slim_items, slim_launcher_pod, slim_pdb)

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
    # 0.13.0 (snapshot.SLIM_KINDS): the paths checked in real bundles, for example
    # namespaced/harvester-system/harvesterhci.io/v1beta1/upgrades.yaml,
    # namespaced/cattle-system/upgrade.cattle.io/v1/plans.yaml,
    # namespaced/fleet-local/cluster.x-k8s.io/v1beta2/machines.yaml,
    # cluster/apiextensions.k8s.io/v1/customresourcedefinitions.yaml. The group keeps apart the files
    # of the same name in other groups (clusters.yaml of management.cattle.io, addons.yaml of
    # k3s.cattle.io, volumeattachments.yaml of storage.k8s.io, machines.yaml of bmc.tinkerbell.org).
    ("upgrades.yaml", "harvesterhci.io"): "HarvesterUpgrade",
    ("plans.yaml", "upgrade.cattle.io"): "UpgradePlan",
    ("machines.yaml", "cluster.x-k8s.io"): "CapiMachine",
    ("clusters.yaml", "cluster.x-k8s.io"): "CapiCluster",
    ("clusters.yaml", "fleet.cattle.io"): "FleetCluster",
    ("bundles.yaml", "fleet.cattle.io"): "FleetBundle",
    ("customresourcedefinitions.yaml", "apiextensions.k8s.io"): "CustomResourceDefinition",
    ("engines.yaml", "longhorn.io"): "LonghornEngine",
    ("replicas.yaml", "longhorn.io"): "LonghornReplica",
    ("volumeattachments.yaml", "longhorn.io"): "LonghornVolumeAttachment",
    ("backingimages.yaml", "longhorn.io"): "LonghornBackingImage",
    ("instancemanagers.yaml", "longhorn.io"): "LonghornInstanceManager",
    ("orphans.yaml", "longhorn.io"): "LonghornOrphan",
    ("backuptargets.yaml", "longhorn.io"): "LonghornBackupTarget",
    ("networkfilesystems.yaml", "harvesterhci.io"): "NetworkFilesystem",
    ("addons.yaml", "harvesterhci.io"): "Addon",
    ("pcideviceclaims.yaml", "devices.harvesterhci.io"): "PciDeviceClaim",
    ("blockdevices.yaml", "harvesterhci.io"): "BlockDevice",
    ("resourcequotas.yaml", "v1"): "ResourceQuota",
    ("helmcharts.yaml", "helm.cattle.io"): "HelmChart",
    ("ingressclasses.yaml", "networking.k8s.io"): "IngressClass",
    # 0.15.0: namespaced/harvester-system/batch/v1/jobs.yaml (the jobs.yaml of bmc.tinkerbell.org is another kind;
    # the Jobs of other namespaces are dropped by snapshot.keep_item)
    ("jobs.yaml", "batch"): "SystemJob",
}
# kinds read from a file of another kind: the pods of the system namespaces (pods.yaml, read for the
# virt-launcher pods too); a bundle without any pods file has none of them
DERIVED = {"SystemPod": ("pods.yaml", "v1"), "HotplugPod": ("pods.yaml", "v1")}
FILE_NAMES = {name for name, _ in FILES}
STAMP_RE = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d)-(\d\d)-(\d\d)Z")
# metadata.yaml at the root of a bundle (support bundle kit): bundlecreatedat: "2026-03-17T13:56:01Z"
METADATA = "metadata.yaml"
CREATED_RE = re.compile(r"^bundle_?created_?at:\s*[\"']?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", re.I | re.M)
# bundleGenerationError.log next to yamls/: one line per list the bundle could not read, for example
# "Failed to get /apis/policy/v1/namespaces/<ns>/poddisruptionbudgets: <reason>"
GENERATION_ERRORS = "bundleGenerationError.log"
PDB_ERROR_RE = re.compile(r"/apis/policy/v1(?:beta1)?/namespaces/([^/\s:]+)/poddisruptionbudgets\b")
# 0.14.0: the distinct lines of bundleGenerationError.log kept for the report (first ones, in file order)
GENERATION_ERRORS_MAX = 20
GENERATION_ERROR_LINE_MAX = 300
# metadata, spec and status keys kept from a virt-launcher pod (see slim_launcher_pod)
# metadata.managedFields of a list item in block style: about half of the lines of a bundle file,
# never used; removed before parsing to halve the YAML load time
MANAGED_FIELDS_RE = re.compile(r"^    managedFields:\n(?:(?: {5,}|    - ).*\n|\n)*", re.M)
POD_KEEP = {"metadata": ("name", "namespace", "labels", "uid", "creationTimestamp", "deletionTimestamp"),
            "spec": ("nodeName", "nodeSelector", "affinity", "containers"),  # 0.15.0: compute image, mounts
            "status": ("phase",)}
# 0.13.0 kinds: the blocks of each list item kept before parsing (top key -> second-level keys, None
# for the whole block), a superset of what the slimmer keeps; parsing only these is several times
# faster on the large Longhorn files and makes the CRD file readable at all (its schemas hold YAML
# tags the safe loader refuses)
META_KEEP = ("name", "namespace", "labels", "annotations", "creationTimestamp")
SLIM_KEEP_DEFAULT = {"metadata": META_KEEP, "spec": None, "status": None}
SLIM_KEEP = {
    "CustomResourceDefinition": {"metadata": ("name", "labels", "annotations")},
    "FleetBundle": {"metadata": META_KEEP, "spec": ("helm",), "status": ("summary",)},
    "SystemPod": {"metadata": ("name", "namespace", "labels", "ownerReferences", "creationTimestamp", "uid"),
                  "spec": ("nodeName",),
                  "status": ("phase", "conditions", "containerStatuses")},
    "HelmChart": {"metadata": META_KEEP}, "IngressClass": {"metadata": META_KEEP},
    "SystemJob": {"metadata": META_KEEP, "spec": ("suspend",), "status": ("conditions", "startTime")},
    "HotplugPod": {"metadata": ("name", "namespace", "labels", "ownerReferences", "creationTimestamp",
                                "deletionTimestamp"),
                   "spec": ("nodeName", "volumes"), "status": ("phase", "conditions")},
    # managedFields date the node pause map (UPGRADE-STALLED); a few objects, cheap
    "HarvesterUpgrade": {"metadata": META_KEEP + ("managedFields",), "spec": None, "status": None},
}


# fix round: what is read of a virt-launcher pod that is not Running and owns a hotplug pod (its stop time)
OWNER_KEEP = {"metadata": ("name", "namespace", "labels"), "status": ("phase", "conditions", "containerStatuses")}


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


def _slim_item_text(lines, keep=None):
    """Keep only the blocks of one list item written in block style (2-space indent) that keep names:
    top key -> second-level keys (None: the whole block); POD_KEEP by default."""
    keep = POD_KEEP if keep is None else keep
    kept, top, sub = [], None, None
    for line in lines:
        ind = _indent(line)
        if line.strip() and ind == 2:
            top, sub = line.strip().rstrip(":").split(":")[0], None
            if top in keep:
                kept.append(line[2:].split(":")[0] + ":")
            continue
        if line.strip() and ind == 4 and not line.lstrip().startswith("- "):
            sub = line.strip().split(":")[0]
        if top in keep and (keep[top] is None or sub in keep[top]):
            kept.append(line[2:])
    return "\n".join(kept)


def _item_chunks(text):
    """The list items of a bundle file in the usual block style (each as lines with the 2-space
    indent of a list item), or None when the layout is another one."""
    head, sep, body = text.partition("\nitems:\n")
    if not sep or not body.startswith("- "):
        return None
    out = []
    for chunk in ("\n" + body).split("\n- ")[1:]:
        lines = chunk.split("\n")
        end = next((i for i, l in enumerate(lines[1:], 1) if l and not l.startswith(" ")), len(lines))
        out.append(["  " + lines[0]] + lines[1:end])
    return out


def _slim_kind_items(kind, text, yaml, loader):
    """The objects of a 0.13.0 kind: only the SLIM_KEEP blocks of each item are parsed (one parse for
    the whole file), then the slimmer applies; a file in another layout is parsed in full."""
    chunks = _item_chunks(text)
    if chunks is None:
        return slim_items(kind, (yaml.load(MANAGED_FIELDS_RE.sub("", text), Loader=loader) or {}).get("items"))
    keep = SLIM_KEEP.get(kind, SLIM_KEEP_DEFAULT)
    parts = []
    for item in chunks:
        slim = _slim_item_text(item, keep)
        if slim:
            lines = slim.split("\n")
            parts.append("\n".join(["- " + lines[0]] + ["  " + l for l in lines[1:]]))
    if not parts:
        return []
    return slim_items(kind, (yaml.load("items:\n" + "\n".join(parts) + "\n", Loader=loader) or {}).get("items"))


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


def _hotplug_pods(text: str, yaml, loader):
    """0.14.0: the KubeVirt hotplug attachment pods of a pods file, slimmed; only the items that carry the
    hotplug label are parsed (a VM namespace holds many launcher pods). Fix round: the owner pods of the same
    file that are not Running are parsed too (phase and stop time only), so that a VM just stopped is told
    apart from an orphan. A file in another layout is parsed in full."""
    if "kubevirt.io: " + HOTPLUG_LABEL not in text and '"%s"' % HOTPLUG_LABEL not in text:
        return []
    chunks = _item_chunks(text)
    if chunks is None:
        items = (yaml.load(text, Loader=loader) or {}).get("items")
        return attach_owner_states(slim_items("HotplugPod", items), launcher_owner_states(items))
    keep, parts, launchers = SLIM_KEEP["HotplugPod"], [], []
    for item in chunks:
        if any(_is_label_line(l, HOTPLUG_LABEL) for l in item):
            lines = _slim_item_text(item, keep).split("\n")
            parts.append("\n".join(["- " + lines[0]] + ["  " + l for l in lines[1:]]))
        elif any(_is_label_line(l, "virt-launcher") for l in item) and "\n    phase: Running" not in "\n".join(item):
            launchers.append(item)
    if not parts:
        return []
    pods = slim_items("HotplugPod", (yaml.load("items:\n" + "\n".join(parts) + "\n", Loader=loader) or {}).get("items"))
    owners = {o["name"] for p in pods for o in p["metadata"].get("ownerReferences") or []}
    done = []
    for item in launchers:
        if any(l.strip() == "name: " + o for l in item for o in owners):
            pod = yaml.load(_slim_item_text(item, OWNER_KEEP), Loader=loader) or {}
            done.append(pod)
    return attach_owner_states(pods, launcher_owner_states(done))


def _is_label_line(line: str, value: str) -> bool:
    """A kubevirt.io label line with this value, quoted or not."""
    return line.strip() in ("kubevirt.io: " + value, 'kubevirt.io: "%s"' % value, "kubevirt.io: '%s'" % value)


def _add_system_pods(snap, text, yaml, loader, relf):
    try:
        snap.add("SystemPod", _slim_kind_items("SystemPod", text, yaml, loader))
    except yaml.YAMLError as exc:
        snap.errors.append(make_error("bundle_file_unreadable", "cannot read %s: %s" % (relf, read_error_reason(exc)),
                                      kind="SystemPod", target=relf))


def _collected_at(path: str):
    m = STAMP_RE.search(path)
    return "%sT%s:%s:%sZ" % m.groups() if m else None


def _metadata_time(yamls: str):
    """bundlecreatedat of the metadata.yaml next to yamls/ (a renamed bundle keeps it)."""
    return _metadata_time_in(os.path.dirname(yamls))


def _metadata_time_in(base: str):
    try:
        with open(os.path.join(base, METADATA), encoding="utf-8") as fh:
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


def _generation_errors(base: str):
    """The first GENERATION_ERRORS_MAX distinct lines of bundleGenerationError.log in base (each cut to
    GENERATION_ERROR_LINE_MAX characters) and the number of distinct lines; ([], 0) without the file."""
    seen, kept = set(), []
    try:
        with open(os.path.join(base, GENERATION_ERRORS), encoding="utf-8", errors="replace") as fh:
            text = fh.read(16 * 1024 * 1024)
    except OSError:
        return [], 0
    for line in text.splitlines():
        line = line.strip()
        if line and line not in seen:
            seen.add(line)
            if len(kept) < GENERATION_ERRORS_MAX:
                kept.append(line[:GENERATION_ERROR_LINE_MAX])
    return kept, len(seen)


def _bundle_base(root: str):
    """The top directory of a bundle without yamls/: root or its single child holding
    bundleGenerationError.log or metadata.yaml (a support bundle always writes them; nodes/ alone may be any
    archive); None when it does not look like a bundle."""
    def looks(d):
        return any(os.path.exists(os.path.join(d, n)) for n in (GENERATION_ERRORS, METADATA))
    if looks(root):
        return root
    try:
        children = [os.path.join(root, n) for n in os.listdir(root) if os.path.isdir(os.path.join(root, n))]
    except OSError:
        return None
    found = [d for d in children if looks(d)]
    return found[0] if len(found) == 1 else None


def _incomplete_snapshot(root: str, stamp_source=None) -> Snapshot:
    """A bundle without yamls/ (the collector skipped every resource, for instance when API discovery
    failed): no object at all, only its capture time and generation errors; the host files are read
    as for any bundle. SourceError when root does not look like a bundle."""
    base = _bundle_base(root)
    if base is None:
        raise SourceError("no yamls/ directory found in the bundle", code="bundle_no_yamls")
    snap = Snapshot(source="bundle")
    snap.bundle_incomplete = True
    snap.collected_at = _collected_at(stamp_source or base) or _metadata_time_in(base)
    snap.generation_errors, snap.generation_errors_total = _generation_errors(base)
    return snap


def _load_dir(root: str, groups=None, stamp_source=None, namespaces=None) -> Snapshot:
    try:
        import yaml
    except ImportError:
        raise ImportError(YAML_REQUIRED)
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    snap = Snapshot(source="bundle")
    yamls = _find_yamls(root)
    if yamls is None:
        return _incomplete_snapshot(root, stamp_source)
    snap.collected_at = _collected_at(stamp_source or yamls) or _metadata_time(yamls)
    snap.generation_errors, snap.generation_errors_total = _generation_errors(os.path.dirname(yamls))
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
                parts = os.path.relpath(path, yamls).split(os.sep)
                ns = parts[1] if parts[0] == "namespaced" and len(parts) > 1 else ""
                if kind == "LauncherPod":
                    items = _launcher_pods(text, yaml, loader)
                    snap.add("HotplugPod", _hotplug_pods(text, yaml, loader))
                    if is_system_namespace(ns):
                        _add_system_pods(snap, text, yaml, loader, os.path.relpath(path, yamls).replace(os.sep, "/"))
                elif kind in SLIM_KINDS:
                    items = _slim_kind_items(kind, text, yaml, loader)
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
    for (_, group), kind in list(FILES.items()) + [(v, k) for k, v in DERIVED.items()]:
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
