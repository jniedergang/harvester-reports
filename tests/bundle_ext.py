"""0.13.0 fixture extension: one healthy object of every new kind, as full Kubernetes objects (with
fields the slimmers must drop), and helpers to write them into a copy of the fixture bundle or serve
them to a fake live runner.

Use in a rule test:

    from bundle_ext import extended_bundle, obj
    path = extended_bundle(tmp_path, overrides={"LonghornEngine": [obj("LonghornEngine", status={...})]})
    result = audit(bundle=path, cluster_name="demo")

or without a bundle, straight on the model:

    facts = ClusterFacts(); facts.set_kind("LonghornEngine", slim_items("LonghornEngine", [...]))
"""
import copy
import os
import shutil

import yaml

from conftest import FIXTURE

T0 = "2026-11-30T08:00:00Z"


def _meta(name, ns="", **extra):
    meta = {"name": name, "uid": "u-" + name, "resourceVersion": "1", "creationTimestamp": T0,
            "managedFields": [{"manager": "x", "operation": "Update"}]}
    if ns:
        meta["namespace"] = ns
    meta.update(extra)
    return meta


def _ready(type_="Ready"):
    return [{"type": type_, "status": "True", "reason": "", "message": "", "lastTransitionTime": T0,
             "lastUpdateTime": T0}]


# kind -> (bundle path under yamls/, healthy objects)
HEALTHY = {
    "HarvesterUpgrade": ("namespaced/harvester-system/harvesterhci.io/v1beta1/upgrades.yaml", [{
        "apiVersion": "harvesterhci.io/v1beta1", "kind": "Upgrade",
        "metadata": _meta("hvst-upgrade-abcde", "harvester-system", labels={
            "harvesterhci.io/latestUpgrade": "true", "harvesterhci.io/upgradeState": "Succeeded",
            "harvesterhci.io/upgradeCleanup": "Succeeded", "harvesterhci.io/read-message": "true"}),
        "spec": {"version": "v1.6.1", "image": "", "logEnabled": False},
        "status": {"conditions": [{"type": "Completed", "status": "True", "lastUpdateTime": T0}],
                   "nodeStatuses": {"node-a": {"state": "Succeeded"}, "node-b": {"state": "Succeeded"},
                                    "node-c": {"state": "Succeeded"}},
                   "previousVersion": "v1.6.0", "upgradeLog": "hvst-upgrade-abcde-upgradelog"}}]),
    "UpgradePlan": ("namespaced/cattle-system/upgrade.cattle.io/v1/plans.yaml", [{
        "apiVersion": "upgrade.cattle.io/v1", "kind": "Plan", "metadata": _meta("system-agent-upgrader", "cattle-system"),
        "spec": {"version": "v0.3.12", "concurrency": 10, "upgrade": {"image": "rancher/system-agent", "envs": [
            {"name": "X", "value": "y"}]}},
        "status": {"conditions": _ready("LatestResolved"), "latestVersion": "v0.3.12", "latestHash": "abc123"}}]),
    "CapiMachine": ("namespaced/fleet-local/cluster.x-k8s.io/v1beta2/machines.yaml", [{
        "apiVersion": "cluster.x-k8s.io/v1beta2", "kind": "Machine",
        "metadata": _meta("custom-0123456789ab", "fleet-local"),
        "spec": {"clusterName": "local", "bootstrap": {"dataSecretName": "x"}},
        "status": {"nodeRef": {"name": "node-a", "uid": "u"}, "phase": "Running", "conditions": _ready()}}]),
    "CapiCluster": ("namespaced/fleet-local/cluster.x-k8s.io/v1beta2/clusters.yaml", [{
        "apiVersion": "cluster.x-k8s.io/v1beta2", "kind": "Cluster", "metadata": _meta("local", "fleet-local"),
        "spec": {"paused": False, "controlPlaneEndpoint": {"host": "10.0.0.1", "port": 6443}},
        "status": {"conditions": _ready(), "phase": "Provisioned"}}]),
    "FleetCluster": ("namespaced/fleet-local/fleet.cattle.io/v1alpha1/clusters.yaml", [{
        "apiVersion": "fleet.cattle.io/v1alpha1", "kind": "Cluster", "metadata": _meta("local", "fleet-local"),
        "spec": {"kubeConfigSecret": "local-kubeconfig"},
        "status": {"conditions": _ready() + _ready("Processed"), "agent": {"lastSeen": T0}}}]),
    "FleetBundle": ("namespaced/fleet-local/fleet.cattle.io/v1alpha1/bundles.yaml", [{
        "apiVersion": "fleet.cattle.io/v1alpha1", "kind": "Bundle", "metadata": _meta("mcc-harvester", "fleet-local"),
        "spec": {"helm": {"releaseName": "harvester", "values": {"longhorn": {"enabled": True}}},
                 "resources": [{"name": "x", "content": "a" * 200}]},
        "status": {"summary": {"desiredReady": 1, "ready": 1}, "resourcesSha256Sum": "x"}}]),
    "CustomResourceDefinition": ("cluster/apiextensions.k8s.io/v1/customresourcedefinitions.yaml", [{
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": _meta("upgrades.harvesterhci.io", labels={"app.kubernetes.io/managed-by": "Helm"},
                          annotations={"meta.helm.sh/release-name": "harvester-crd",
                                       "meta.helm.sh/release-namespace": "harvester-system"}),
        "spec": {"group": "harvesterhci.io", "names": {"kind": "Upgrade"},
                 "versions": [{"name": "v1beta1", "schema": {"openAPIV3Schema": {"type": "object"}}}]}}]),
    "LonghornEngine": ("namespaced/longhorn-system/longhorn.io/v1beta2/engines.yaml", [{
        "apiVersion": "longhorn.io/v1beta2", "kind": "Engine", "metadata": _meta("pvc-0001-e-0", "longhorn-system"),
        "spec": {"volumeName": "pvc-0001", "nodeID": "node-a", "active": True, "volumeSize": "10737418240",
                 "replicaAddressMap": {"pvc-0001-r-a": "10.52.0.10:10000", "pvc-0001-r-b": "10.52.1.10:10000"},
                 "image": "longhornio/longhorn-engine"},
        "status": {"currentState": "running", "currentSize": "10737418240", "lastExpansionError": "",
                   "lastExpansionFailedAt": "", "replicaModeMap": {"pvc-0001-r-a": "RW", "pvc-0001-r-b": "RW"},
                   "rebuildStatus": {}, "endpoint": "/dev/longhorn/pvc-0001"}}]),
    "LonghornReplica": ("namespaced/longhorn-system/longhorn.io/v1beta2/replicas.yaml", [{
        "apiVersion": "longhorn.io/v1beta2", "kind": "Replica", "metadata": _meta("pvc-0001-r-" + x, "longhorn-system"),
        "spec": {"volumeName": "pvc-0001", "nodeID": node, "diskID": "disk-" + x, "failedAt": "",
                 "dataDirectoryName": "pvc-0001-" + x},
        "status": {"currentState": "running", "storageIP": "10.52.0.10"}} for x, node in (("a", "node-a"),
                                                                                           ("b", "node-b"))]),
    "LonghornVolumeAttachment": ("namespaced/longhorn-system/longhorn.io/v1beta2/volumeattachments.yaml", [{
        "apiVersion": "longhorn.io/v1beta2", "kind": "VolumeAttachment", "metadata": _meta("pvc-0001", "longhorn-system"),
        "spec": {"attachmentTickets": {"csi-abc": {"id": "csi-abc", "type": "csi-attacher", "nodeID": "node-a",
                                                   "parameters": {"disableFrontend": "false"}}}, "volume": "pvc-0001"},
        "status": {"attachmentTicketStatuses": {"csi-abc": {"id": "csi-abc", "satisfied": True,
                                                            "conditions": _ready("Satisfied")}}}}]),
    "LonghornBackingImage": ("namespaced/longhorn-system/longhorn.io/v1beta2/backingimages.yaml", [{
        "apiVersion": "longhorn.io/v1beta2", "kind": "BackingImage", "metadata": _meta("default-image-abcde",
                                                                                       "longhorn-system"),
        "spec": {"diskFileSpecMap": {"disk-a": {}}, "sourceType": "download",
                 "sourceParameters": {"url": "http://user:secret@images.example.test/x.qcow2"}},
        "status": {"diskFileStatusMap": {"disk-a": {"state": "ready", "message": "", "progress": 100}},
                   "size": 1024}}]),
    "LonghornInstanceManager": ("namespaced/longhorn-system/longhorn.io/v1beta2/instancemanagers.yaml", [{
        "apiVersion": "longhorn.io/v1beta2", "kind": "InstanceManager",
        "metadata": _meta("instance-manager-0123", "longhorn-system"),
        "spec": {"nodeID": "node-a", "type": "aio", "image": "longhornio/longhorn-instance-manager"},
        "status": {"currentState": "running", "instanceEngines": {"pvc-0001-e-0": {"spec": {}}},
                   "instanceReplicas": {"pvc-0001-r-a": {"spec": {}}}, "ip": "10.52.0.5"}}]),
    "LonghornOrphan": ("namespaced/longhorn-system/longhorn.io/v1beta2/orphans.yaml", []),
    "LonghornBackupTarget": ("namespaced/longhorn-system/longhorn.io/v1beta2/backuptargets.yaml", [{
        "apiVersion": "longhorn.io/v1beta2", "kind": "BackupTarget", "metadata": _meta("default", "longhorn-system"),
        "spec": {"backupTargetURL": "s3://backups@us-east-1/", "credentialSecret": "s3-secret", "pollInterval": "5m"},
        "status": {"available": True, "conditions": [], "lastSyncedAt": T0}}]),
    "NetworkFilesystem": ("namespaced/harvester-system/harvesterhci.io/v1beta1/networkfilesystems.yaml", [{
        "apiVersion": "harvesterhci.io/v1beta1", "kind": "NetworkFilesystem",
        "metadata": _meta("pvc-0002", "harvester-system"),
        "spec": {"desiredState": "Enabled", "networkFSName": "pvc-0002", "perferredNodes": ["node-a"]},
        "status": {"state": "Ready", "endpoint": "10.0.0.20", "mountOpts": "vers=4.1"}}]),
    "Addon": ("namespaced/kube-system/harvesterhci.io/v1beta1/addons.yaml", [{
        "apiVersion": "harvesterhci.io/v1beta1", "kind": "Addon", "metadata": _meta("rancher-monitoring", "kube-system"),
        "spec": {"enabled": False, "repo": "http://charts", "chart": "rancher-monitoring", "version": "103.0.0",
                 "valuesContent": "secret: x"},
        "status": {"status": "AddonDisabled"}}]),
    "PciDeviceClaim": ("cluster/devices.harvesterhci.io/v1beta1/pcideviceclaims.yaml", []),
    "BlockDevice": ("namespaced/longhorn-system/harvesterhci.io/v1beta1/blockdevices.yaml", [{
        "apiVersion": "harvesterhci.io/v1beta1", "kind": "BlockDevice", "metadata": _meta("bd-0001", "longhorn-system"),
        "spec": {"nodeName": "node-a", "devPath": "/dev/sdb", "fileSystem": {"provisioned": True, "mountPoint": "/x"}},
        "status": {"deviceStatus": {"devPath": "/dev/sdb", "details": {"driveType": "SSD", "serialNumber": "S1"}},
                   "provisionPhase": "Provisioned", "state": "Active"}}]),
    "ResourceQuota": ("namespaced/demo/v1/resourcequotas.yaml", [{
        "apiVersion": "v1", "kind": "ResourceQuota", "metadata": _meta("default-quota", "demo", annotations={
            "harvesterhci.io/migrating-vm1": "{}", "other": "x"}),
        "spec": {"hard": {"limits.cpu": "64", "limits.memory": "256Gi", "pods": "100"}},
        "status": {"hard": {"limits.cpu": "64"}, "used": {"limits.cpu": "8", "limits.memory": "32Gi", "pods": "4"}}}]),
    "HelmChart": ("namespaced/kube-system/helm.cattle.io/v1/helmcharts.yaml", [{
        "apiVersion": "helm.cattle.io/v1", "kind": "HelmChart", "metadata": _meta("rke2-canal", "kube-system"),
        "spec": {"chart": "rke2-canal", "valuesContent": "x: y"}}]),
    "IngressClass": ("cluster/networking.k8s.io/v1/ingressclasses.yaml", [{
        "apiVersion": "networking.k8s.io/v1", "kind": "IngressClass", "metadata": _meta("nginx"),
        "spec": {"controller": "k8s.io/ingress-nginx"}}]),
    "SystemPod": ("namespaced/harvester-system/v1/pods.yaml", [{
        "apiVersion": "v1", "kind": "Pod", "metadata": _meta("harvester-0123456789-abcde", "harvester-system", labels={
            "app": "harvester", "pod-template-hash": "0123456789"},
            ownerReferences=[{"kind": "ReplicaSet", "name": "harvester-0123456789", "uid": "u"}]),
        "spec": {"nodeName": "node-a", "containers": [{"name": "apiserver", "image": "rancher/harvester",
                                                       "env": [{"name": "TOKEN", "value": "secret"}]}]},
        "status": {"phase": "Running", "conditions": _ready() + _ready("PodScheduled"),
                   "containerStatuses": [{"name": "apiserver", "ready": True, "restartCount": 0,
                                          "lastState": {}, "image": "rancher/harvester"}]}}, {
        # written to the longhorn-system pods file (extended_bundle groups pods by namespace)
        "apiVersion": "v1", "kind": "Pod", "metadata": _meta("instance-manager-0123", "longhorn-system", labels={
            "longhorn.io/component": "instance-manager"}),
        "spec": {"nodeName": "node-a"},
        "status": {"phase": "Running", "conditions": _ready() + _ready("PodScheduled"),
                   "containerStatuses": [{"name": "instance-manager", "ready": True, "restartCount": 0,
                                          "lastState": {}}]}}]),
    # 0.14.0: a hotplug attachment pod of the demo VM namespace, owned by a running launcher pod of the fixture
    # (extended_bundle appends it to the demo pods file)
    "HotplugPod": ("namespaced/demo/v1/pods.yaml", [{
        "apiVersion": "v1", "kind": "Pod", "metadata": _meta("hp-volume-abcde", "demo", labels={
            "kubevirt.io": "hotplug-disk"}, ownerReferences=[{"kind": "Pod", "name": "virt-launcher-linux-app-bbbbb",
                                                               "uid": "u-launcher", "controller": True}]),
        "spec": {"nodeName": "node-a", "containers": [{"name": "hotplug-disk", "image": "virt-launcher",
                                                       "env": [{"name": "TOKEN", "value": "secret"}]}],
                 "volumes": [{"name": "win-sql-data", "persistentVolumeClaim": {"claimName": "win-sql-data"}},
                             {"name": "hotplug-disks", "emptyDir": {}}]},
        "status": {"phase": "Running", "conditions": _ready() + _ready("PodScheduled")}}]),
    # 0.15.0: a finished pre-drain Job of the (succeeded) fixture upgrade
    "SystemJob": ("namespaced/harvester-system/batch/v1/jobs.yaml", [{
        "apiVersion": "batch/v1", "kind": "Job", "metadata": _meta("hvst-upgrade-abcde-pre-drain-node-a",
                                                                   "harvester-system", labels={
            "harvesterhci.io/upgrade": "hvst-upgrade-abcde", "harvesterhci.io/upgradeJobType": "pre-drain",
            "harvesterhci.io/upgradeComponent": "node", "harvesterhci.io/node": "node-a"}),
        "spec": {"suspend": False, "backoffLimit": 6, "template": {"spec": {"containers": [
            {"name": "apply", "image": "rancher/harvester-upgrade", "env": [{"name": "TOKEN", "value": "secret"}]}]}}},
        "status": {"conditions": [{"type": "Complete", "status": "True", "lastTransitionTime": T0}],
                   "startTime": T0, "succeeded": 1}}]),
}
KINDS = tuple(HEALTHY)


def obj(kind, index=0, **changes):
    """A deep copy of a healthy object of a kind with top-level blocks updated (one level deep):
    obj("LonghornEngine", status={"lastExpansionError": "boom"})."""
    base = copy.deepcopy(HEALTHY[kind][1][index])
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key].update(value)
        else:
            base[key] = value
    return base


def write_kind(root, kind, items, json_style=False):
    """Write a kind's objects at its bundle path under root (a bundle directory)."""
    path = os.path.join(str(root), "yamls", *HEALTHY[kind][0].split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    doc = {"apiVersion": "v1", "items": items, "kind": "List"}
    with open(path, "w") as fh:
        if json_style:
            import json
            fh.write(json.dumps(doc))  # flow style: the reader falls back to a full parse
        else:
            fh.write(yaml.safe_dump(doc, default_flow_style=False, sort_keys=False))  # kubectl's block style
    return path


def extended_bundle(tmp_path, overrides=None, drop=(), name="supportbundle_demo_2026-11-30T09-15-00Z"):
    """A copy of the fixture bundle plus every 0.13.0 kind (healthy); overrides: kind -> items written
    instead; drop: kinds whose file is not written (the kind is then read as empty when its API group
    directory exists, else not read)."""
    root = os.path.join(str(tmp_path), name)
    shutil.copytree(FIXTURE, root)
    overrides = overrides or {}
    for kind, (rel, items) in HEALTHY.items():
        if kind in drop:
            continue
        if kind == "SystemPod":
            continue  # written below, next to any pods file of the namespace
        if kind == "HotplugPod":  # appended to the demo pods file, next to the launcher pods it belongs to
            path = os.path.join(root, "yamls", *rel.split("/"))
            with open(path) as fh:
                doc = yaml.safe_load(fh)
            doc["items"] = (doc.get("items") or []) + list(overrides.get(kind, items))
            with open(path, "w") as fh:
                fh.write(yaml.safe_dump(doc, default_flow_style=False, sort_keys=False))
            continue
        write_kind(root, kind, overrides.get(kind, items))
    if "SystemPod" not in drop:
        pods = overrides.get("SystemPod", HEALTHY["SystemPod"][1])
        by_ns = {}
        for p in pods:
            by_ns.setdefault(p["metadata"].get("namespace") or "harvester-system", []).append(p)
        # other namespaces first: each is written at the harvester-system path, then moved to its own
        for ns, items in sorted(by_ns.items(), key=lambda x: x[0] == "harvester-system"):
            path = write_kind(root, "SystemPod", items)
            if ns != "harvester-system":
                target = path.replace(os.sep + "harvester-system" + os.sep, os.sep + ns + os.sep)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.replace(path, target)
        if not by_ns:
            write_kind(root, "SystemPod", [])
    return root


# live: kubectl resource name -> items, for tests.test_live.fake_runner_factory ("get <resource>" prefixes)
def live_responses(overrides=None):
    from harvester_reports.sources.live import RESOURCES, SELECTORS
    overrides = overrides or {}
    out = {}
    for kind, (_, items) in HEALTHY.items():
        if kind == "SystemPod":  # 0.14.0: listed per system namespace, from the namespace names
            pods = overrides.get(kind, items)
            names = sorted({p["metadata"].get("namespace") or "harvester-system" for p in pods} | {"harvester-system"})
            out["get namespaces "] = {"items": [{"metadata": {"name": n}} for n in names + ["demo"]]}
            for ns in names:
                out["get pods -n %s -l %s " % (ns, SELECTORS[kind])] = {
                    "items": [p for p in pods if (p["metadata"].get("namespace") or "harvester-system") == ns]}
            continue
        if kind == "CustomResourceDefinition":  # 0.14.0: read through a jsonpath, name and ownership keys
            out["get %s " % RESOURCES[kind]] = "".join("%s\t%s\t%s\n" % (
                c["metadata"]["name"], (c["metadata"].get("labels") or {}).get("app.kubernetes.io/managed-by", ""),
                (c["metadata"].get("annotations") or {}).get("meta.helm.sh/release-name", ""))
                for c in overrides.get(kind, items))
            continue
        prefix = "get %s " % RESOURCES[kind] + ("-l %s " % SELECTORS[kind] if kind in SELECTORS else "")
        out[prefix] = {"items": overrides.get(kind, items)}
    return out
