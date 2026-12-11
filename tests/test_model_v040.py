"""0.4.0 data collection and normalisation: new kinds, launcher pods, storage, backups, cluster facts."""
import json
import os
import zipfile

from harvester_reports.config import DEFAULTS
from harvester_reports.model import build_model
from harvester_reports.snapshot import Snapshot, slim_launcher_pod
from harvester_reports.sources.bundle import _launcher_pods, load_bundle
from harvester_reports.sources.live import load_live

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def _vm(name="w", spec=None, status=None, labels=None):
    return {"metadata": {"namespace": "ns", "name": name, "labels": labels or {}},
            "spec": dict({"template": {"spec": {"domain": {}}}}, **(spec or {})), "status": status or {}}


def _build(snap):
    return build_model(snap, DEFAULTS)


# ---- launcher pods -------------------------------------------------------------------------

POD_TEXT = """apiVersion: v1
items:
- apiVersion: v1
  kind: Pod
  metadata:
    labels:
      kubevirt.io: virt-launcher
      vm.kubevirt.io/name: vm1
    managedFields:
    - manager: x
    name: virt-launcher-vm1-abcde
    namespace: ns
  spec:
    affinity:
      nodeAffinity:
        requiredDuringSchedulingIgnoredDuringExecution:
          nodeSelectorTerms:
          - matchExpressions:
            - key: network.harvesterhci.io/vms
              operator: In
              values:
              - "true"
    containers:
    - env:
      - name: SECRET_THING
        value: do-not-keep
      name: compute
    nodeName: node-a
    nodeSelector:
      cpu-model.node.kubevirt.io/Skylake-Server: "true"
      kubevirt.io/schedulable: "true"
    tolerations:
    - effect: NoSchedule
      key: k
  status:
    phase: Running
- apiVersion: v1
  kind: Pod
  metadata:
    labels:
      kubevirt.io: virt-launcher
      vm.kubevirt.io/name: vm1
    name: virt-launcher-vm1-old00
    namespace: ns
  spec:
    nodeName: node-b
  status:
    phase: Succeeded
- apiVersion: v1
  kind: Pod
  metadata:
    labels:
      app: other
    name: other
    namespace: ns
  spec:
    nodeName: node-b
  status:
    phase: Running
kind: List
metadata:
  resourceVersion: ""
"""


def test_launcher_pods_are_scanned_from_text_without_env_or_other_pods():
    import yaml
    pods = _launcher_pods(POD_TEXT, yaml, yaml.SafeLoader)
    assert len(pods) == 1
    p = pods[0]
    assert p["metadata"] == {"name": "virt-launcher-vm1-abcde", "namespace": "ns",
                             "labels": {"vm.kubevirt.io/name": "vm1"}}
    assert p["spec"]["nodeName"] == "node-a"
    assert p["spec"]["nodeSelector"] == {"cpu-model.node.kubevirt.io/Skylake-Server": "true",
                                         "kubevirt.io/schedulable": "true"}
    assert p["spec"]["nodeSelectorTerms"][0]["matchExpressions"][0]["key"] == "network.harvesterhci.io/vms"
    assert "do-not-keep" not in json.dumps(pods) and "SECRET_THING" not in json.dumps(pods)


def test_launcher_pods_fall_back_to_a_full_parse_for_other_layouts():
    import yaml
    doc = yaml.safe_load(POD_TEXT)
    pods = _launcher_pods(json.dumps(doc), yaml, yaml.SafeLoader)
    assert [p["metadata"]["name"] for p in pods] == ["virt-launcher-vm1-abcde"]
    assert "do-not-keep" not in json.dumps(pods)


def test_slim_launcher_pod_keeps_only_scheduling_fields():
    pod = {"metadata": {"name": "p", "namespace": "ns", "labels": {"vm.kubevirt.io/name": "v", "x": "y"},
                        "annotations": {"a": "b"}},
           "spec": {"nodeName": "n", "containers": [{"env": [{"name": "E", "value": "secret"}]}]},
           "status": {"phase": "Running", "podIP": "10.0.0.1"}}
    slim = slim_launcher_pod(pod)
    assert "secret" not in json.dumps(slim) and "10.0.0.1" not in json.dumps(slim)
    assert slim["metadata"]["labels"] == {"vm.kubevirt.io/name": "v"}


# ---- bundle: new kinds and the collected set --------------------------------------------------

def test_bundle_collects_the_new_kinds():
    snap = load_bundle(FIXTURE)
    for kind in ("VirtualMachineInstanceMigration", "PersistentVolumeClaim", "StorageClass",
                 "VirtualMachineBackup", "LonghornVolume", "LonghornSetting", "VlanConfig",
                 "ClusterNetwork", "LauncherPod"):
        assert snap.objects.get(kind), kind
        assert kind in snap.collected
    # the Harvester settings and the Longhorn settings share a file name: kept apart by API group
    assert "replica-soft-anti-affinity" not in {s["metadata"]["name"] for s in snap.objects["Setting"]}
    assert {s["metadata"]["name"] for s in snap.objects["LonghornSetting"]} >= {"replica-soft-anti-affinity"}


def test_a_kind_without_file_but_with_its_api_group_is_collected_empty(tmp_path):
    root = tmp_path / "b" / "yamls"
    (root / "cluster" / "harvesterhci.io" / "v1beta1").mkdir(parents=True)
    (root / "cluster" / "harvesterhci.io" / "v1beta1" / "settings.yaml").write_text("items: []\n")
    (root / "namespaced").mkdir()
    snap = load_bundle(str(tmp_path / "b"))
    assert "VirtualMachineBackup" in snap.collected and not snap.objects.get("VirtualMachineBackup")
    assert "LonghornVolume" not in snap.collected  # no longhorn.io directory: not collected


def test_zip_bundle_collected_set_and_capture_time(tmp_path):
    archive = tmp_path / "bundle.zip"
    top = "supportbundle_x_2026-11-20T10-11-12Z"
    with zipfile.ZipFile(archive, "w") as zf:
        for root, _, files in os.walk(FIXTURE):
            for f in files:
                full = os.path.join(root, f)
                zf.write(full, os.path.join(top, os.path.relpath(full, FIXTURE)))
    snap = load_bundle(str(archive))
    assert snap.collected_at == "2026-11-20T10:11:12Z"
    assert "LonghornVolume" in snap.collected and snap.objects["LauncherPod"]


# ---- live --------------------------------------------------------------------------------------

def test_live_reads_launcher_pods_by_label_and_strips_them():
    calls = []
    pod = {"metadata": {"name": "virt-launcher-v-x", "namespace": "ns", "labels": {"vm.kubevirt.io/name": "v"}},
           "spec": {"nodeName": "n", "containers": [{"env": [{"name": "E", "value": "secret"}]}]},
           "status": {"phase": "Running"}}

    def runner(args):
        calls.append(args)
        if args[1] == "pods":
            return json.dumps({"items": [pod, dict(pod, status={"phase": "Succeeded"})]})
        if args[1] == "volumes.longhorn.io":
            from harvester_reports.sources.live import KubectlError
            raise KubectlError('error: the server doesn\'t have a resource type "volumes"')
        return json.dumps({"items": []})
    snap = load_live(guest=False, runner=runner)
    pod_calls = [c for c in calls if c[1] == "pods"]
    # 0.13.0: a second list excludes the virt-launcher pods (system pods, trimmed and kept for the
    # system namespaces only); 0.14.0: listed per system namespace (none here: the namespace list is
    # empty), and a list of the hotplug attachment pods
    assert pod_calls == [["get", "pods", "-l", "kubevirt.io=virt-launcher", "-A", "-o", "json"],
                         ["get", "pods", "-l", "kubevirt.io=hotplug-disk", "-A", "-o", "json"]]
    assert snap.objects["SystemPod"] == []  # namespace ns is not a system namespace
    assert len(snap.objects["LauncherPod"]) == 1 and "secret" not in json.dumps(snap.objects["LauncherPod"])
    assert not [e for e in snap.errors if e.get("kind") == "LonghornVolume"]  # optional API absent
    assert "LonghornVolume" not in snap.collected and "LonghornSetting" in snap.collected
    assert snap.collected_at and snap.collected_at.endswith("Z")


# ---- model: VM fields ----------------------------------------------------------------------------

def test_new_vm_status_fields():
    vm = _vm(spec={"runStrategy": "Manual"},
             status={"printableStatus": "Paused",
                     "conditions": [{"type": "RestartRequired", "status": "True"}]})
    vm["spec"]["template"]["spec"]["domain"] = {
        "memory": {"guest": "8Gi"},
        "firmware": {"bootloader": {"efi": {"secureBoot": True}}},
        "devices": {"tpm": {}, "inputs": [{"name": "tablet", "type": "tablet", "bus": "usb"}]}}
    vmi = {"metadata": {"namespace": "ns", "name": "w", "labels": {"kubevirt.io/outdatedLauncherImage": ""}},
           "spec": {"domain": {"memory": {"guest": "8Gi", "maxGuest": "32Gi"}}},
           "status": {"phase": "Running", "nodeName": "node-a",
                      "memory": {"guestAtBoot": "8Gi", "guestCurrent": "12Gi", "guestRequested": "12Gi"},
                      "conditions": [{"type": "LiveMigratable", "status": "False", "reason": "DisksNotLiveMigratable",
                                      "message": "cannot migrate VMI: PVC root is not shared"},
                                     {"type": "Paused", "status": "True", "reason": "PausedIOError"},
                                     {"type": "HotMemoryChange", "status": "True"}],
                      "migrationState": {"failed": True, "failureReason": "timeout"}}}
    snap = Snapshot(source="t")
    snap.add("VirtualMachine", [vm])
    snap.add("VirtualMachineInstance", [vmi])
    r = _build(snap)[0][0]
    assert r.printable_status == "Paused" and r.paused_reason == "PausedIOError"
    assert r.restart_required is True and r.run_strategy == "Manual" and r.running_field is None
    assert r.live_migratable is False and "DisksNotLiveMigratable" in r.not_migratable_reason
    assert r.outdated_launcher is True
    assert (r.memory_at_boot_gib, r.memory_current_gib, r.memory_requested_gib, r.memory_max_guest_gib) == (8, 12, 12, 32)
    assert r.hot_memory_change is True
    assert r.tpm == "ephemeral" and r.secure_boot is True and r.inputs == [{"type": "tablet", "bus": "usb"}]
    assert r.failed_migrations is None  # VMIM kind not collected
    assert r.last_migration_failure == "timeout"


def test_stopped_vm_has_unknown_runtime_fields():
    snap = Snapshot(source="t")
    snap.add("VirtualMachine", [_vm(spec={"running": False}, status={"printableStatus": "Stopped"})])
    r = _build(snap)[0][0]
    assert r.live_migratable is None and r.outdated_launcher is None and r.running_field is False
    assert r.tpm == "" and r.secure_boot is False and r.launcher_node_selector is None


def test_failed_migrations_launcher_pod_and_backups():
    snap = Snapshot(source="t")
    pinned = _vm()
    pinned["spec"]["template"]["spec"]["nodeSelector"] = {"a": "b"}
    snap.add("VirtualMachine", [pinned])
    snap.add("VirtualMachineInstance", [{"metadata": {"namespace": "ns", "name": "w"},
                                         "status": {"phase": "Running", "nodeName": "node-a"}}])
    snap.add("VirtualMachineInstanceMigration", [
        {"metadata": {"namespace": "ns", "name": "m1"}, "spec": {"vmiName": "w"}, "status": {"phase": "Failed"}},
        {"metadata": {"namespace": "ns", "name": "m2"}, "spec": {"vmiName": "w"}, "status": {"phase": "Succeeded"}},
        {"metadata": {"namespace": "other", "name": "m3"}, "spec": {"vmiName": "w"}, "status": {"phase": "Failed"}}])
    pod = {"metadata": {"namespace": "ns", "labels": {"vm.kubevirt.io/name": "w"}},
           "spec": {"nodeName": "node-a", "nodeSelector": {"a": "b"},
                    "nodeSelectorTerms": [{"matchExpressions": [{"key": "k", "operator": "Exists"}]}]},
           "status": {"phase": "Running"}}
    target = {"metadata": {"namespace": "ns", "labels": {"vm.kubevirt.io/name": "w"}},
              "spec": {"nodeName": "node-b", "nodeSelector": {"kubernetes.io/hostname": "node-b"}},
              "status": {"phase": "Running"}}
    snap.add("LauncherPod", [target, pod])
    snap.add("VirtualMachineBackup", [
        {"metadata": {"namespace": "ns", "name": "b1", "creationTimestamp": "2026-11-01T00:00:00Z"},
         "spec": {"source": {"name": "w"}, "type": "backup"}, "status": {"readyToUse": True}},
        {"metadata": {"namespace": "ns", "name": "s1", "creationTimestamp": "2026-10-01T00:00:00Z"},
         "spec": {"source": {"name": "w"}, "type": "snapshot"}, "status": {"readyToUse": False}},
        {"metadata": {"namespace": "ns", "name": "x"}, "spec": {"source": {"name": "other"}}}])
    r = _build(snap)[0][0]
    assert r.failed_migrations == 1
    assert r.failed_migration_timestamps == [""]  # m1 has no creationTimestamp in this fixture
    assert r.launcher_node_selector == {"a": "b"}  # the pod on the VMI's node, not a migration target
    assert r.launcher_affinity == [[{"key": "k", "operator": "Exists", "values": []}]]
    assert r.backups == [{"name": "b1", "type": "backup", "ready": True, "created": "2026-11-01T00:00:00Z"},
                         {"name": "s1", "type": "snapshot", "ready": False, "created": "2026-10-01T00:00:00Z"}]


def test_failed_migration_timestamps_and_live_failure_time():
    snap = Snapshot(source="t")
    snap.add("VirtualMachine", [_vm()])
    snap.add("VirtualMachineInstance", [{"metadata": {"namespace": "ns", "name": "w"},
                                         "status": {"phase": "Running", "nodeName": "n1",
                                                    "migrationState": {"failed": True, "failureReason": "timeout",
                                                                       "endTimestamp": "2026-11-19T00:00:00Z"}}}])
    snap.add("VirtualMachineInstanceMigration", [
        {"metadata": {"namespace": "ns", "name": "m1", "creationTimestamp": "2026-11-18T00:00:00Z"},
         "spec": {"vmiName": "w"}, "status": {"phase": "Failed"}},
        {"metadata": {"namespace": "ns", "name": "m2"}, "spec": {"vmiName": "w"}, "status": {"phase": "Failed"}},
        {"metadata": {"namespace": "ns", "name": "m3"}, "spec": {"vmiName": "w"}, "status": {"phase": "Succeeded"}}])
    r = _build(snap)[0][0]
    assert r.failed_migrations == 2
    assert r.failed_migration_timestamps == ["2026-11-18T00:00:00Z", ""]
    assert r.last_migration_failure == "timeout"
    assert r.last_migration_failure_time == "2026-11-19T00:00:00Z"


def test_disk_storage_is_resolved_through_pvc_storage_class_and_longhorn_volume():
    vm = _vm()
    vm["spec"]["template"]["spec"] = {
        "domain": {"devices": {"disks": [{"name": "root", "disk": {"bus": "virtio"}, "bootOrder": 1},
                                         {"name": "data", "disk": {"bus": "virtio"}},
                                         {"name": "iso", "cdrom": {"bus": "sata"}},
                                         {"name": "vmdp", "cdrom": {"bus": "sata"}},
                                         {"name": "gone", "disk": {"bus": "virtio"}}]}},
        "volumes": [{"name": "root", "persistentVolumeClaim": {"claimName": "root-pvc"}},
                    {"name": "data", "dataVolume": {"name": "data-dv"}},
                    {"name": "iso", "persistentVolumeClaim": {"claimName": "iso-pvc"}},
                    {"name": "vmdp", "containerDisk": {"image": "registry/vmdp:2.5"}},
                    {"name": "gone", "persistentVolumeClaim": {"claimName": "missing"}}]}
    snap = Snapshot(source="t")
    snap.add("VirtualMachine", [vm])
    snap.add("PersistentVolumeClaim", [
        {"metadata": {"namespace": "ns", "name": "root-pvc"},
         "spec": {"storageClassName": "lh1", "volumeMode": "Block", "volumeName": "pvc-1"}},
        {"metadata": {"namespace": "ns", "name": "data-dv"},
         "spec": {"storageClassName": "ext", "volumeMode": "Filesystem", "volumeName": "pvc-2"}},
        {"metadata": {"namespace": "ns", "name": "iso-pvc"},
         "spec": {"storageClassName": "lh1", "volumeMode": "Block", "volumeName": "pvc-3"}}])
    snap.add("StorageClass", [
        {"metadata": {"name": "lh1"}, "provisioner": "driver.longhorn.io", "parameters": {"numberOfReplicas": "1"}},
        {"metadata": {"name": "ext"}, "provisioner": "csi.vendor.example"}])
    snap.add("LonghornVolume", [{"metadata": {"name": "pvc-1"}, "spec": {"numberOfReplicas": 2},
                                 "status": {"robustness": "degraded"}}])
    r = _build(snap)[0][0]
    d = {x["name"]: x for x in r.disks}
    assert d["root"]["claim"] == "root-pvc" and d["root"]["provisioner"] == "driver.longhorn.io"
    assert d["root"]["replicas"] == 2 and d["root"]["robustness"] == "degraded" and d["root"]["boot_order"] == 1
    assert d["data"]["source"] == "dataVolume" and d["data"]["volume_mode"] == "Filesystem"
    assert d["data"]["replicas"] is None and d["data"]["provisioner"] == "csi.vendor.example"
    assert d["iso"]["replicas"] == 1  # no Longhorn volume: the storage class parameter
    assert d["vmdp"]["source"] == "containerDisk" and d["vmdp"]["claim"] == ""
    assert d["gone"]["claim"] == "missing" and d["gone"]["provisioner"] is None


# ---- model: cluster facts --------------------------------------------------------------------------

def test_new_cluster_facts_v040():
    snap = Snapshot(source="t", collected_at="2026-11-20T00:00:00Z")
    snap.add("Node", [{"metadata": {"name": "n1", "labels": {"cpumanager": "true"},
                                    "annotations": {"harvesterhci.io/maintain-status": "running", "other": "x"}},
                       "spec": {"unschedulable": True},
                       "status": {"capacity": {"cpu": "16", "memory": "64Gi"},
                                  "allocatable": {"cpu": "15", "memory": "60Gi"},
                                  "conditions": [{"type": "Ready", "status": "True"}],
                                  "nodeInfo": {"kernelVersion": "6.4", "osImage": "Harvester v1.8.2"}}}])
    snap.add("KubeVirt", [{"metadata": {"name": "kubevirt"},
                           "spec": {"configuration": {"evictionStrategy": "LiveMigrate"}}}])
    snap.add("Setting", [
        {"metadata": {"name": "backup-target"},
         "value": '{"type":"s3","endpoint":"https://s3","accessKeyId":"AKIA","secretAccessKey":"topsecret"}'},
        {"metadata": {"name": "ntp-servers"}, "value": '{"ntpServers":[]}'},
        {"metadata": {"name": "upgrade-config"}, "default": '{"restoreVM": false}'},
        {"metadata": {"name": "ssl-certificates"}, "value": "private-key-material"}])
    snap.add("LonghornSetting", [{"metadata": {"name": "replica-soft-anti-affinity"}, "value": "true"},
                                 {"metadata": {"name": "snapshot-max-count"}, "value": "250"}])
    snap.add("VlanConfig", [{"metadata": {"name": "vc1"},
                             "spec": {"clusterNetwork": "cn1", "uplink": {"linkAttributes": {"mtu": 9000}}}},
                            {"metadata": {"name": "vc2"}, "spec": {"clusterNetwork": "cn1"}}])
    snap.add("ClusterNetwork", [{"metadata": {"name": "cn1"}}, {"metadata": {"name": "mgmt"}}])
    snap.add("NetworkAttachmentDefinition", [{"metadata": {"name": "net", "namespace": "ns",
                                                           "labels": {"network.harvesterhci.io/clusternetwork": "cn1"}},
                                              "spec": {"config": '{"type":"bridge","mtu":1500}'}}])
    _, c = _build(snap)
    n = c.nodes[0]
    assert n["labels"] == {"cpumanager": "true"} and n["unschedulable"] is True and n["ready"] is True
    assert n["maintenance"] == "running" and n["kernel"] == "6.4" and n["os_image"] == "Harvester v1.8.2"
    assert n["alloc_cpu"] == 15 and n["alloc_memory_gib"] == 60
    assert c.default_eviction_strategy == "LiveMigrate"
    assert c.backup_target_set is True
    text = json.dumps(c.harvester_settings)
    assert "topsecret" not in text and "AKIA" not in text and "private-key-material" not in text
    assert c.harvester_settings["upgrade-config"] == '{"restoreVM": false}'
    assert c.longhorn_settings == {"replica-soft-anti-affinity": "true"}
    assert [{k: v[k] for k in ("name", "cluster_network", "mtu")} for v in c.vlanconfigs] == [
        {"name": "vc1", "cluster_network": "cn1", "mtu": 9000}, {"name": "vc2", "cluster_network": "cn1", "mtu": 1500}]
    assert c.cluster_networks == ["cn1", "mgmt"]
    assert c.nads[0]["mtu"] == 1500 and c.nads[0]["cluster_network"] == "cn1"
    assert c.collected_at == "2026-11-20T00:00:00Z"
    assert {"Node", "KubeVirt", "Setting", "VlanConfig"} <= set(c.collected)


def test_backup_target_unset_and_eviction_default_unset():
    snap = Snapshot(source="t")
    snap.add("KubeVirt", [{"metadata": {"name": "kubevirt"}, "spec": {}}])
    snap.add("Setting", [{"metadata": {"name": "backup-target"}, "value": '{"type":"nfs","endpoint":""}'}])
    _, c = _build(snap)
    assert c.default_eviction_strategy == "" and c.backup_target_set is False
    _, c = _build(Snapshot(source="t"))
    assert c.default_eviction_strategy is None and c.backup_target_set is None and c.collected == []


def test_v040_fields_round_trip_through_the_report():
    from harvester_reports.api import audit, AuditResult
    result = audit(bundle=FIXTURE, cluster_name="demo")
    again = AuditResult.from_dict(json.loads(json.dumps(result.to_dict())))
    assert again.to_dict() == result.to_dict()
    vm = again.clusters[0].vms[0]
    assert isinstance(vm.inputs, list) and isinstance(again.clusters[0].cluster.collected, list)


def test_rbac_example_grants_get_list_on_every_live_resource_and_nothing_else():
    import yaml
    from harvester_reports.sources.live import RESOURCES
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "rbac-readonly.yaml")
    with open(path, encoding="utf-8") as fh:
        role = next(d for d in yaml.safe_load_all(fh) if d["kind"] == "ClusterRole")
    granted = set()
    for rule in role["rules"]:
        assert set(rule["verbs"]) <= {"get", "list"}
        for group in rule["apiGroups"]:
            for res in rule["resources"]:
                granted.add(res if not group else "%s.%s" % (res, group))
    for resource in RESOURCES.values():
        assert resource in granted, resource
    assert not any(r.startswith(("secrets", "configmaps")) for r in granted)


def _running(name, uid, node_selector=None):
    vm = _vm(name)
    if node_selector:
        vm["spec"]["template"]["spec"]["nodeSelector"] = node_selector
    vmi = {"metadata": {"namespace": "ns", "name": name, "uid": uid}, "status": {"phase": "Running", "nodeName": "n1"}}
    return vm, vmi


def test_launcher_pod_is_matched_by_vmi_uid_when_the_name_label_is_truncated():
    vm, vmi = _running("app-with-a-very-long-name-example-invalid", "uid-1", {"a": "b"})
    pod = {"metadata": {"namespace": "ns", "labels": {"vm.kubevirt.io/name": "app-with-a-very-long-name",
                                                       "kubevirt.io/created-by": "uid-1"}},
           "spec": {"nodeName": "n1", "nodeSelector": {"a": "b"}}, "status": {"phase": "Running"}}
    snap = Snapshot(source="t")
    snap.add("VirtualMachine", [vm])
    snap.add("VirtualMachineInstance", [vmi])
    snap.add("LauncherPod", [pod])
    assert _build(snap)[0][0].launcher_node_selector == {"a": "b"}


def test_only_regenerated_and_vm_node_selector_keys_are_carried_over():
    selector = {"kubernetes.io/hostname": "n1", "cpu-model-migration.node.kubevirt.io/Skylake-Server": "true",
                "kubevirt.io/schedulable": "true", "zone": "a"}
    pod = {"metadata": {"namespace": "ns", "labels": {"kubevirt.io/created-by": "uid-1",
                                                       "kubevirt.io/migrationJobUID": "m-1"}},
           "spec": {"nodeName": "n1", "nodeSelector": selector}, "status": {"phase": "Running"}}
    for template, expected in (({}, {"cpu-model-migration.node.kubevirt.io/Skylake-Server": "true",
                                     "kubevirt.io/schedulable": "true"}),
                               ({"zone": "a"}, {"cpu-model-migration.node.kubevirt.io/Skylake-Server": "true",
                                                "kubevirt.io/schedulable": "true", "zone": "a"})):
        vm, vmi = _running("w", "uid-1", template)
        snap = Snapshot(source="t")
        snap.add("VirtualMachine", [vm])
        snap.add("VirtualMachineInstance", [vmi])
        snap.add("LauncherPod", [pod])
        assert _build(snap)[0][0].launcher_node_selector == expected
    # the VMI's own nodeSelector (the source of truth while running) is carried over
    vm, vmi = _running("w", "uid-1")
    vmi["spec"] = {"nodeSelector": {"kubernetes.io/hostname": "n1"}}
    snap = Snapshot(source="t")
    snap.add("VirtualMachine", [vm])
    snap.add("VirtualMachineInstance", [vmi])
    snap.add("LauncherPod", [dict(pod, metadata={"namespace": "ns", "labels": {"kubevirt.io/created-by": "uid-1"}})])
    assert _build(snap)[0][0].launcher_node_selector["kubernetes.io/hostname"] == "n1"
