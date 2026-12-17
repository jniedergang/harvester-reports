"""0.15.0 lot U: 1.8 to 1.9 upgrade traps. The harvester-system Jobs (a new optional kind), the suspended
pre-drain Job of UPGRADE-STALLED, UPGRADE-PAUSE-NOT-APPLIED, the engine deadlock of
LONGHORN-MULTIPLE-ACTIVE-ENGINES, the UEFI rules and the old failed migrations of MIGRATION-FAILURE-HISTORY."""
import copy

from bundle_ext import HEALTHY, extended_bundle, live_responses, obj
from harvester_reports import audit
from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts
from harvester_reports.rules.upgrade_rules import UPGRADE_RULES
from harvester_reports.snapshot import slim_items
from harvester_reports.sources.bundle import load_bundle
from harvester_reports.sources.live import load_live
from test_live import fake_runner_factory

RULES = {r.id: r for r in UPGRADE_RULES}
REF = "2026-12-07T08:00:00Z"
RECENT = "2026-12-07T07:00:00Z"


def facts(version="v1.8.2", **kinds):
    f = ClusterFacts(version=version, collected_at=REF)
    for kind, items in kinds.items():
        f.set_kind(kind, slim_items(kind, items))
    return f


def upgrade(name="hvst-upgrade-x", version="v1.9.1", annotations=None, state="UpgradingNodes"):
    u = obj("HarvesterUpgrade")
    u["metadata"].update(name=name, creationTimestamp="2026-12-07T06:00:00Z", annotations=annotations or {},
                         labels={"harvesterhci.io/latestUpgrade": "true", "harvesterhci.io/upgradeState": state})
    u["spec"]["version"] = version
    u["status"]["conditions"] = [{"type": "Completed", "status": "Unknown"},
                                 {"type": "SystemServicesUpgraded", "status": "True", "lastUpdateTime": RECENT}]
    u["status"]["nodeStatuses"] = {"a": {"state": "Succeeded"}, "b": {"state": "Pre-draining"}}
    return u


def job(name="hvst-upgrade-x-pre-drain-b", upgrade_name="hvst-upgrade-x", suspend=True, job_type="pre-drain",
        ns="harvester-system"):
    j = obj("SystemJob")
    j["metadata"].update(name=name, namespace=ns)
    j["metadata"]["labels"].update({"harvesterhci.io/upgrade": upgrade_name, "harvesterhci.io/upgradeJobType": job_type})
    j["spec"]["suspend"] = suspend
    j["status"] = {"conditions": [{"type": "Suspended", "status": "True" if suspend else "False"}],
                   "startTime": RECENT}
    return j


# --- harvester-system Jobs ----------------------------------------------------------------------

def test_jobs_are_trimmed_and_kept_for_harvester_system_only():
    other = job(ns="kube-system")
    slim = slim_items("SystemJob", [job(), other, "not a mapping"])
    assert len(slim) == 1
    j = slim[0]
    assert j["spec"] == {"suspend": True} and j["status"]["startTime"] == RECENT
    assert j["metadata"]["labels"]["harvesterhci.io/upgradeJobType"] == "pre-drain"
    assert "template" not in str(j) and "secret" not in str(j)


def test_bundle_reads_the_harvester_system_jobs_only(tmp_path):
    root = extended_bundle(tmp_path)
    # a jobs.yaml of another namespace and of another API group are not SystemJob objects
    import os
    import shutil
    src = os.path.join(root, "yamls", "namespaced", "harvester-system", "batch", "v1", "jobs.yaml")
    for rel in (("kube-system", "batch", "v1"), ("harvester-system", "bmc.tinkerbell.org", "v1alpha1")):
        dst = os.path.join(root, "yamls", "namespaced", *rel)
        os.makedirs(dst, exist_ok=True)
        shutil.copy(src, os.path.join(dst, "jobs.yaml"))
    with open(os.path.join(root, "yamls", "namespaced", "kube-system", "batch", "v1", "jobs.yaml")) as fh:
        text = fh.read().replace("namespace: harvester-system", "namespace: kube-system")
    with open(os.path.join(root, "yamls", "namespaced", "kube-system", "batch", "v1", "jobs.yaml"), "w") as fh:
        fh.write(text)
    snap = load_bundle(root, host_files=False)
    names = [j["metadata"]["name"] for j in snap.objects["SystemJob"]]
    # once from batch in harvester-system; the bmc.tinkerbell.org copy is another kind, kube-system is dropped
    assert names == [HEALTHY["SystemJob"][1][0]["metadata"]["name"]]


def test_live_lists_the_jobs_of_harvester_system_only():
    calls = []
    snap = load_live(guest=False, runner=fake_runner_factory(dict(live_responses(), **{"get nodes ": {"items": []}}),
                                                             calls))
    assert ["get", "jobs.batch", "-n", "harvester-system", "-o", "json"] in calls
    assert len(snap.objects["SystemJob"]) == 1


# --- UPGRADE-STALLED: suspended pre-drain Job ----------------------------------------------------

def stalled(f):
    return RULES["UPGRADE-STALLED"].check_fleet([], f, DEFAULTS)


def test_suspended_pre_drain_job_is_critical_even_when_the_upgrade_moved_recently():
    findings, c = stalled(facts(HarvesterUpgrade=[upgrade()], SystemJob=[job()]))
    assert c["finding"] == 1 and findings[0].severity == "critical"
    d = findings[0].detail
    assert "pre-drain Job hvst-upgrade-x-pre-drain-b is suspended" in d and "never delete" in d


def test_unsuspended_or_other_jobs_do_not_change_the_verdict():
    for jobs in ([job(suspend=False)], [job(upgrade_name="hvst-upgrade-old", name="hvst-upgrade-old-pre-drain-b")],
                 [job(job_type="post-drain", name="hvst-upgrade-x-post-drain-b", suspend=False)], []):
        assert stalled(facts(HarvesterUpgrade=[upgrade()], SystemJob=jobs))[1]["pass"] == 1


def test_a_suspended_job_after_the_upgrade_ended_is_not_reported():
    done = upgrade(state="Succeeded")
    done["status"]["conditions"][0] = {"type": "Completed", "status": "True", "lastUpdateTime": RECENT}
    assert stalled(facts(HarvesterUpgrade=[done], SystemJob=[job()]))[1]["pass"] == 1


def test_a_suspended_job_already_complete_or_failed_is_not_blocking():
    # the controller reacts to the Complete or Failed condition: suspend set afterwards changes nothing
    for cond in ("Complete", "Failed"):
        j = job()
        j["status"]["conditions"].append({"type": cond, "status": "True"})
        assert stalled(facts(HarvesterUpgrade=[upgrade()], SystemJob=[j]))[1]["pass"] == 1, cond


def test_jobs_not_read_keep_the_existing_verdict():
    assert stalled(facts(HarvesterUpgrade=[upgrade()]))[1]["pass"] == 1


def test_a_suspended_job_matched_by_its_name_when_the_labels_are_missing():
    j = job()
    j["metadata"]["labels"] = {}
    assert stalled(facts(HarvesterUpgrade=[upgrade()], SystemJob=[j]))[1]["finding"] == 1


# --- UPGRADE-PAUSE-NOT-APPLIED -------------------------------------------------------------------

PAUSE_MAP = "harvesterhci.io/node-upgrade-pause-map"
SHUTDOWN = "harvesterhci.io/shutdown-vm-on-migration-failure"
MANUAL = '{"nodeUpgradeOption":{"strategy":{"mode":"manual","pauseNodes":["b"]}},"shutdownVMOnMigrationFailure":false}'
AUTO = ('{"imagePreloadOption":{"strategy":{"type":"sequential"}},"nodeUpgradeOption":{"strategy":{"mode":"auto"}},'
        '"restoreVM": false, "shutdownVMOnMigrationFailure": false, "logReadyTimeout": "5"}')


def pause(setting, annotations=None, u=None, nodes=None):
    f = facts(HarvesterUpgrade=[u or upgrade(annotations=annotations)])
    if nodes is not None:
        f.nodes = [{"name": n} for n in nodes]
    if setting is not None:
        f.set_settings("harvester", {"upgrade-config": setting})
    return RULES["UPGRADE-PAUSE-NOT-APPLIED"].check_fleet([], f, DEFAULTS)


def test_upgrade_keeps_the_shutdown_annotation():
    u = upgrade(annotations={SHUTDOWN: "false", "other": "x"})
    slim = slim_items("HarvesterUpgrade", [u])[0]
    assert slim["metadata"]["annotations"] == {SHUTDOWN: "false"}


def test_manual_mode_set_after_the_upgrade_started_is_a_warning():
    findings, c = pause(MANUAL, {SHUTDOWN: "false"})
    assert c["finding"] == 1 and findings[0].severity == "warning" and findings[0].target == "upgrade/hvst-upgrade-x"
    assert "manual" in findings[0].detail and PAUSE_MAP in findings[0].detail
    assert RULES["UPGRADE-PAUSE-NOT-APPLIED"].upgrade_blocker


def test_pause_nodes_in_auto_mode_passes():
    # Harvester ignores pauseNodes unless the mode is manual: no pause map is ever written
    s = '{"nodeUpgradeOption":{"strategy":{"mode":"auto","pauseNodes":["b"]}}}'
    assert pause(s)[1]["pass"] == 1


def test_manual_mode_naming_only_missing_nodes_passes():
    # the mutator keeps only existing nodes: none left, so no annotation is written at creation either
    assert pause(MANUAL, {SHUTDOWN: "false"}, nodes=["a", "c"])[1]["pass"] == 1
    assert pause(MANUAL, {SHUTDOWN: "false"}, nodes=["a", "b"])[1]["finding"] == 1
    assert pause(MANUAL, {SHUTDOWN: "false"}, nodes=[])[1]["finding"] == 1  # nodes not read: listed nodes trusted


def test_manual_mode_with_the_annotation_passes():
    assert pause(MANUAL, {PAUSE_MAP: '{"b":"pause"}', SHUTDOWN: "false"})[1]["pass"] == 1


def test_auto_mode_default_or_empty_setting_passes():
    for s in (AUTO, ""):
        assert pause(s, {SHUTDOWN: "false"})[1]["pass"] == 1


def test_shutdown_option_changed_after_its_annotation_was_written():
    s = AUTO.replace('"shutdownVMOnMigrationFailure": false', '"shutdownVMOnMigrationFailure": true')
    findings, c = pause(s, {SHUTDOWN: "false"})
    assert c["finding"] == 1 and "shutdownVMOnMigrationFailure" in findings[0].detail
    assert pause(s, {SHUTDOWN: "true"})[1]["pass"] == 1
    assert pause(s)[1]["pass"] == 1  # not frozen yet: the annotation is written when the nodes start


def test_both_differences_in_one_finding():
    s = MANUAL.replace('"shutdownVMOnMigrationFailure":false', '"shutdownVMOnMigrationFailure":true')
    findings, c = pause(s, {SHUTDOWN: "false"})
    assert c["finding"] == 1 and "manual" in findings[0].detail and "shutdownVMOnMigrationFailure" in findings[0].detail


def test_no_upgrade_in_progress_passes_and_missing_data_is_na():
    done = upgrade(state="Succeeded")
    done["status"]["conditions"][0] = {"type": "Completed", "status": "True"}
    assert pause(MANUAL, u=done)[1]["pass"] == 1
    assert pause(None)[1]["na"] == 1  # settings not read
    assert pause("{not json")[1]["na"] == 1
    assert RULES["UPGRADE-PAUSE-NOT-APPLIED"].check_fleet([], facts(), DEFAULTS)[1]["na"] == 1  # upgrades not read


# --- LONGHORN-MULTIPLE-ACTIVE-ENGINES: stray migration engine (longhorn#14798) ----------------------

from harvester_reports.model import slim_longhorn_volume  # noqa: E402
from harvester_reports.rules.longhorn_rules import LONGHORN_RULES  # noqa: E402

LH = {r.id: r for r in LONGHORN_RULES}
NEW, OLD_IMG = "longhornio/longhorn-engine:v1.12.2", "longhornio/longhorn-engine:v1.11.2"


def engine(name, vol="pvc-1", node="node-a", active=True, state_="running", image=NEW, created="2026-12-07T05:00:00Z",
           deleted=None):
    e = obj("LonghornEngine")
    e["metadata"]["name"] = name
    e["metadata"].pop("deletionTimestamp", None)
    if created:
        e["metadata"]["creationTimestamp"] = created
    else:
        e["metadata"].pop("creationTimestamp", None)
    if deleted:
        e["metadata"]["deletionTimestamp"] = deleted
    e["spec"].update(volumeName=vol, nodeID=node, active=active, image=image)
    e["status"].update(currentState=state_, currentImage=image if state_ == "running" else "")
    return e


def lh_volume(name="pvc-1", wanted="", current="", image=NEW, current_image=NEW):
    return {"metadata": {"name": name, "namespace": "longhorn-system"},
            "spec": {"migrationNodeID": wanted, "image": image, "migratable": True},
            "status": {"currentMigrationNodeID": current, "currentImage": current_image, "state": "attached"}}


def engines_facts(engines, volumes=None):
    f = ClusterFacts(collected_at=REF)
    f.set_kind("LonghornEngine", slim_items("LonghornEngine", engines))
    if volumes is not None:
        f.set_kind("LonghornVolume", [slim_longhorn_volume(v) for v in volumes])
    return f


def multi(f):
    return LH["LONGHORN-MULTIPLE-ACTIVE-ENGINES"].check_fleet([], f, DEFAULTS)


STRAY = engine("pvc-1-e-1", node="", active=False, state_="stopped")


def test_engine_and_volume_keep_their_images():
    e = slim_items("LonghornEngine", [engine("pvc-1-e-0")])[0]
    assert e["spec"]["image"] == NEW and e["status"]["currentImage"] == NEW
    v = slim_longhorn_volume(lh_volume(current_image=OLD_IMG))
    assert v["spec"]["image"] == NEW and v["status"]["currentImage"] == OLD_IMG


def test_stray_engine_while_the_engine_upgrade_waits_is_critical():
    findings, c = multi(engines_facts([engine("pvc-1-e-0"), STRAY], [lh_volume(current_image=OLD_IMG)]))
    assert c["finding"] == 1 and findings[0].severity == "critical"
    d = findings[0].detail
    assert "pvc-1" in d and "pvc-1-e-1" in d and "engine upgrade" in d


def test_stray_engine_without_an_image_change_is_a_warning():
    findings, c = multi(engines_facts([engine("pvc-1-e-0"), STRAY], [lh_volume()]))
    assert c["finding"] == 1 and findings[0].severity == "warning"


def test_a_migration_requested_or_running_is_not_reported():
    for v in (lh_volume(wanted="node-b"), lh_volume(current="node-b"), lh_volume(wanted="node-b", current="node-b")):
        assert multi(engines_facts([engine("pvc-1-e-0"), STRAY], [v]))[1]["pass"] == 1


def test_a_running_migration_engine_or_a_single_engine_is_not_reported():
    target = engine("pvc-1-e-1", node="node-b", active=False)
    assert multi(engines_facts([engine("pvc-1-e-0"), target], [lh_volume()]))[1]["pass"] == 1
    detached = engine("pvc-1-e-0", node="", active=True, state_="stopped")
    assert multi(engines_facts([detached], [lh_volume()]))[1]["pass"] == 1


def test_engines_keep_their_creation_and_deletion_times():
    e = slim_items("LonghornEngine", [engine("pvc-1-e-1", deleted=RECENT)])[0]
    assert e["metadata"]["creationTimestamp"] == "2026-12-07T05:00:00Z" and e["metadata"]["deletionTimestamp"] == RECENT


def test_an_engine_being_deleted_at_the_end_of_a_migration_is_not_reported():
    # processMigration clears currentMigrationNodeID and deletes the extra engine in the same reconcile
    gone = engine("pvc-1-e-1", node="", active=False, state_="stopped", deleted=RECENT)
    assert multi(engines_facts([engine("pvc-1-e-0"), gone], [lh_volume(current_image=OLD_IMG)]))[1]["pass"] == 1


def test_a_young_or_undated_stray_engine_is_not_reported():
    young = engine("pvc-1-e-1", node="", active=False, state_="stopped", created="2026-12-07T07:58:00Z")
    undated = engine("pvc-1-e-1", node="", active=False, state_="stopped", created=None)
    for e in (young, undated):
        assert multi(engines_facts([engine("pvc-1-e-0"), e], [lh_volume()]))[1]["pass"] == 1
    assert DEFAULTS["longhorn_stray_engine_min_minutes"] == 10


def test_a_stray_engine_is_na_when_the_volumes_were_not_read():
    findings, c = multi(engines_facts([engine("pvc-1-e-0"), STRAY]))
    assert not findings and c["na"] == 1
    assert multi(engines_facts([engine("pvc-1-e-0")]))[1] == {"pass": 1, "finding": 0, "na": 0}


def test_two_active_engines_stay_critical_next_to_a_stray_engine():
    two = [engine("pvc-2-e-0", vol="pvc-2"), engine("pvc-2-e-1", vol="pvc-2", node="node-b")]
    findings, c = multi(engines_facts(two + [engine("pvc-1-e-0"), STRAY], [lh_volume(), lh_volume("pvc-2")]))
    assert c["finding"] == 2 and sorted(f.severity for f in findings) == ["critical", "warning"]


# --- VM-UEFI-FLASH-SIZE and VM-EFI-PERSISTENT-NVRAM ----------------------------------------------

from harvester_reports.model import VMRecord  # noqa: E402
from harvester_reports.rules.uefi_rules import UEFI_RULES  # noqa: E402
from harvester_reports.snapshot import slim_launcher_pod  # noqa: E402

UEFI = {r.id: r for r in UEFI_RULES}
L18 = "registry.suse.com/suse/sles/15.7/virt-launcher:1.7.4-150700.3.24.2"
L19 = "registry.suse.com/suse/sles/16.0/virt-launcher:1.8.4-11.23"
L17 = "registry.suse.com/suse/sles/15.7/virt-launcher:1.6.6-150700.15.7.1"  # Harvester 1.7.x, same 2 MiB OVMF


def uvm(name="vm1", **kw):
    base = dict(namespace="ns", name=name, running=True, firmware="efi", secure_boot=False, launcher_image=L18)
    base.update(kw)
    return VMRecord(**base)


def flash(vms, f=None):
    return UEFI["VM-UEFI-FLASH-SIZE"].check_fleet(vms, f or ClusterFacts(collected_at=REF), DEFAULTS)


def nvram(vm):
    return UEFI["VM-EFI-PERSISTENT-NVRAM"].check(vm, DEFAULTS)


def test_default_config_lists_the_1_8_launcher():
    assert any(L18.startswith(p) for p in DEFAULTS["launcher_images_uefi_2mb"])
    assert any(L17.startswith(p) for p in DEFAULTS["launcher_images_uefi_2mb"])
    assert not any(L19.startswith(p) for p in DEFAULTS["launcher_images_uefi_2mb"])


def test_uefi_vm_on_a_1_8_launcher_is_a_warning_and_critical_during_an_upgrade_to_1_9():
    findings, c = flash([uvm()])
    assert c["finding"] == 1 and findings[0].severity == "warning" and findings[0].target == "ns/vm1"
    assert "2 MiB" in findings[0].detail
    up = facts(HarvesterUpgrade=[upgrade(version="v1.9.1")])
    assert flash([uvm()], up)[0][0].severity == "critical"
    up18 = facts(HarvesterUpgrade=[upgrade(version="v1.8.3")])
    assert flash([uvm()], up18)[0][0].severity == "warning"
    assert UEFI["VM-UEFI-FLASH-SIZE"].upgrade_blocker and not UEFI["VM-EFI-PERSISTENT-NVRAM"].upgrade_blocker


def test_secure_boot_bios_stopped_and_new_launchers_pass():
    for vm in (uvm(secure_boot=True), uvm(firmware="bios"), uvm(running=False, launcher_image=""),
               uvm(launcher_image=L19)):
        assert flash([vm])[1] == {"pass": 1, "finding": 0, "na": 0}, vm


def test_unknown_launcher_image_is_na_and_the_pod_image_is_a_fallback():
    assert flash([uvm(launcher_image="")])[1]["na"] == 1
    assert flash([uvm(launcher_image="", launcher_pod_image=L18)])[1]["finding"] == 1


def test_injected_firmware_mount_is_an_info_finding():
    findings, c = flash([uvm(launcher_image=L19, launcher_ovmf_mount=True)])
    assert c["finding"] == 1 and findings[0].severity == "info" and "/usr/share/OVMF" in findings[0].detail


def test_old_launcher_with_the_mount_keeps_its_upgrade_severity():
    up = facts(HarvesterUpgrade=[upgrade(version="v1.9.1")])
    (f,), _ = flash([uvm(launcher_ovmf_mount=True)], up)
    assert f.severity == "critical" and "2 MiB" in f.detail and "/usr/share/OVMF" in f.detail


def test_fix_texts_wait_for_the_1_9_kubevirt():
    # a stop and start on a 1.8 cluster gives the same 2 MiB launcher again (harvester#12313)
    for rid in UEFI:
        assert "KubeVirt" in UEFI[rid].fix and "12313" in UEFI[rid].fix, rid


def test_persistent_nvram_on_a_1_8_launcher_is_a_warning():
    res = nvram(uvm(efi_persistent=True))
    assert res.status == "finding" and "NVRAM" in res.detail
    assert nvram(uvm(efi_persistent=True, launcher_image=L19)).status == "pass"
    assert nvram(uvm(efi_persistent=False)).status == "pass"
    assert nvram(uvm(efi_persistent=True, secure_boot=True)).status == "pass"
    assert nvram(uvm(firmware="bios")).status == "pass"
    assert nvram(uvm(efi_persistent=True, running=False, launcher_image="")).status == "na"
    assert nvram(uvm(efi_persistent=True, launcher_image="")).status == "na"


def test_launcher_pod_keeps_the_compute_image_and_mount_paths_only():
    pod = {"metadata": {"name": "virt-launcher-vm1-abcde", "namespace": "ns", "labels": {"kubevirt.io": "virt-launcher"}},
           "spec": {"nodeName": "node-a", "containers": [
               {"name": "compute", "image": L19, "env": [{"name": "X", "value": "must-not-be-kept"}],
                "volumeMounts": [{"name": "ovmf", "mountPath": "/usr/share/OVMF", "readOnly": True},
                                 {"name": "private", "mountPath": "/var/run/kubevirt-private"}]},
               {"name": "guest-console-log", "image": "other"}]},
           "status": {"phase": "Running"}}
    slim = slim_launcher_pod(pod)
    assert slim["spec"]["image"] == L19
    assert slim["spec"]["mountPaths"] == ["/usr/share/OVMF", "/var/run/kubevirt-private"]
    assert "must-not-be-kept" not in str(slim) and "other" not in str(slim)


def test_model_reads_efi_persistence_and_the_launcher_pod(tmp_path):
    import os
    import yaml
    from conftest import FIXTURE
    from harvester_reports.config import merge_config
    from harvester_reports.model import build_model
    root = os.path.join(str(tmp_path), "b")
    import shutil
    shutil.copytree(FIXTURE, root)
    vms_path = os.path.join(root, "yamls", "namespaced", "demo", "kubevirt.io", "v1", "virtualmachines.yaml")
    with open(vms_path) as fh:
        doc = yaml.safe_load(fh)
    vm = next(v for v in doc["items"] if v["metadata"]["name"] == "linux-app")
    vm["spec"]["template"]["spec"]["domain"]["firmware"] = {"bootloader": {"efi": {"secureBoot": False,
                                                                                   "persistent": True}}}
    with open(vms_path, "w") as fh:
        yaml.safe_dump(doc, fh)
    pods_path = os.path.join(root, "yamls", "namespaced", "demo", "v1", "pods.yaml")
    with open(pods_path) as fh:
        doc = yaml.safe_load(fh)
    pod = next(p for p in doc["items"] if p["metadata"]["name"] == "virt-launcher-linux-app-bbbbb")
    pod["spec"]["containers"] = [{"name": "compute", "image": L18, "env": [{"name": "X", "value": "must-not-be-kept"}],
                                  "volumeMounts": [{"name": "ovmf", "mountPath": "/usr/share/OVMF"}]}]
    with open(pods_path, "w") as fh:
        yaml.safe_dump(doc, fh, default_flow_style=False)
    vms, _ = build_model(load_bundle(root, host_files=False), merge_config({}))
    rec = next(v for v in vms if v.name == "linux-app")
    assert rec.efi_persistent is True and rec.secure_boot is False
    assert rec.launcher_pod_image == L18 and rec.launcher_ovmf_mount is True
    other = next(v for v in vms if v.name == "win-dc01")
    assert other.efi_persistent is False and other.launcher_ovmf_mount is False


# --- MIGRATION-FAILURE-HISTORY: old failed migration objects still present ----------------------

from harvester_reports.rules.availability_rules import AVAILABILITY_RULES  # noqa: E402

AV = {r.id: r for r in AVAILABILITY_RULES}
OLD_TS = "2026-11-01T08:00:00Z"  # 36 days before REF


def history(vms):
    return AV["MIGRATION-FAILURE-HISTORY"].check_fleet(vms, ClusterFacts(collected_at=REF), DEFAULTS)


def failed_vm(name, stamps, incomplete=None):
    return VMRecord("ns", name, failed_migrations=len(stamps), failed_migration_timestamps=stamps,
                    failed_migration_incomplete_timestamps=stamps if incomplete is None else incomplete)


def test_old_failed_migrations_still_present_give_one_cluster_warning():
    vms = [failed_vm("a", [OLD_TS, OLD_TS]), failed_vm("b", [OLD_TS]),
           VMRecord("ns", "c", failed_migrations=0, failed_migration_timestamps=[])]
    findings, c = history(vms)
    cluster = [f for f in findings if f.target == "cluster/virtualmachineinstancemigrations"]
    assert len(cluster) == 1 and cluster[0].severity == "warning"
    assert "3 failed migration object(s)" in cluster[0].detail and "kubevirt-migration" in cluster[0].detail
    assert "ns/a" in cluster[0].detail
    assert c["finding"] == 1 and c["pass"] == 3  # the VMs pass: their failures are old


def test_failed_migrations_marked_completed_give_no_cluster_finding():
    # KubeVirt sets completed with failed on some failure paths: the webhook does not refuse for those
    findings, c = history([failed_vm("a", [OLD_TS], incomplete=[])])
    assert not [f for f in findings if f.target.startswith("cluster/")] and c["pass"] == 1
    findings, _ = history([VMRecord("ns", "a", failed_migrations=1, failed_migration_timestamps=[OLD_TS])])
    assert not findings  # a report read back from before 0.15.0: not known, not reported


def test_model_keeps_only_failed_migrations_not_completed_nor_being_deleted():
    from harvester_reports.model import _attach_runtime_objects
    from harvester_reports.snapshot import Snapshot

    def vmim(name, completed=None, deleted=None):
        m = {"metadata": {"name": name, "namespace": "ns", "creationTimestamp": OLD_TS},
             "spec": {"vmiName": "a"}, "status": {"phase": "Failed"}}
        if completed is not None:
            m["status"]["migrationState"] = {"completed": completed, "failed": True}
        if deleted:
            m["metadata"]["deletionTimestamp"] = RECENT
        return m
    snap = Snapshot(source="test", objects={"VirtualMachineInstanceMigration": [
        vmim("m1"), vmim("m2", completed=False), vmim("m3", completed=True), vmim("m4", deleted=True)]},
        collected=["VirtualMachineInstanceMigration"])
    rec = VMRecord("ns", "a")
    _attach_runtime_objects([rec], {}, snap)
    assert rec.failed_migration_timestamps == [OLD_TS] * 4
    assert rec.failed_migration_incomplete_timestamps == [OLD_TS] * 2


def test_recent_failures_only_give_no_cluster_finding():
    vms = [VMRecord("ns", "a", failed_migrations=1, failed_migration_timestamps=[RECENT])]
    findings, _ = history(vms)
    assert [f.target for f in findings] == ["ns/a"]


def test_not_collected_gives_no_cluster_finding():
    findings, c = history([VMRecord("ns", "a")])
    assert not findings and c["na"] == 1


# --- WIN-CLOCK-UTC: the Harvester 1.9.1 launcher (harvester/harvester#12497) -------------------------

def test_win_clock_utc_covers_the_1_9_1_launcher_through_the_default_prefix():
    from harvester_reports.rules.vm_rules import RULES_BY_ID
    vm = VMRecord("ns", "w", os_family="windows", running=True, clock_timezone="Europe/Berlin", launcher_image=L19)
    assert RULES_BY_ID["WIN-CLOCK-UTC"].check(vm, DEFAULTS).status == "finding"
    vm.launcher_image = L18
    assert RULES_BY_ID["WIN-CLOCK-UTC"].check(vm, DEFAULTS).status == "pass"
