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


def test_jobs_not_read_keep_the_existing_verdict():
    assert stalled(facts(HarvesterUpgrade=[upgrade()]))[1]["pass"] == 1


def test_a_suspended_job_matched_by_its_name_when_the_labels_are_missing():
    j = job()
    j["metadata"]["labels"] = {}
    assert stalled(facts(HarvesterUpgrade=[upgrade()], SystemJob=[j]))[1]["finding"] == 1
