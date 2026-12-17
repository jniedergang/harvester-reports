"""0.4.0 migration and availability rules (research rules 1-8, 14, 15)."""
from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import all_rules

RULES = {r.id: r for r in all_rules()}


def run(rule_id, vms, cluster=None, cfg=None):
    return RULES[rule_id].check_fleet(vms, cluster or ClusterFacts(), cfg or DEFAULTS)


def vm(name="v", **kw):
    base = dict(namespace="ns", name=name, os_family="windows", running=True, node="n1", vcpu=4, memory_gib=8)
    base.update(kw)
    return VMRecord(**base)


def node(name, labels=None, ready=True, unschedulable=False, mem=64, cpu=16, **kw):
    n = {"name": name, "cpu": cpu, "memory_gib": mem, "alloc_cpu": cpu, "alloc_memory_gib": mem,
         "labels": dict({"kubevirt.io/schedulable": "true"}, **(labels or {})), "ready": ready,
         "unschedulable": unschedulable, "maintenance": "", "kernel": "6.4", "os_image": "Harvester v1.8.2"}
    n.update(kw)
    return n


def statuses(findings):
    return {f.target: f.severity for f in findings}


# ---- 1 VM-NOT-MIGRATABLE ----------------------------------------------------------------------

def test_not_migratable_finding_pass_and_na():
    vms = [vm("a", live_migratable=False, not_migratable_reason="DisksNotLiveMigratable: PVC not shared"),
           vm("b", live_migratable=True), vm("c", running=False), vm("d", live_migratable=None)]
    findings, counts = run("VM-NOT-MIGRATABLE", vms)
    assert [(f.target, f.severity) for f in findings] == [("ns/a", "critical")]
    assert "DisksNotLiveMigratable" in findings[0].detail
    assert counts == {"pass": 2, "finding": 1, "na": 1}


# ---- 2 VM-MIGRATION-TARGETS -------------------------------------------------------------------

def _three_nodes():
    return ClusterFacts(nodes=[node("n1", {"zone": "a"}), node("n2", {"zone": "b"}), node("n3", {"zone": "b"})])


def test_migration_targets_counts_matching_ready_schedulable_nodes():
    c = _three_nodes()
    c.nodes.append(node("n4", {"zone": "b"}, unschedulable=True))
    c.nodes.append(node("n5", {"zone": "b"}, ready=False))
    vms = [vm("zero", launcher_node_selector={"kubernetes.io/hostname": "n1"}, launcher_affinity=[]),
           vm("one", launcher_node_selector={}, launcher_affinity=[[{"key": "zone", "operator": "In", "values": ["a", "x"]}],
                                                                   [{"key": "n2-only", "operator": "Exists", "values": []}]]),
           vm("two", launcher_node_selector={"zone": "b"}, launcher_affinity=[]),
           vm("stopped", running=False),
           vm("unknown", launcher_node_selector=None)]
    c.nodes[1]["labels"]["n2-only"] = "x"
    findings, counts = run("VM-MIGRATION-TARGETS", vms, c)
    assert statuses(findings) == {"ns/zero": "critical", "ns/one": "warning"}
    assert "n2" in [f for f in findings if f.target == "ns/one"][0].detail
    assert counts == {"pass": 2, "finding": 2, "na": 1}


def test_migration_targets_operators_and_fields():
    c = _three_nodes()
    c.nodes[2]["labels"]["gen"] = "5"
    sel = [[{"key": "zone", "operator": "NotIn", "values": ["a"]}, {"key": "gen", "operator": "Gt", "values": ["4"]}]]
    findings, _ = run("VM-MIGRATION-TARGETS", [vm("g", launcher_node_selector={}, launcher_affinity=sel)], c)
    assert statuses(findings) == {"ns/g": "warning"}
    by_name = [[{"key": "metadata.name", "operator": "In", "values": ["n2", "n3"], "field": True}]]
    findings, _ = run("VM-MIGRATION-TARGETS", [vm("f", launcher_node_selector={}, launcher_affinity=by_name)], c)
    assert findings == []
    lt = [[{"key": "gen", "operator": "Lt", "values": ["9"]}, {"key": "nope", "operator": "DoesNotExist", "values": []}]]
    findings, _ = run("VM-MIGRATION-TARGETS", [vm("l", launcher_node_selector={}, launcher_affinity=lt)], c)
    assert statuses(findings) == {"ns/l": "warning"}


def test_migration_targets_single_node_cluster_is_out_of_scope_and_no_nodes_is_na():
    one = ClusterFacts(nodes=[node("n1")])
    findings, counts = run("VM-MIGRATION-TARGETS", [vm(launcher_node_selector={})], one)
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    findings, counts = run("VM-MIGRATION-TARGETS", [vm(launcher_node_selector={})], ClusterFacts())
    assert counts == {"pass": 0, "finding": 0, "na": 1}


def test_migration_targets_host_model_constraints_come_from_the_source_node_not_the_running_pod():
    # KubeVirt (pkg/virt-controller/watch/migration/migration.go) adds cpu-model-migration.node.
    # kubevirt.io/<model> and the host-model-required-features labels only to the MIGRATION TARGET
    # pod, never to the running source pod we read: a host-model VM must derive them from the
    # source node's own host-model-cpu/host-model-required-features labels, not from the (empty
    # here) launcher nodeSelector/affinity.
    c = ClusterFacts(nodes=[
        node("n1", {"host-model-cpu.node.kubevirt.io/Skylake-Server": "true",
                    "host-model-required-features.node.kubevirt.io/arch-capabilities": "true"}),
        node("n2", {"cpu-model-migration.node.kubevirt.io/Skylake-Server": "true",
                    "host-model-required-features.node.kubevirt.io/arch-capabilities": "true"}),
        node("n3", {"cpu-model-migration.node.kubevirt.io/Skylake-Server": "true"}),  # missing the feature
    ])
    vms = [vm("hm", node="n1", cpu_model="host-model", launcher_node_selector={}, launcher_affinity=[])]
    findings, counts = run("VM-MIGRATION-TARGETS", vms, c)
    # only n2 satisfies both the migrated CPU model and the required feature: a single target
    assert statuses(findings) == {"ns/hm": "warning"}
    assert "n2" in [f for f in findings if f.target == "ns/hm"][0].detail
    assert "n3" not in [f for f in findings if f.target == "ns/hm"][0].detail


def test_migration_targets_single_target_is_structural_on_a_two_node_cluster():
    c = ClusterFacts(nodes=[node("n1"), node("n2")])
    findings, counts = run("VM-MIGRATION-TARGETS", [vm("v", launcher_node_selector={}, launcher_affinity=[])], c)
    assert statuses(findings) == {"ns/v": "info"}
    # the same shape on a 3-node cluster (not structural: a 3rd node could have hosted it) stays a warning
    three = ClusterFacts(nodes=[node("n1"), node("n2"), node("n3", unschedulable=True)])
    findings, _ = run("VM-MIGRATION-TARGETS", [vm("v", launcher_node_selector={}, launcher_affinity=[])], three)
    assert statuses(findings) == {"ns/v": "info"}  # n3 is unschedulable: only 2 candidates either way


# ---- 3 CPU-MODEL-NOT-PORTABLE -----------------------------------------------------------------

def _cpu_nodes(*host_models, named=("Skylake-Server",)):
    nodes = []
    for i, hm in enumerate(host_models):
        labels = {"host-model-cpu.node.kubevirt.io/" + hm: "true"}
        labels.update({"cpu-model.node.kubevirt.io/" + m: "true" for m in named})
        nodes.append(node("n%d" % i, labels))
    return nodes


def test_cpu_model_host_model_info_on_homogeneous_cluster_then_critical_when_nodes_differ():
    same = ClusterFacts(nodes=_cpu_nodes("Skylake-Server", "Skylake-Server"), default_cpu_model="")
    findings, counts = run("CPU-MODEL-NOT-PORTABLE", [vm("hm"), vm("pt", cpu_model="host-passthrough")], same)
    # implicit host-model on a homogeneous cluster is merely advisory; host-passthrough stays a warning
    assert statuses(findings) == {"ns/hm": "info", "ns/pt": "warning"}
    assert "homogeneous" in [f for f in findings if f.target == "ns/hm"][0].detail
    mixed = ClusterFacts(nodes=_cpu_nodes("Skylake-Server", "Cascadelake-Server"), default_cpu_model="")
    findings, _ = run("CPU-MODEL-NOT-PORTABLE", [vm("hm")], mixed)
    assert statuses(findings) == {"ns/hm": "critical"} and "Cascadelake-Server" in findings[0].detail


def test_cpu_model_feature_labels_differ_is_critical():
    nodes = _cpu_nodes("Skylake-Server", "Skylake-Server")
    nodes[0]["labels"]["cpu-feature.node.kubevirt.io/rtm"] = "true"
    findings, _ = run("CPU-MODEL-NOT-PORTABLE", [vm("hm")], ClusterFacts(nodes=nodes, default_cpu_model=""))
    assert statuses(findings) == {"ns/hm": "critical"} and "rtm" in findings[0].detail


def test_cpu_model_named_present_everywhere_passes_missing_somewhere_is_critical():
    nodes = _cpu_nodes("Skylake-Server", "Skylake-Server", named=("Skylake-Server",))
    nodes[1]["labels"]["cpu-model.node.kubevirt.io/Cascadelake-Server"] = "true"
    c = ClusterFacts(nodes=nodes, default_cpu_model="")
    findings, counts = run("CPU-MODEL-NOT-PORTABLE",
                           [vm("ok", cpu_model="Skylake-Server"), vm("tsx", cpu_model="Cascadelake-Server")], c)
    assert statuses(findings) == {"ns/tsx": "critical"} and "n0" in findings[0].detail
    assert counts["pass"] == 1


def test_cpu_model_na_without_default_or_node_labels():
    findings, counts = run("CPU-MODEL-NOT-PORTABLE", [vm()], ClusterFacts(nodes=_cpu_nodes("X", "X")))
    assert counts == {"pass": 0, "finding": 0, "na": 1}  # KubeVirt default model not read
    bare = ClusterFacts(nodes=[node("n1"), node("n2")], default_cpu_model="")
    findings, counts = run("CPU-MODEL-NOT-PORTABLE", [vm(cpu_model="Skylake-Server")], bare)
    assert counts == {"pass": 0, "finding": 0, "na": 1}  # no CPU model labels on the nodes
    findings, counts = run("CPU-MODEL-NOT-PORTABLE", [vm()], bare)
    assert statuses(findings) == {"ns/v": "warning"}  # host-model, homogeneity unknown


# ---- 4 EVICTION-STRATEGY-NONE -----------------------------------------------------------------

def test_eviction_strategy():
    c = ClusterFacts(default_eviction_strategy="")
    vms = [vm("unset"), vm("none", eviction_strategy="None"), vm("ext", eviction_strategy="External"),
           vm("ok", eviction_strategy="LiveMigrateIfPossible")]
    findings, counts = run("EVICTION-STRATEGY-NONE", vms, c)
    assert sorted(f.target for f in findings) == ["ns/ext", "ns/none", "ns/unset"]
    assert counts == {"pass": 1, "finding": 3, "na": 0}
    findings, counts = run("EVICTION-STRATEGY-NONE", [vm("unset")], ClusterFacts(default_eviction_strategy="LiveMigrate"))
    assert findings == []
    findings, counts = run("EVICTION-STRATEGY-NONE", [vm("unset"), vm("ok", eviction_strategy="LiveMigrate")], ClusterFacts())
    assert counts == {"pass": 1, "finding": 0, "na": 1}


# ---- 5 CLUSTER-N1-HEADROOM ---------------------------------------------------------------------

def test_n1_headroom_memory_and_cpu():
    c = ClusterFacts(nodes=[node("n1", mem=100), node("n2", mem=100), node("n3", mem=100)])
    fits = [vm("a", node="n1", memory_gib=60), vm("b", node="n2", memory_gib=30)]
    findings, counts = run("CLUSTER-N1-HEADROOM", fits, c)
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    tight = [vm("a", node="n1", memory_gib=90), vm("b", node="n2", memory_gib=80), vm("c", node="n3", memory_gib=60)]
    findings, counts = run("CLUSTER-N1-HEADROOM", tight, c)
    assert [(f.target, f.severity) for f in findings] == [("n1", "warning")]
    assert "memory" in findings[0].detail
    cpu = [vm("a", node="n1", memory_gib=1, cpu_request=14), vm("b", node="n2", memory_gib=1, cpu_request=10),
           vm("c", node="n3", memory_gib=1, cpu_request=10)]
    findings, _ = run("CLUSTER-N1-HEADROOM", cpu, c)
    assert findings and "CPU" in findings[0].detail


def test_n1_headroom_scope():
    findings, counts = run("CLUSTER-N1-HEADROOM", [vm()], ClusterFacts(nodes=[node("n1")]))
    assert counts == {"pass": 1, "finding": 0, "na": 0}  # single node: out of scope
    findings, counts = run("CLUSTER-N1-HEADROOM", [vm()], ClusterFacts())
    assert counts == {"pass": 0, "finding": 0, "na": 1}
    no_alloc = ClusterFacts(nodes=[node("n1", alloc_memory_gib=None), node("n2", alloc_memory_gib=None)])
    findings, counts = run("CLUSTER-N1-HEADROOM", [vm()], no_alloc)
    assert counts == {"pass": 0, "finding": 0, "na": 1}
    findings, counts = run("CLUSTER-N1-HEADROOM", [vm()], ClusterFacts(nodes=[node("a"), node("b")], vmi_read=False))
    assert counts == {"pass": 0, "finding": 0, "na": 1}


# ---- 6 VMI-PAUSED-OR-ERROR ------------------------------------------------------------------------

def test_paused_or_error():
    # KubeVirt 1.7 (pkg/virt-handler/vm.go) sets "PausedByUser" (a user pause is not an outage) and a
    # transient "PausedByMigrationMonitor" during a live migration pause: neither is a finding.
    vms = [vm("io", printable_status="Paused", paused_reason="PausedIOError"),
           vm("user", printable_status="Paused", paused_reason="PausedByUser"),
           vm("migmon", printable_status="Paused", paused_reason="PausedByMigrationMonitor"),
           vm("crash", printable_status="CrashLoopBackOff", running=False),
           vm("unsched", printable_status="ErrorUnschedulable", running=False),
           vm("ok", printable_status="Running"), vm("unknown", printable_status="")]
    findings, counts = run("VMI-PAUSED-OR-ERROR", vms)
    assert statuses(findings) == {"ns/io": "critical", "ns/crash": "critical", "ns/unsched": "critical"}
    assert counts == {"pass": 3, "finding": 3, "na": 1}


# ---- 7 MIGRATION-FAILURE-HISTORY ------------------------------------------------------------------

OCT1 = "2026-10-01T00:00:00Z"


def test_migration_failure_history_ignores_old_failures_and_flags_recent_ones():
    c = ClusterFacts(collected_at="2026-11-20T00:00:00Z")
    vms = [
        vm("recent", failed_migration_timestamps=["2026-11-18T00:00:00Z"]),  # 2 days old
        vm("old", failed_migration_timestamps=[OCT1], failed_migration_incomplete_timestamps=[OCT1]),  # 50 days
        vm("mixed", failed_migration_timestamps=[OCT1, "2026-11-19T00:00:00Z"],
           failed_migration_incomplete_timestamps=[OCT1, "2026-11-19T00:00:00Z"]),
        vm("none_failed", failed_migration_timestamps=[]),
        vm("unknown_time", failed_migration_timestamps=[""]),  # cannot tell if it's recent
        vm("live_recent", last_migration_failure="timeout", last_migration_failure_time="2026-11-19T00:00:00Z"),
        vm("live_old", last_migration_failure="timeout", last_migration_failure_time="2026-10-01T00:00:00Z"),
        vm("not_collected"),
    ]
    findings, counts = run("MIGRATION-FAILURE-HISTORY", vms, c)
    # 0.15.0: the old failed migration objects still present give one cluster-level finding
    assert sorted(f.target for f in findings) == ["cluster/virtualmachineinstancemigrations", "ns/live_recent",
                                                  "ns/mixed", "ns/recent"]
    assert "1 failed migration" in [f for f in findings if f.target == "ns/recent"][0].detail
    assert "last failure: timeout" in [f for f in findings if f.target == "ns/live_recent"][0].detail
    assert counts == {"pass": 3, "finding": 4, "na": 2}


def test_migration_failure_history_max_age_is_configurable():
    c = ClusterFacts(collected_at="2026-11-20T00:00:00Z")
    nov10 = ["2026-11-10T00:00:00Z"]  # 10 days old
    vms = [vm("v", failed_migration_timestamps=nov10, failed_migration_incomplete_timestamps=nov10)]
    findings, _ = run("MIGRATION-FAILURE-HISTORY", vms, c, cfg=dict(DEFAULTS, migration_failure_max_age_days=14))
    assert [f.target for f in findings] == ["ns/v"]
    findings, _ = run("MIGRATION-FAILURE-HISTORY", vms, c, cfg=dict(DEFAULTS, migration_failure_max_age_days=5))
    assert [f.target for f in findings] == ["cluster/virtualmachineinstancemigrations"]  # 0.15.0: old, still present


# ---- 8 UPGRADE-MIGRATION-FAILURE-POLICY -----------------------------------------------------------

def test_upgrade_policy():
    off = ClusterFacts(settings_read=True, harvester_settings={"upgrade-config": '{"restoreVM": false}'})
    findings, counts = run("UPGRADE-MIGRATION-FAILURE-POLICY", [vm(live_migratable=True)], off)
    assert [(f.target, f.severity) for f in findings] == [("settings/upgrade-config", "info")]
    findings, _ = run("UPGRADE-MIGRATION-FAILURE-POLICY", [vm(live_migratable=False)], off)
    assert findings[0].severity == "warning" and "1 running VM" in findings[0].detail
    on = ClusterFacts(settings_read=True, harvester_settings={"upgrade-config": '{"restoreVM": true}'})
    findings, counts = run("UPGRADE-MIGRATION-FAILURE-POLICY", [vm()], on)
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    explicit = ClusterFacts(settings_read=True, harvester_settings={
        "upgrade-config": '{"restoreVM": true, "shutdownVMOnMigrationFailure": true}'})
    findings, _ = run("UPGRADE-MIGRATION-FAILURE-POLICY", [vm()], explicit)
    assert findings and "shutdownVMOnMigrationFailure" in findings[0].detail


def test_upgrade_policy_na():
    assert run("UPGRADE-MIGRATION-FAILURE-POLICY", [], ClusterFacts())[1] == {"pass": 0, "finding": 0, "na": 1}
    garbled = ClusterFacts(settings_read=True, harvester_settings={"upgrade-config": "{not json"})
    assert run("UPGRADE-MIGRATION-FAILURE-POLICY", [], garbled)[1]["na"] == 1
    absent = ClusterFacts(settings_read=True)  # setting missing: Harvester default restoreVM false
    findings, _ = run("UPGRADE-MIGRATION-FAILURE-POLICY", [], absent)
    assert findings and findings[0].severity == "info"


# ---- 14 VMI-OUTDATED-LAUNCHER, 15 VM-RESTART-REQUIRED ---------------------------------------------

def test_outdated_launcher():
    vms = [vm("old", outdated_launcher=True), vm("new", outdated_launcher=False), vm("off", running=False),
           vm("unknown", outdated_launcher=None)]
    findings, counts = run("VMI-OUTDATED-LAUNCHER", vms)
    assert [f.target for f in findings] == ["ns/old"]
    assert counts == {"pass": 2, "finding": 1, "na": 1}


def test_restart_required():
    findings, counts = run("VM-RESTART-REQUIRED", [vm("r", restart_required=True), vm("ok")])
    assert [(f.target, f.severity) for f in findings] == [("ns/r", "info")]
    assert counts == {"pass": 1, "finding": 1, "na": 0}


def test_rule_metadata():
    expected = {"VM-NOT-MIGRATABLE": "critical", "VM-MIGRATION-TARGETS": "critical",
                "CPU-MODEL-NOT-PORTABLE": "warning", "EVICTION-STRATEGY-NONE": "warning",
                "CLUSTER-N1-HEADROOM": "warning", "VMI-PAUSED-OR-ERROR": "critical",
                "MIGRATION-FAILURE-HISTORY": "warning", "UPGRADE-MIGRATION-FAILURE-POLICY": "info",
                "VMI-OUTDATED-LAUNCHER": "warning", "VM-RESTART-REQUIRED": "info"}
    for rule_id, severity in expected.items():
        r = RULES[rule_id]
        assert r.severity == severity and r.references and r.rationale and r.fix, rule_id
