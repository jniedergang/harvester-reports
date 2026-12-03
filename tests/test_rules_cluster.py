"""0.4.0 network and cluster rules (research rules 18, 21, 22, 23)."""
from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import all_rules

RULES = {r.id: r for r in all_rules()}


def run(rule_id, vms, cluster=None):
    return RULES[rule_id].check_fleet(vms, cluster or ClusterFacts(), DEFAULTS)


def vm(name="v", **kw):
    base = dict(namespace="ns", name=name, os_family="linux", running=True, node="n1", vcpu=4, memory_gib=8)
    base.update(kw)
    return VMRecord(**base)


def node(name, labels=None, **kw):
    n = {"name": name, "cpu": 16, "memory_gib": 64, "labels": labels or {}, "ready": True, "unschedulable": False,
         "maintenance": "", "kernel": "6.4", "os_image": "Harvester v1.8.2"}
    n.update(kw)
    return n


def sev(findings):
    return {f.target: f.severity for f in findings}


# ---- 18 NET-MTU-CONSISTENCY -------------------------------------------------------------------

def test_mtu_differs_within_a_cluster_network_and_nad_mismatch():
    c = ClusterFacts(collected=["VlanConfig"],
                     vlanconfigs=[{"name": "a", "cluster_network": "vm", "mtu": 9000},
                                  {"name": "b", "cluster_network": "vm", "mtu": 1500},
                                  {"name": "c", "cluster_network": "st", "mtu": 9000}],
                     nads=[{"namespace": "ns", "name": "n1", "cluster_network": "st", "mtu": 1500},
                           {"namespace": "ns", "name": "n2", "cluster_network": "st", "mtu": 9000},
                           {"namespace": "ns", "name": "n3", "cluster_network": "st", "mtu": None}])
    findings, counts = run("NET-MTU-CONSISTENCY", [], c)
    assert sev(findings) == {"clusternetwork/vm": "warning", "ns/n1": "warning"}
    assert "1500" in findings[0].detail and "9000" in findings[0].detail
    assert counts == {"pass": 2, "finding": 2, "na": 0}  # 2 cluster networks + 2 NADs with an MTU


def test_mtu_na_and_pass():
    assert run("NET-MTU-CONSISTENCY", [], ClusterFacts())[1] == {"pass": 0, "finding": 0, "na": 1}
    assert run("NET-MTU-CONSISTENCY", [], ClusterFacts(collected=["VlanConfig"]))[1] == {"pass": 1, "finding": 0, "na": 0}


# ---- 21 RUNSTRATEGY-HA-GAP ---------------------------------------------------------------------

def test_run_strategy():
    vms = [vm("manual", run_strategy="Manual"), vm("once", run_strategy="Once"),
           vm("legacy", running_field=True), vm("rerun", run_strategy="RerunOnFailure"),
           vm("always", run_strategy="Always"), vm("halted", run_strategy="Halted", running=False),
           vm("unknown")]
    findings, counts = run("RUNSTRATEGY-HA-GAP", vms)
    assert sev(findings) == {"ns/manual": "info", "ns/once": "info", "ns/legacy": "info"}
    assert "deprecated" in [f for f in findings if f.target == "ns/legacy"][0].detail
    assert counts == {"pass": 3, "finding": 3, "na": 1}


# ---- 22 CLUSTER-RESILIENCE-SETTINGS -------------------------------------------------------------

def test_resilience_settings():
    bad = ClusterFacts(settings_read=True, harvester_settings={
        "vm-force-reset-policy": '{"enable":false,"period":15}',
        "auto-rotate-rke2-certs": '{"enable":false,"expiringInHours":240}',
        "ntp-servers": '{"ntpServers":[]}'})
    findings, counts = run("CLUSTER-RESILIENCE-SETTINGS", [], bad)
    assert sev(findings) == {"settings/vm-force-reset-policy": "warning", "settings/auto-rotate-rke2-certs": "info",
                             "settings/ntp-servers": "warning"}
    assert counts == {"pass": 0, "finding": 3, "na": 0}
    good = ClusterFacts(settings_read=True, harvester_settings={
        "vm-force-reset-policy": '{"enable":true,"period":15}',
        "auto-rotate-rke2-certs": '{"enable":true,"expiringInHours":240}',
        "ntp-servers": '{"ntpServers":["ntp.example.invalid"]}'})
    assert run("CLUSTER-RESILIENCE-SETTINGS", [], good) == ([], {"pass": 3, "finding": 0, "na": 0})


def test_resilience_settings_absent_and_unread():
    assert run("CLUSTER-RESILIENCE-SETTINGS", [], ClusterFacts())[1] == {"pass": 0, "finding": 0, "na": 3}
    findings, counts = run("CLUSTER-RESILIENCE-SETTINGS", [], ClusterFacts(settings_read=True))
    # absent settings take Harvester's defaults: force reset enabled, certificate rotation off, no NTP
    assert sev(findings) == {"settings/auto-rotate-rke2-certs": "info", "settings/ntp-servers": "warning"}
    garbled = ClusterFacts(settings_read=True, harvester_settings={"ntp-servers": "{oops"})
    assert run("CLUSTER-RESILIENCE-SETTINGS", [], garbled)[1]["na"] == 1


def test_resilience_settings_documents_assumed_defaults_in_the_detail():
    # the Setting kind was read, but the ntp-servers object itself was never found (as opposed to
    # found with an explicit empty value): the detail must say the default was assumed
    missing = ClusterFacts(settings_read=True, harvester_settings={"vm-force-reset-policy": '{"enable":false}'})
    findings, _ = run("CLUSTER-RESILIENCE-SETTINGS", [], missing)
    ntp = [f for f in findings if f.target == "settings/ntp-servers"][0]
    assert "default assumed" in ntp.detail
    reset = [f for f in findings if f.target == "settings/vm-force-reset-policy"][0]
    assert "default assumed" not in reset.detail  # this one has an explicit value: no assumption made
    explicit_empty = ClusterFacts(settings_read=True, harvester_settings={"ntp-servers": '{"ntpServers":[]}'})
    findings, _ = run("CLUSTER-RESILIENCE-SETTINGS", [], explicit_empty)
    ntp2 = [f for f in findings if f.target == "settings/ntp-servers"][0]
    assert "default assumed" not in ntp2.detail


# ---- 23 NODE-HYGIENE ----------------------------------------------------------------------------

def test_node_hygiene():
    nodes = [node("a", {"cpumanager": "true"}), node("b"),
             node("c", unschedulable=True, maintenance="completed"),
             node("d", {"node-labeller.kubevirt.io/obsolete-host-model": "Broadwell"}, kernel="6.12",
                  os_image="Harvester v1.7.0")]
    findings, counts = run("NODE-HYGIENE", [vm("pinned", dedicated_cpu=True)], ClusterFacts(nodes=nodes))
    got = sev(findings)
    # 0.8.0: kernel and OS image differences are reported per host by HOST-VERSION-SKEW
    assert got == {"c": "info", "d": "info", "nodes/cpumanager": "info"}
    assert "maintenance" in [f for f in findings if f.target == "c"][0].detail
    assert "obsolete" in [f for f in findings if f.target == "d"][0].detail
    assert counts == {"pass": 2, "finding": 2 + 1, "na": 0}  # 4 nodes + the CPU manager check


def test_node_hygiene_clean_and_na():
    nodes = [node("a", {"cpumanager": "true"}), node("b", {"cpumanager": "true"})]
    findings, counts = run("NODE-HYGIENE", [vm("pinned", dedicated_cpu=True)], ClusterFacts(nodes=nodes))
    assert findings == [] and counts == {"pass": 3, "finding": 0, "na": 0}
    assert run("NODE-HYGIENE", [], ClusterFacts())[1] == {"pass": 0, "finding": 0, "na": 1}


def test_rule_metadata():
    expected = {"NET-MTU-CONSISTENCY": "warning", "RUNSTRATEGY-HA-GAP": "info",
                "CLUSTER-RESILIENCE-SETTINGS": "info", "NODE-HYGIENE": "info"}
    for rule_id, severity in expected.items():
        assert RULES[rule_id].severity == severity and RULES[rule_id].references, rule_id
