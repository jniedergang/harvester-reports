"""Shared report fixtures: a hostile result (every string an attacker could control) and a
synthetic multi-cluster result for the browser tests."""
import os

import pytest

from harvester_reports import AuditResult, ClusterAudit, audit, merge
from harvester_reports.errors import make_error
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord
from harvester_reports.rules.base import Finding

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
EVIL = "<img src=x onerror=alert(1)>"
QUOTES = "\"';"
H = EVIL + QUOTES


def hostile_result():
    rule_id = "R" + H
    facts = ClusterFacts(
        nodes=[{"name": "node" + H, "cpu": 8.0, "memory_gib": 32.0, "alloc_cpu": 8.0, "alloc_memory_gib": 30.0,
                "labels": {"topology.kubernetes.io/zone": H, "host-model-cpu.node.kubevirt.io/" + H: "true"},
                "ready": True, "unschedulable": False, "maintenance": H, "kernel": H, "os_image": H}],
        nads=[{"namespace": H, "name": H, "type": H, "disable_container_interface": None, "mtu": 1500,
               "cluster_network": H}],
        vlanconfigs=[{"name": H, "cluster_network": H, "mtu": 9000}], cluster_networks=[H],
        harvester_settings={"ntp-servers": H}, longhorn_settings={"replica-auto-balance": H},
        migration_bandwidth=H, migration_network=H, default_cpu_model=H, default_eviction_strategy=H,
        overcommit={"cpu": 1600, H: 1}, version=H, collected=["Node", "VirtualMachine", H], collected_at=H,
        vmdp_latest={"SUSE Block Driver": H},
        errors=[make_error("read_failed", "Setting: Error from server (Forbidden): " + H, kind="Setting"),
                make_error("read_failed", "LonghornVolume: boom " + H, kind="LonghornVolume"),
                make_error("exec_forbidden", "guest drivers: forbidden %s (no further attempt in namespace %s)" % (H, H),
                           kind="VirtualMachineInstance", target=H + "/" + H),
                make_error("guest_drivers_failed", "guest drivers: " + H, kind="VirtualMachineInstance",
                           target=H + "/vm")])
    vm = VMRecord(namespace=H, name=H, os_family="windows", os_name=H, running=True, node=H, cpu_model=H,
                  nics=[{"name": H, "model": H, "network": H, "mac": "52:54:00:00:00:01"}],
                  disks=[{"name": H, "kind": "disk", "bus": H, "storage_class": H}],
                  drivers=[{"name": H, "version": H, "date": H, "source": H}], machine_type=H, qos_class=H,
                  firmware=H, timers={H: {}}, hyperv={H}, printable_status=H, agent_connected=True)
    vm2 = VMRecord(namespace=H, name="vm", drivers_reason=H, agent_connected=False, running=True, os_family="windows")
    facts.hosts = [HostRecord(
        name="node" + H, roles=[H], cpu_model=H, kernel=H, os_image=H, clocksource=H, thp=H, iscsi_initiator=H,
        iscsi_sessions={H: 2}, nics=[{"name": H + "-br", "mtu": 1500}], bonds=[{"name": H, "active": 1, "slaves": 2}],
        oem_files=[{"name": H, "categories": [H]}], multipath_read=True,
        multipath={"defaults": {H: H}, "devices": [{"vendor": H, "product": H, "no_path_retry": H}]},
        disks=[{"model": H, "count": 1, "names": [H], "scheduler": H, "smart": H, "size": H}],
        kernel_events={H: {"count": 1, "first": H, "last": H}}, kernel_log_window=[H, H], kubelet_reserved={H: H},
        storage_events={"kinds": {H: {"count": 1, "first": H, "last": H, "days": {H: 1}}}, "window": [H, H]},
        link_flaps={H: {"downs": 1, "first": H, "last": H}}, nic_firmware={H: {H: 1}},
        filesystems=[{"mount": H, "device": H, "type": H, "size": H, "use_pct": 99, "inode_pct": 1}],
        smart_disks=[{"device": H, "model": H, "serial": H, "health": H, "wear_pct": 1}], smart_unreadable=1,
        stuck_processes={"d": 1, "z": 1, "d_cmds": [H], "z_cmds": [H]},
        data_sources={"cpu_model": [H, H]}, sources={"api": {"status": H, "detail": H, "captured_at": H}})]
    rules = [{"id": rule_id, "severity": "critical", "title": H, "scope": H, "restart": False,
              "references": [H, "https://example.test/" + H], "rationale": H + " `" + H + "`", "fix": "`" + H + "`"}]
    findings = [Finding(rule_id, "critical", H + "/" + H, H), Finding(rule_id, "critical", "node" + H, H)]
    c = ClusterAudit(name=H, source=H, harvester_version=H, vms=[vm, vm2], cluster=facts, findings=findings,
                     counts={rule_id: {"pass": 0, "finding": 2, "na": 1}}, errors=list(facts.errors))
    return AuditResult(H, H, rules, [c])


def synthetic_result():
    """Two clusters from the fixture bundle, with guest drivers whose versions sort differently as
    text and as versions (2.6.1.9 < 2.6.1.51), for the sort tests."""
    nics = os.path.join(os.path.dirname(FIXTURE), "guest-nics.csv")
    result = merge([audit(bundle=FIXTURE, cluster_name="alpha", guest_nics_csv=nics),
                    audit(bundle=FIXTURE, cluster_name="beta", guest_nics_csv=nics)])
    versions = ["2.6.1.9", "2.6.1.51", "2.6.0.24", "2.6.1.10"]
    for c in result.clusters:
        for i, vm in enumerate(vm for vm in c.vms if vm.os_family == "windows"):
            vm.drivers = [{"name": "SUSE Network Driver for Windows", "version": versions[i % len(versions)],
                           "date": "2026-10-%02d" % (i + 1), "source": "agent"}]
            vm.drivers_reason = ""
        for vm in c.vms:
            if not vm.drivers:
                vm.drivers_reason = "not a Windows guest (guest-get-devices is Windows only)"
    result.clusters[1].errors.append(make_error("read_failed", "Setting: Error from server (Forbidden): no",
                                                kind="Setting"))
    return result


@pytest.fixture
def hostile():
    return hostile_result()


@pytest.fixture(scope="session")
def synthetic():
    return synthetic_result()
