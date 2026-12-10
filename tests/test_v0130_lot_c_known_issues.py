"""0.13.0 lot C entries of the built-in known issues table: a finding, a pass and a not evaluable case each."""
import pytest

from bundle_ext import obj
from harvester_reports.known_issues import check_entry, load_table
from harvester_reports.model import ClusterFacts
from harvester_reports.snapshot import slim_items

ENTRIES = {e["id"]: e for e in load_table().entries}


def facts(version="v1.7.1", settings=None, archs=("amd64",), **kinds):
    f = ClusterFacts(version=version, nodes=[{"name": "n%d" % i, "labels": {"kubernetes.io/arch": a}}
                                             for i, a in enumerate(archs)])
    if settings is not None:
        f.set_settings("harvester", settings)
    for kind, items in kinds.items():
        f.set_kind(kind, slim_items(kind, items))
    return f


def state(entry_id, f):
    findings, counts = check_entry(ENTRIES[entry_id], [], f)
    return next(k for k in ("finding", "pass", "na") if counts.get(k))


def claim(enabled=True):
    return {"metadata": {"name": "n0-000001000"}, "spec": {"nodeName": "n0", "userName": "admin"},
            "status": {"passthroughEnabled": enabled}}


def addon(name, enabled=True):
    a = obj("Addon")
    a["metadata"]["name"], a["spec"]["enabled"] = name, enabled
    return a


def upgrade(version):
    u = obj("HarvesterUpgrade")
    u["spec"]["version"] = version
    return u


VERSION_ONLY = [
    # (entry, affected version, fixed version)
    ("KI-CVE-2026-53359-JANUSCAPE", "v1.7.2", "v1.7.3"),
    ("KI-CVE-2026-53359-JANUSCAPE", "v1.8.1", "v1.8.2"),
    ("KI-CVE-2026-98432", "v1.8.2", "v1.8.3"),
    ("KI-CVE-2026-98432", "v1.9.0", "v1.9.1"),
    ("KI-CVE-2026-99999-PWNESCAPE", "v1.7.3", "v1.9.1"),
    ("KI-KUBECONFIG-ENDPOINT-REGRESSION", "v1.8.1", "v1.8.2"),
    ("KI-KUBECONFIG-ENDPOINT-REGRESSION", "v1.7.2", "v1.7.3"),
]


@pytest.mark.parametrize("entry_id,affected,fixed", VERSION_ONLY)
def test_version_only_entries(entry_id, affected, fixed):
    assert state(entry_id, facts(affected)) == "finding"
    assert state(entry_id, facts(fixed)) == "pass"
    assert state(entry_id, facts(None)) == "na"
    assert state(entry_id, facts("v1.8-head")) == "na"  # a development build is not comparable


def test_pci_passthrough_with_hotplug_on_1_7_0_and_1_7_1():
    eid = "KI-PCIDEVICE-HOTPLUG-LIBVIRT55"
    assert state(eid, facts("v1.7.1", PciDeviceClaim=[claim()])) == "finding"
    assert state(eid, facts("v1.7.1", PciDeviceClaim=[claim(enabled=False)])) == "pass"
    assert state(eid, facts("v1.7.2", PciDeviceClaim=[claim()])) == "pass"
    assert state(eid, facts("v1.7.0")) == "na"  # claims not read


def test_arm_cpu_pinning_before_1_7_1():
    eid = "KI-ARM-CPU-PINNING"
    assert state(eid, facts("v1.6.1", archs=("amd64", "arm64"))) == "finding"
    assert state(eid, facts("v1.6.1")) == "pass"
    assert state(eid, facts("v1.7.1", archs=("arm64",))) == "pass"
    assert state(eid, facts("v1.6.1", archs=("",))) == "na"


def test_vm_dhcp_controller_1_6():
    eid = "KI-VM-DHCP-CONTROLLER-1-6"
    assert state(eid, facts("v1.6.1", Addon=[addon("harvester-vm-dhcp-controller")])) == "finding"
    assert state(eid, facts("v1.6.1", Addon=[addon("harvester-vm-dhcp-controller", enabled=False)])) == "pass"
    assert state(eid, facts("v1.6.2", Addon=[addon("harvester-vm-dhcp-controller")])) == "pass"
    assert state(eid, facts("v1.6.0")) == "na"


def test_vcluster_addon_deprecated_from_1_9_1_only():
    eid = "KI-ADDON-VCLUSTER-DEPRECATED"
    assert state(eid, facts("v1.9.1", Addon=[addon("rancher-vcluster")])) == "finding"
    assert state(eid, facts("v1.9.0", Addon=[addon("rancher-vcluster")])) == "pass"  # no replacement yet
    assert state(eid, facts("v1.9.1", Addon=[addon("rancher-vcluster", enabled=False)])) == "pass"
    assert state(eid, facts("v1.9.1")) == "na"


@pytest.mark.parametrize("eid,current,target,fixed_target", [
    ("KI-NIC-RENAME-1-7-0", "v1.6.1", "v1.7.0", "v1.7.2"),
    ("KI-CPU-HT-TOPOLOGY-1-9-0", "v1.8.2", "v1.9.0", "v1.9.1"),
])
def test_upgrade_target_entries(eid, current, target, fixed_target):
    assert ENTRIES[eid]["upgrade_blocker"] is True
    assert state(eid, facts(current, HarvesterUpgrade=[upgrade(target)])) == "finding"
    assert state(eid, facts(current, HarvesterUpgrade=[upgrade(fixed_target)])) == "pass"
    assert state(eid, facts(target, HarvesterUpgrade=[upgrade(target)])) == "pass"  # already done
    assert state(eid, facts(current)) == "na"  # upgrades not read


def test_ntp_sync_status():
    eid = "KI-NTP-SYNC-STATUS"
    ntp = {"ntp-servers": '{"ntpServers":["0.pool.ntp.org"]}'}
    assert state(eid, facts("v1.4.2", settings=ntp)) == "finding"
    assert state(eid, facts("v1.5.0", settings=ntp)) == "finding"
    assert state(eid, facts("v1.5.1", settings=ntp)) == "pass"
    assert state(eid, facts("v1.4.2", settings={})) == "pass"
    assert state(eid, facts("v1.4.2")) == "na"


def test_lot_c_entries_have_refs_and_fix():
    for eid in ("KI-CVE-2026-53359-JANUSCAPE", "KI-CVE-2026-98432", "KI-CVE-2026-99999-PWNESCAPE",
                "KI-PCIDEVICE-HOTPLUG-LIBVIRT55", "KI-ARM-CPU-PINNING", "KI-VM-DHCP-CONTROLLER-1-6",
                "KI-ADDON-VCLUSTER-DEPRECATED", "KI-KUBECONFIG-ENDPOINT-REGRESSION", "KI-NIC-RENAME-1-7-0",
                "KI-CPU-HT-TOPOLOGY-1-9-0", "KI-NTP-SYNC-STATUS"):
        e = ENTRIES[eid]
        assert e["refs"] and all(r.startswith("https://github.com/") for r in e["refs"]) and e.get("fix")
