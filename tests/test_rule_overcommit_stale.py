"""VM-OVERCOMMIT-STALE (0.10.0): requests computed by the Harvester webhook from an older
overcommit-config. Semantics of pkg/webhook/resources/virtualmachine/mutator.go (v1.8.2 to v1.9.1)."""
import pytest

from harvester_reports.config import DEFAULTS
from harvester_reports.model import (ClusterFacts, VMRecord, build_model, parse_cpu_milli, parse_quantity_bytes)
from harvester_reports.rules.base import all_rules
from harvester_reports.snapshot import Snapshot

RULES = {r.id: r for r in all_rules()}
RULE = "VM-OVERCOMMIT-STALE"
GI, MI = 1024 ** 3, 1024 ** 2
SETTING = {"cpu": 1600, "memory": 150, "storage": 200}


def run(vms, overcommit=None):
    cluster = ClusterFacts(overcommit=dict(SETTING) if overcommit is None else overcommit)
    return RULES[RULE].check_fleet(vms, cluster, DEFAULTS)


def vm(name="v", cpu_lim=2000, cpu_req=125, mem_lim=4 * GI, mem_req=2730 * MI, **kw):
    return VMRecord(namespace="ns", name=name, cpu_limit_milli=cpu_lim, cpu_request_milli=cpu_req,
                    memory_limit_bytes=mem_lim, memory_request_bytes=mem_req, **kw)


def test_quantity_parsers_are_exact():
    assert parse_quantity_bytes("4Gi") == 4 * GI
    assert parse_quantity_bytes("2730Mi") == 2730 * MI
    assert parse_quantity_bytes("1G") == 10 ** 9 and parse_quantity_bytes("1e3") == 1000
    assert parse_quantity_bytes("1E") == 10 ** 18 and parse_quantity_bytes("100k") == 100000
    assert parse_quantity_bytes("1500m") == 2  # rounded up like resource.Quantity.Value()
    assert parse_quantity_bytes(8589934592) == 8 * GI
    assert parse_quantity_bytes("bad") is None and parse_quantity_bytes(None) is None
    assert parse_cpu_milli("2") == 2000 and parse_cpu_milli("125m") == 125 and parse_cpu_milli("0.5") == 500
    assert parse_cpu_milli(4) == 4000 and parse_cpu_milli("x") is None


def test_webhook_values_pass():
    # 4Gi at 150 % -> 2730Mi (floored to a MiB); cpu 2 at 1600 % -> 125m
    findings, counts = run([vm()])
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}


def test_requests_from_an_older_setting_are_a_finding():
    # memory request = limit: computed at 100 %, the setting is now 150 %
    (f,), counts = run([vm(mem_req=4 * GI)])
    assert counts == {"pass": 0, "finding": 1, "na": 0}
    assert f.severity == "info" and f.target == "ns/v"
    assert "memory" in f.detail and "100 %" in f.detail and "150 %" in f.detail and "4Gi" in f.detail
    assert "cpu" not in f.detail


def test_lower_setting_than_the_vm_was_built_with():
    # built at memory 200 % (2Gi of 4Gi), the setting is now 150 %: the VM reserves less than intended
    (f,), _ = run([vm(mem_req=2 * GI)])
    assert "200 %" in f.detail and "2Gi" in f.detail and "less" in f.detail


def test_cpu_difference_and_tolerance():
    (f,), _ = run([vm(cpu_req=200)])  # 2 cpu at 1000 %
    assert "cpu" in f.detail and "1000 %" in f.detail and "1600 %" in f.detail
    _, counts = run([vm(cpu_req=126, mem_req=2730 * MI + MI)])  # within 1 millicore and 1 MiB
    assert counts == {"pass": 1, "finding": 0, "na": 0}


def test_dedicated_cpu_requests_equal_limits_pass():
    _, counts = run([vm(cpu_req=2000, mem_req=4 * GI, dedicated_cpu=True)])
    assert counts == {"pass": 1, "finding": 0, "na": 0}
    (f,), _ = run([vm(dedicated_cpu=True)])
    assert "dedicated CPU" in f.detail


def test_host_devices_memory_request_is_the_guest_memory():
    guest = 4 * GI - 100 * MI
    _, counts = run([vm(mem_req=guest, memory_guest_bytes=guest, host_devices=["usb-reader"])])
    assert counts == {"pass": 1, "finding": 0, "na": 0}
    (f,), _ = run([vm(mem_req=2730 * MI, memory_guest_bytes=guest, host_devices=["gpu0"])])
    assert "host devices" in f.detail


def test_not_evaluable():
    findings, counts = run([vm(cpu_lim=None, mem_lim=None, cpu_req=None, mem_req=None)])
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}
    findings, counts = run([vm(mem_req=4 * GI)], overcommit={})
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}


def test_fleet_rollup_counts_vms_per_implied_ratio():
    findings, counts = run([vm("a", mem_req=4 * GI), vm("b", mem_req=4 * GI), vm("c", cpu_req=200), vm("d")])
    assert counts == {"pass": 1, "finding": 3, "na": 0}
    fleet = [f for f in findings if f.target == "fleet"]
    assert len(fleet) == 1
    assert "memory 100 %: 2 VMs" in fleet[0].detail and "cpu 1000 %: 1 VM" in fleet[0].detail
    assert len([f for f in findings if f.target != "fleet"]) == 3


def test_single_stale_vm_has_no_rollup():
    findings, _ = run([vm("a", mem_req=4 * GI), vm("b")])
    assert [f.target for f in findings] == ["ns/a"]


def _snap(domain, annotations=None):
    obj = {"metadata": {"namespace": "ns", "name": "app", "annotations": annotations or {}},
           "spec": {"template": {"spec": {"domain": domain}}}}
    snap = Snapshot(source="test")
    snap.add("VirtualMachine", [obj])
    return snap


def test_model_keeps_the_raw_quantities_and_host_devices():
    domain = {"cpu": {"cores": 2}, "memory": {"guest": "3996Mi"},
              "resources": {"limits": {"cpu": "2", "memory": "4Gi"}, "requests": {"cpu": "125m", "memory": "2730Mi"}},
              "devices": {"hostDevices": [{"name": "hd0", "deviceName": "vendor.com/usb"}],
                          "gpus": [{"name": "g0", "deviceName": "nvidia.com/a30"}]}}
    (r,), _ = build_model(_snap(domain), DEFAULTS)
    assert (r.cpu_limit_milli, r.cpu_request_milli) == (2000, 125)
    assert (r.memory_limit_bytes, r.memory_request_bytes, r.memory_guest_bytes) == (4 * GI, 2730 * MI, 3996 * MI)
    assert r.host_devices == ["vendor.com/usb", "nvidia.com/a30"]
    (r,), _ = build_model(_snap({}), DEFAULTS)
    assert r.cpu_limit_milli is None and r.memory_request_bytes is None and r.host_devices == []


@pytest.mark.parametrize("ratio,expected_mi", [(100, 4096), (150, 2730), (200, 2048)])
def test_expected_memory_at_100_150_200(ratio, expected_mi):
    _, counts = run([vm(mem_req=expected_mi * MI)], overcommit={"cpu": 1600, "memory": ratio})
    assert counts == {"pass": 1, "finding": 0, "na": 0}


# ---- fix round: realistic VM objects through build_model ----------------------------------------

OVERCOMMIT_DEFAULT = '{"cpu":1600,"memory":150,"storage":200}'


def _audit(domain, annotations=None, setting_value="", setting_default=OVERCOMMIT_DEFAULT):
    snap = _snap(domain, annotations)
    snap.add("Setting", [{"metadata": {"name": "overcommit-config"}, "value": setting_value,
                          "default": setting_default}])
    vms, facts = build_model(snap, DEFAULTS)
    return RULES[RULE].check_fleet(vms, facts, DEFAULTS), vms[0]


def _domain(limit_mem, req_mem, guest=None, cpu=("2", "125m"), host_devices=False):
    d = {"cpu": {"cores": 2}, "resources": {"limits": {"cpu": cpu[0], "memory": limit_mem},
                                            "requests": {"cpu": cpu[1], "memory": req_mem}}}
    if guest:
        d["memory"] = {"guest": guest}
    if host_devices:
        d["devices"] = {"hostDevices": [{"name": "hd0", "deviceName": "vendor.com/usb"}]}
    return d


def test_decimal_si_limit_and_the_empty_setting_value_falls_back_to_its_default():
    # 8G = 8e9 bytes: 8e9 x 100 / 150 = 5333333333, floored to a MiB = 5086Mi
    (findings, counts), _ = _audit(_domain("8G", "5086Mi", guest="7529Mi"))
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    (findings, _), _ = _audit(_domain("8G", "8G", guest="7529Mi"))
    (f,) = findings
    assert "requests match an overcommit ratio of 100 %" in f.detail and "computed at" not in f.detail
    assert "the cluster setting is now 150 %" in f.detail and "5086Mi" in f.detail


def test_reserved_memory_annotation_with_host_devices():
    # the webhook patches guest = limit - reservedMemory, and the memory request = that guest memory
    (findings, counts), _ = _audit(_domain("4Gi", "3840Mi", guest="3840Mi", host_devices=True),
                                   annotations={"harvesterhci.io/reservedMemory": "256Mi"})
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}


def test_hotplug_with_host_devices_is_not_evaluable():
    # with CPU and memory hotplug the webhook keeps memory.guest and requests guest - reserved, where
    # reserved depends on the reservedMemory annotation and on additional-guest-memory-overhead-ratio at
    # the time of the last update: not derivable from the current objects
    hotplug = {"harvesterhci.io/enableCPUAndMemoryHotplug": "true"}
    (findings, counts), vm = _audit(_domain("16Gi", "3996Mi", guest="4Gi", host_devices=True), annotations=hotplug)
    assert vm.memory_hotplug is True
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}
    # hotplug alone does not change the overcommit arithmetic
    (findings, counts), _ = _audit(_domain("4Gi", "2730Mi", guest="4Gi"), annotations=hotplug)
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    (_, _), vm = _audit(_domain("4Gi", "2730Mi"), annotations={"harvesterhci.io/enableCPUAndMemoryHotplug": "TRUE"})
    assert vm.memory_hotplug is True


def test_an_absurd_quantity_keeps_the_vm():
    (findings, counts), vm = _audit(_domain("1e999999999", "2730Mi", cpu=("2", "1e999999999")))
    assert vm.memory_limit_bytes is None and vm.cpu_request_milli is None
    assert parse_quantity_bytes("1e999999999") is None and parse_cpu_milli("9e999999999") is None


def test_a_resource_that_cannot_be_compared_makes_the_vm_not_evaluable():
    # no cpu ratio in the setting: the cpu limit cannot be judged, so no pass on memory alone
    findings, counts = run([vm()], overcommit={"memory": 150})
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}
    # ... but a memory finding still wins
    (f,), counts = run([vm(mem_req=4 * GI)], overcommit={"memory": 150})
    assert counts == {"pass": 0, "finding": 1, "na": 0}
    # a limit without a request, and host devices without guest memory, are not comparable either
    assert run([vm(cpu_req=None)])[1] == {"pass": 0, "finding": 0, "na": 1}
    assert run([vm(mem_req=4 * GI - 100 * MI, host_devices=["gpu0"])])[1] == {"pass": 0, "finding": 0, "na": 1}


def test_fix_text_says_stop_and_start_not_migrate():
    fix = RULES[RULE].fix
    assert "stop and start the VM from Harvester" in fix and "live migration keeps the old requests" in fix


def test_fix_text_gives_restart_the_soft_reboot_trap_and_the_stopgap():
    """0.12.0, confirmed in a lab (Harvester 1.8.2, KubeVirt 1.7.4)."""
    fix = RULES[RULE].fix
    assert "Restart" in fix and "recreates the VMI" in fix
    assert "Soft Reboot" in fix and "reboot inside the guest" in fix
    assert "in-place resize" in fix and "next migration reverts it" in fix
