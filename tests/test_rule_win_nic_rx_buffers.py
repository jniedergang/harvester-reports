"""WIN-NIC-RX-BUFFERS (0.10.0): receive buffers of the virtio adapters of Windows guests."""
from harvester_reports.config import DEFAULTS
from harvester_reports.guest_network import GUEST_NICS_NOT_GIVEN, GUEST_NICS_NO_ROW
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import all_rules

RULES = {r.id: r for r in all_rules()}
RULE = "WIN-NIC-RX-BUFFERS"


def run(vms, cfg=None):
    return RULES[RULE].check_fleet(vms, ClusterFacts(), cfg or DEFAULTS)


def nic(value, top=4096, model="virtio", kw="NumRcb", name="Ethernet", default=256):
    return {"adapter": name, "mac": "", "model": model, "driver_name": "d", "driver_version": "1",
            "properties": {kw: {"display_name": "Receive Buffers", "value": value, "default": default, "min": 1,
                                "max": top}, "*RSS": {"display_name": "", "value": 1, "default": 1, "min": None,
                                                      "max": None}}}


def vm(name="v", nics=None, os_family="windows", multiqueue=False, drops=None, reason=""):
    r = VMRecord(namespace="ns", name=name, os_family=os_family, multiqueue=multiqueue, guest_nics=nics,
                 guest_nics_reason=reason)
    if drops is not None:
        r.metrics["rx_drops"] = drops
    return r


def one(v, cfg=None):
    findings, counts = run([v], cfg)
    return findings, counts


def test_finding_info_below_the_maximum():
    (f,), counts = one(vm(nics=[nic(256)]))
    assert counts == {"pass": 0, "finding": 1, "na": 0}
    assert f.severity == "info" and f.target == "ns/v"
    assert "Ethernet NumRcb 256 / 4096" in f.detail


def test_warning_on_a_single_queue_vm_with_drops_above_the_threshold():
    (f,), _ = one(vm(nics=[nic(256)], drops=50000.0))
    assert f.severity == "warning"
    assert "50000 packets dropped" in f.detail


def test_drops_below_the_threshold_stay_info():
    (f,), _ = one(vm(nics=[nic(256)], drops=10.0))
    assert f.severity == "info" and "10 packets dropped" in f.detail


def test_threshold_comes_from_the_config():
    cfg = dict(DEFAULTS, metrics_rx_drops_warn=5)
    (f,), _ = one(vm(nics=[nic(256)], drops=10.0), cfg)
    assert f.severity == "warning"


def test_multiqueue_never_escalates_and_says_to_compare_with_256():
    (f,), _ = one(vm(nics=[nic(1024)], multiqueue=True, drops=50000.0))
    assert f.severity == "info"
    assert "multi-queue is on: compare with 256 under load before raising" in f.detail


def test_pass_at_the_maximum_and_emulated_adapters_are_ignored():
    _, counts = run([vm("a", nics=[nic(4096)]),
                     vm("b", nics=[nic(4096), nic(256, top=2048, model="e1000", kw="*ReceiveBuffers")]),
                     vm("c", nics=[nic(80, top=2048, model="e1000", kw="*ReceiveBuffers")])])
    assert counts == {"pass": 3, "finding": 0, "na": 0}


def test_any_virtio_adapter_below_its_maximum_is_a_finding():
    (f,), _ = one(vm(nics=[nic(4096), nic(512, name="Ethernet 2", kw="*ReceiveBuffers", top=2048)]))
    assert "Ethernet 2 *ReceiveBuffers 512 / 2048" in f.detail and "Ethernet NumRcb" not in f.detail


def test_netkvm_keywords_are_read():
    (f,), _ = one(vm(nics=[nic(256, kw="Init.MaxRxBuffers", top=1024)]))
    assert "Init.MaxRxBuffers 256 / 1024" in f.detail


def test_not_evaluable_cases():
    vms = [vm("none", nics=None, reason=GUEST_NICS_NOT_GIVEN),
           vm("norow", nics=None, reason=GUEST_NICS_NO_ROW),
           vm("nokw", nics=[{"adapter": "Ethernet", "model": "virtio", "properties": {"*RSS": {"value": 1}}}]),
           vm("nomax", nics=[nic(256, top=None)]),
           vm("text", nics=[nic("auto", top=4096)]),
           vm("unknown-os", nics=[nic(256)], os_family="unknown")]
    findings, counts = run(vms)
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 6}


def test_na_detail_is_the_reason(monkeypatch):
    from harvester_reports.rules import windows_rules
    assert windows_rules._nic_rx_buffers_status(vm(nics=None, reason=GUEST_NICS_NO_ROW), DEFAULTS)[:2] == \
        ("na", GUEST_NICS_NO_ROW)
    assert windows_rules._nic_rx_buffers_status(vm(nics=None), DEFAULTS)[:2] == ("na", GUEST_NICS_NOT_GIVEN)


def test_linux_vms_pass():
    _, counts = run([vm(nics=[nic(256)], os_family="linux")])
    assert counts == {"pass": 1, "finding": 0, "na": 0}


def test_rule_texts():
    rule = RULES[RULE]
    assert rule.severity == "info" and rule.restart is False
    text = rule.rationale + " " + rule.fix
    for needle in ("Set-NetAdapterAdvancedProperty", "non-paged memory", "multi-queue", "256", "drops",
                   "1.5 hours"):
        assert needle in text, needle
    assert any("Set-NetAdapterAdvancedProperty" in r or "set-netadapteradvancedproperty" in r for r in rule.references)
    assert any("vmdp" in r.lower() for r in rule.references)
    assert "WIN-NIC-RX-BUFFERS" in RULES["MET-RX-DROPS"].fix


def test_virtio_adapter_without_data_next_to_an_emulated_one_is_na():
    # the collector could not read the virtio adapter's properties: only its empty-keyword row is there
    unread = {"adapter": "Ethernet", "mac": "", "model": "virtio", "driver_name": "d", "driver_version": "1",
              "properties": {}}
    findings, counts = run([vm(nics=[unread, nic(256, top=2048, model="e1000", kw="*ReceiveBuffers")])])
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}


def test_drops_exactly_at_the_threshold_stay_info():
    (f,), _ = one(vm(nics=[nic(256)], drops=float(DEFAULTS["metrics_rx_drops_warn"])))
    assert f.severity == "info"


def test_keyword_in_another_case_is_evaluated():
    (f,), _ = one(vm(nics=[nic(256, kw="numrcb")]))
    assert "numrcb 256 / 4096" in f.detail
