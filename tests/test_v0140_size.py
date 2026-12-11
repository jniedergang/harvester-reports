"""0.14.0 lot S: report.json size on a large synthetic cluster. Every VM record field is read by a rule or
a view (measured on a large real bundle: the host-model CPU labels of the launcher node selector, then the
disks, dominate), so none is dropped from report.json, whose keys only ever grow; this test bounds the
bytes per VM so that a new field does not bloat the report unnoticed."""
import copy
import os

from harvester_reports import audit
from harvester_reports.report import render_json

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
VMS = 1000
# a host-model VM: KubeVirt puts one cpu-feature label per host CPU feature in the launcher node selector
SELECTOR = dict({"cpu-feature.node.kubevirt.io/feature-%02d" % i: "true" for i in range(36)},
                **{"kubevirt.io/schedulable": "true"})
BYTES_PER_VM = 12 * 1024  # indent=2: about 8 KiB per such VM in 0.14.0


def large_result():
    result = audit(bundle=FIXTURE, cluster_name="large")
    c = result.clusters[0]
    base = c.vms
    vms = []
    for i in range(VMS):
        vm = copy.deepcopy(base[i % len(base)])
        vm.name = "%s-%04d" % (vm.name, i)
        vm.launcher_node_selector = dict(SELECTOR)
        vm.disks = (vm.disks * 4)[:4]
        vms.append(vm)
    c.vms = vms
    c.findings = []
    return result


def test_report_json_stays_within_its_per_vm_budget():
    result = large_result()
    text = render_json(result)
    empty = copy.deepcopy(result)
    empty.clusters[0].vms = []
    per_vm = (len(text) - len(render_json(empty))) / VMS
    assert per_vm < BYTES_PER_VM, per_vm


def test_every_vm_field_written_is_a_record_field():
    import dataclasses
    import json
    from harvester_reports.model import VMRecord
    doc = json.loads(render_json(large_result()))
    names = {f.name for f in dataclasses.fields(VMRecord)}
    assert set(doc["clusters"][0]["vms"][0]) == names
