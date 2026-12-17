"""GUEST-VMWARE-TOOLS-LEFTOVER, GUEST-CLOUDBASE-INIT, GUEST-VMWARE-GHOST-DEVICES (0.15.0): software left in
Windows guests after a migration from VMware, from the guest software CSV."""
from harvester_reports.config import DEFAULTS
from harvester_reports.guest_software import GUEST_SOFTWARE_NO_ROW, GUEST_SOFTWARE_NOT_GIVEN
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import all_rules

RULES = {r.id: r for r in all_rules()}
TOOLS, CBI, GHOST = "GUEST-VMWARE-TOOLS-LEFTOVER", "GUEST-CLOUDBASE-INIT", "GUEST-VMWARE-GHOST-DEVICES"
NOCLOUD = "cloudbaseinit.metadata.services.nocloudservice.NoCloudConfigDriveService"
CONFIGDRIVE = "cloudbaseinit.metadata.services.configdrive.ConfigDriveService"
VMWARE = "cloudbaseinit.metadata.services.vmwareguestinfoservice.VMwareGuestInfoService"
OVF = "cloudbaseinit.metadata.services.ovfservice.OvfService"


def run(rule, vms):
    return RULES[rule].check_fleet(vms, ClusterFacts(), DEFAULTS)


def e(kind, name, version="", state="", detail=""):
    return {"kind": kind, "name": name, "version": version, "state": state, "detail": detail}


def vm(software=None, os_family="windows", cloud_init=None, reason=""):
    disks = [{"name": "rootdisk", "kind": "disk", "bus": "virtio", "source": "persistentVolumeClaim"}]
    if cloud_init:
        disks.append({"name": "cloudinitdisk", "kind": "disk", "bus": "virtio", "source": cloud_init})
    return VMRecord(namespace="ns", name="v", os_family=os_family, disks=disks, guest_software=software,
                    guest_software_reason=reason)


def cbi(services=None, state="set", program=True, service=True):
    out = []
    if program:
        out.append(e("program", "Cloudbase-Init 1.1.6", "1.1.6.0"))
    if service:
        out.append(e("service", "cloudbase-init", state="Stopped", detail="Automatic"))
    if state is not None:
        out.append(e("config", "metadata_services", state=state, detail=",".join(services or [])))
    return out


def test_rule_metadata():
    assert RULES[TOOLS].severity == "warning" and RULES[CBI].severity == "warning"
    assert RULES[GHOST].severity == "info"
    for rid in (TOOLS, CBI, GHOST):
        rule = RULES[rid]
        assert rule.restart is False and rule.references and "-SoftwareOutFile" in rule.rationale, rid
        assert rule.scope.startswith("Windows VMs"), rid


def test_not_evaluable_without_data_and_out_of_scope():
    vms = [vm(None, reason=GUEST_SOFTWARE_NOT_GIVEN), vm(None, reason=GUEST_SOFTWARE_NO_ROW),
           vm([], os_family="unknown")]
    for rid in (TOOLS, CBI, GHOST):
        findings, counts = run(rid, vms)
        assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 3}, rid
        _, counts = run(rid, [vm([e("program", "VMware Tools", "12")] + cbi([VMWARE])
                                 + [e("ghost_device", "vmxnet3 Ethernet Adapter", state="Net")], os_family="linux")])
        assert counts == {"pass": 1, "finding": 0, "na": 0}, rid


def test_na_detail_is_the_reason():
    from harvester_reports.rules import windows_rules
    assert windows_rules._guest_software_scope(vm(None, reason=GUEST_SOFTWARE_NO_ROW)) == ("na", GUEST_SOFTWARE_NO_ROW)
    assert windows_rules._guest_software_scope(vm(None)) == ("na", GUEST_SOFTWARE_NOT_GIVEN)


def test_nothing_found_passes():
    for rid in (TOOLS, CBI, GHOST):
        assert run(rid, [vm([])])[1] == {"pass": 1, "finding": 0, "na": 0}, rid


# ---- GUEST-VMWARE-TOOLS-LEFTOVER ------------------------------------------------------------------

def test_vmware_tools_program_and_service():
    (f,), _ = run(TOOLS, [vm([e("program", "VMware Tools", "12.1.5.20735119"),
                              e("service", "VMTools", state="Running", detail="Automatic")])])
    assert f.severity == "warning" and f.target == "ns/v"
    assert "VMware Tools 12.1.5.20735119" in f.detail and "service VMTools Running" in f.detail


def test_vmware_tools_service_alone_is_a_finding():
    (f,), _ = run(TOOLS, [vm([e("service", "VMTools", state="Stopped", detail="Disabled")])])
    assert "service VMTools Stopped" in f.detail


def test_other_programs_and_ghost_devices_do_not_count_as_tools():
    _, counts = run(TOOLS, [vm(cbi([NOCLOUD]) + [e("ghost_device", "VMware SVGA 3D", state="Display")])])
    assert counts == {"pass": 1, "finding": 0, "na": 0}


# ---- GUEST-CLOUDBASE-INIT -------------------------------------------------------------------------

def test_cloudbase_init_without_cloud_init_disk():
    (f,), _ = run(CBI, [vm(cbi([NOCLOUD]))])
    assert f.severity == "warning" and "no cloud-init disk" in f.detail and "Cloudbase-Init 1.1.6" in f.detail


def test_cloudbase_init_service_alone_counts_as_present():
    (f,), _ = run(CBI, [vm(cbi(program=False, state=None))])
    assert "no cloud-init disk" in f.detail


def test_vmware_or_ovf_metadata_service_is_a_finding_even_with_a_disk():
    for services in ([VMWARE], [NOCLOUD, OVF]):
        (f,), _ = run(CBI, [vm(cbi(services), cloud_init="cloudInitNoCloud")])
        assert "metadata_services names" in f.detail and services[-1].rsplit(".", 1)[1] in f.detail


def test_pass_with_a_matching_service_for_the_disk():
    vms = [vm(cbi([NOCLOUD]), cloud_init="cloudInitNoCloud"),
           vm(cbi([NOCLOUD, CONFIGDRIVE]), cloud_init="cloudInitNoCloud"),
           vm(cbi([CONFIGDRIVE]), cloud_init="cloudInitConfigDrive")]
    assert run(CBI, vms)[1] == {"pass": 3, "finding": 0, "na": 0}


def test_service_for_the_other_disk_kind_is_a_finding():
    (f,), _ = run(CBI, [vm(cbi([CONFIGDRIVE]), cloud_init="cloudInitNoCloud")])
    assert "no service for the cloudInitNoCloud disk" in f.detail and "NoCloudConfigDriveService" in f.detail
    (f,), _ = run(CBI, [vm(cbi([NOCLOUD]), cloud_init="cloudInitConfigDrive")])
    assert "no service for the cloudInitConfigDrive disk" in f.detail


def test_metadata_services_unknown_with_a_disk_is_not_evaluable():
    for software in (cbi(state=None), cbi(state="not set"), cbi(state="no file")):
        findings, counts = run(CBI, [vm(software, cloud_init="cloudInitNoCloud")])
        assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}


# ---- GUEST-VMWARE-GHOST-DEVICES -------------------------------------------------------------------

def test_ghost_devices_network_adapters_first():
    (f,), _ = run(GHOST, [vm([e("ghost_device", "VMware PVSCSI Controller", state="SCSIAdapter"),
                              e("ghost_device", "vmxnet3 Ethernet Adapter", state="Net"),
                              e("ghost_device", "VMware SVGA 3D", state="Display")])])
    assert f.severity == "info"
    assert f.detail.startswith("3 non-present VMware devices: vmxnet3 Ethernet Adapter (Net)")
    assert "network adapter" in f.detail


def test_long_ghost_device_list_is_cut():
    devices = [e("ghost_device", "dev%d" % i, state="System") for i in range(9)]
    (f,), _ = run(GHOST, [vm(devices)])
    assert f.detail.startswith("9 non-present VMware devices") and "and 4 more" in f.detail
    assert "network adapter" not in f.detail
