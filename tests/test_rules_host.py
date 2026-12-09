"""0.8.0 host rules: finding, pass and na for each rule (synthetic HostRecords)."""
from harvester_reports.config import merge_config
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord
from harvester_reports.rules.base import all_rules
from harvester_reports.rules.host_rules import HOST_RULES, VENDOR_PROFILES
from hostdata import PURE_MULTIPATH

RULES = {r.id: r for r in all_rules()}
CFG = merge_config({})
OK = {"api": {"status": "ok", "detail": "node object", "captured_at": ""},
      "bundle": {"status": "ok", "detail": "supportconfig", "captured_at": ""},
      "prometheus": {"status": "ok", "detail": "", "captured_at": ""}}
NO_BUNDLE = dict(OK, bundle={"status": "missing", "detail": "no support bundle given", "captured_at": ""})


def host(name, **kw):
    kw.setdefault("sources", OK)
    return HostRecord(name=name, **kw)


def run(rule_id, hosts, vms=(), config=None, **facts):
    facts.setdefault("hosts", hosts)
    findings, counts = RULES[rule_id].check_fleet(list(vms), ClusterFacts(**facts), config or CFG)
    return {f.target: (f.severity, f.detail) for f in findings}, counts


def vm(name, node, vcpu=4, mem=16.0, **kw):
    return VMRecord(namespace="ns", name=name, running=True, node=node, vcpu=vcpu, memory_gib=mem, **kw)


def test_every_host_rule_has_scope_host_references_and_a_unique_id():
    assert len(HOST_RULES) == 35 and len({r.id for r in HOST_RULES}) == 35
    for r in HOST_RULES:
        assert r.scope == "host" and r.references and r.rationale and r.fix, r.id
    for old in ("NODE-HYGIENE", "CLUSTER-N1-HEADROOM", "NET-MTU-CONSISTENCY", "NODE-OVERCOMMIT"):
        assert old in RULES  # existing ids are kept


def test_no_host_is_not_evaluable_for_every_host_rule():
    for r in HOST_RULES:
        assert r.check_fleet([], ClusterFacts(), CFG) == ([], {"pass": 0, "finding": 0, "na": 1}), r.id


def test_cpu_overcommit_uses_the_overcommit_setting_then_the_default():
    hosts = [host("a", threads=10, vcpu_running=200), host("b", threads=10, vcpu_running=50),
             host("c", threads=10, vcpu_running=10), host("d", threads=10, vcpu_running=None)]
    got, counts = run("HOST-CPU-OVERCOMMIT", hosts)
    assert got["a"][0] == "warning" and "above 16x" in got["a"][1]
    assert got["b"][0] == "info" and counts == {"pass": 1, "finding": 2, "na": 1}
    got, _ = run("HOST-CPU-OVERCOMMIT", hosts, overcommit={"cpu": 400})
    assert got["b"][0] == "warning" and "overcommit-config cpu 400" in got["b"][1]


def test_memory_overcommit_and_reserved_memory():
    hosts = [host("a", memory_gib=256, alloc_memory_gib=244, reserved_memory_gib=12, memory_running_gib=300),
             host("b", memory_gib=1024, alloc_memory_gib=1023.9, reserved_memory_gib=0.1, memory_running_gib=10,
                  kubelet_reserved={"system-reserved": "cpu=520m"}),
             host("c")]
    got, counts = run("HOST-MEM-OVERCOMMIT", hosts)
    assert list(got) == ["a"] and "300 GiB guest memory" in got["a"][1] and counts["na"] == 1
    got, counts = run("HOST-RESERVED-LOW", hosts)
    assert list(got) == ["b"] and "below 27.2 GiB" in got["b"][1] and "system-reserved=cpu=520m" in got["b"][1]
    assert counts == {"pass": 1, "finding": 1, "na": 1}


def test_numa_fit():
    hosts = [host("a", numa_nodes=2, numa_cpus=[16, 16], numa_memory_gib=128, threads=32, vms_running=3),
             host("b", numa_nodes=1, vms_running=1), host("c", sources=NO_BUNDLE)]
    vms = [vm("wide", "a", vcpu=24), vm("fat", "a", vcpu=4, mem=200), vm("small", "a"),
           vm("guestnuma", "a", vcpu=24, numa=True)]
    got, counts = run("HOST-NUMA-FIT", hosts, vms)
    assert "2 running VM(s) larger than one NUMA node (16 threads, 128 GiB)" in got["a"][1]
    assert "ns/wide (24 vCPU" in got["a"][1] and "guestnuma" not in got["a"][1]
    assert counts == {"pass": 1, "finding": 1, "na": 1}
    assert run("HOST-NUMA-FIT", [hosts[2]])[1]["na"] == 1


def test_iscsi_initiator_duplicates_are_critical():
    hosts = [host("a", iscsi_initiator="iqn.x:1"), host("b", iscsi_initiator="iqn.x:1"),
             host("c", iscsi_initiator="iqn.x:2"), host("d", iscsi_initiator=""), host("e", sources=NO_BUNDLE)]
    got, counts = run("HOST-ISCSI-INITIATOR-DUP", hosts)
    assert got == {"a": ("critical", "initiator name iqn.x:1 also used by b"),
                   "b": ("critical", "initiator name iqn.x:1 also used by a"),
                   "d": ("warning", "no InitiatorName in /etc/iscsi/initiatorname.iscsi: the host cannot log in "
                                    "to an iSCSI target and its uniqueness is not checkable")}
    assert counts == {"pass": 1, "finding": 3, "na": 1}


def test_iscsi_paths_per_target():
    t1, t2 = "iqn.2010-06.com.example:a", "iqn.2010-06.com.example:b"
    hosts = [host("a", iscsi_sessions={t1: 4, t2: 4}), host("b", iscsi_sessions={t1: 2, t2: 4}),
             host("c", iscsi_sessions={t1: 4}), host("d", iscsi_node_paths={t1: 1}), host("e")]
    got, counts = run("HOST-ISCSI-PATHS", hosts)
    assert "a:" not in str(got.get("a")) and set(got) == {"b", "c"}
    assert "%s: 2 (other nodes up to 4)" % t1 in got["b"][1]
    assert "%s: 0" % t2 in got["c"][1]
    assert counts == {"pass": 1, "finding": 2, "na": 2}
    assert run("HOST-ISCSI-PATHS", [host("x", iscsi_sessions={})])[1] == {"pass": 1, "finding": 0, "na": 0}


def test_iscsi_paths_does_not_compare_stale_node_records_as_sessions():
    # sessions unreadable in the supportconfig: iscsiadm -m node is named, not graded against the
    # minimum (it is only what was once configured, possibly a removed target).
    t1 = "iqn.2010-06.com.example:a"
    hosts = [host("configured", iscsi_node_paths={t1: 1}), host("none-configured", iscsi_node_paths={}),
             host("nothing", sources=NO_BUNDLE)]
    got, counts = run("HOST-ISCSI-PATHS", hosts)
    assert got == {}  # na everywhere, no finding from stale records
    assert counts == {"pass": 0, "finding": 0, "na": 3}


def _mp(text):
    from harvester_reports.sources.nodes import parse_multipath
    return parse_multipath(text)


def test_multipath_profile_against_vendor_values_and_between_hosts():
    good = _mp(PURE_MULTIPATH)
    queue = _mp(PURE_MULTIPATH.replace("no_path_retry               0", "no_path_retry queue"))
    hosts = [host("a", multipath_read=True, multipath=good), host("b", multipath_read=True, multipath=good),
             host("c", multipath_read=True, multipath=queue),
             host("d", multipath_read=True, multipath=None, iscsi_sessions={"iqn.2010-06.com.purestorage:fa1": 4}),
             host("e", multipath_read=True, multipath=None), host("f", sources=NO_BUNDLE)]
    got, counts = run("HOST-MULTIPATH-PROFILE", hosts)
    assert "no_path_retry queue (vendor: 0 or fail)" in got["c"][1] and "differs from 2 other" in got["c"][1]
    assert "no /etc/multipath.conf" in got["d"][1]
    assert "e" in got and "differs from 2 other" in got["e"][1]  # no file while most hosts have one
    assert counts == {"pass": 2, "finding": 3, "na": 1}
    assert VENDOR_PROFILES["pure"]["references"][0].startswith("https://support.everpuredata.com/")
    alone = run("HOST-MULTIPATH-PROFILE", [host("x", multipath_read=True, multipath=None)])
    assert alone[1] == {"pass": 1, "finding": 0, "na": 0}  # no SAN, no multipath: out of scope


def test_vendor_rules_missing_on_minority_and_stray_files():
    udev = {"name": "91-vendor-udev.yaml", "categories": ["udev"]}
    extra = {"name": "89-boot-multipath.yaml", "categories": ["multipath"]}
    plain = {"name": "90_custom.yaml", "categories": []}
    hosts = [host("a", oem_files=[udev, plain]), host("b", oem_files=[udev]), host("c", oem_files=[plain]),
             host("d", oem_files=[udev, extra]), host("e")]
    got, counts = run("HOST-VENDOR-RULES-MISSING", hosts)
    assert got["c"][1] == "missing 91-vendor-udev.yaml (udev), on 3 of 4 nodes"
    assert "only here" in got["d"][1] and "89-boot-multipath.yaml (multipath)" in got["d"][1]
    assert counts == {"pass": 2, "finding": 2, "na": 1}


def test_disk_errors_and_scheduler():
    ev = {"io_error": {"count": 151654, "first": "2026-11-01T00:00:00Z", "last": "2026-11-25T00:00:00Z"},
          "beyond_end": {"count": 12, "first": "2026-11-02T00:00:00Z", "last": "2026-11-03T00:00:00Z"}}
    disks = [{"model": "SSD", "rotational": False, "scheduler": "bfq", "count": 2, "names": ["sda", "sdb"],
              "smart": "FAILED"}]
    hosts = [host("a", kernel_events=ev, disks=disks, dm_schedulers={"kyber": 3}),
             host("b", kernel_events={}, disks=[], dm_schedulers={"none": 4}), host("c")]
    got, counts = run("HOST-DISK-ERRORS", hosts)
    assert "151 654 I/O error line(s) from 2026-11-01 to 2026-11-25" in got["a"][1]
    assert "SMART FAILED on sda, sdb (SSD)" in got["a"][1] and counts == {"pass": 1, "finding": 1, "na": 1}
    got, counts = run("HOST-DISK-SCHEDULER", hosts)
    assert got["a"] == ("info", "bfq on 2 SSD disk(s) (sda, sdb); kyber on 3 device-mapper device(s)")
    assert counts == {"pass": 1, "finding": 1, "na": 1}


def test_disk_errors_names_devices_and_excludes_longhorn_volumes():
    # A mix of a real array disk and a Longhorn-backed device (lsblk model VIRTUAL-DISK): the
    # Longhorn lines are excluded from the count and from severity, the array device is named.
    ev = {"io_error": {"count": 34, "first": "2026-12-01T00:00:00Z", "last": "2026-12-02T00:00:00Z",
                       "devices": {"sdc": 29, "sdd": 5}}}
    disks = [{"model": "FlashArray", "rotational": False, "scheduler": "none", "count": 1, "names": ["sdc"],
              "smart": "PASSED"},
             {"model": "VIRTUAL-DISK", "rotational": False, "scheduler": "none", "count": 1, "names": ["sdd"],
              "smart": ""}]
    hosts = [host("a", kernel_events=ev, disks=disks)]
    got, counts = run("HOST-DISK-ERRORS", hosts)
    assert "5 I/O error" not in got["a"][1]  # the Longhorn-only lines are gone
    assert "29 I/O error line(s) on sdc (29)" in got["a"][1]
    assert "sdd" not in got["a"][1]
    assert counts == {"pass": 0, "finding": 1, "na": 0}


def test_disk_errors_all_longhorn_is_no_finding():
    ev = {"io_error": {"count": 15, "first": "2026-12-01T00:00:00Z", "last": "2026-12-01T00:00:00Z",
                       "devices": {"sda": 15}}}
    disks = [{"model": "VIRTUAL-DISK", "rotational": False, "scheduler": "none", "count": 1, "names": ["sda"],
              "smart": ""}]
    got, counts = run("HOST-DISK-ERRORS", [host("a", kernel_events=ev, disks=disks)])
    assert got == {} and counts == {"pass": 1, "finding": 0, "na": 0}


def test_longhorn_disk_pressure_uses_the_longhorn_setting():
    disk = {"name": "d1", "path": "/var/lib/harvester/defaultdisk", "maximum_gib": 100, "available_gib": 20,
            "allow_scheduling": True, "schedulable": True}
    hosts = [host("a", longhorn_disks=[disk]), host("b", longhorn_disks=[]), host("c")]
    got, counts = run("LONGHORN-DISK-PRESSURE", hosts)
    assert "20% available" in got["a"][1] and "below 25% (default)" in got["a"][1]
    assert counts == {"pass": 1, "finding": 1, "na": 1}
    got, _ = run("LONGHORN-DISK-PRESSURE", hosts, longhorn_settings={"storage-minimal-available-percentage": "10"})
    assert got == {}


VLAN = [{"name": "vm-bond", "cluster_network": "vms", "mtu": 9000, "nics": ["eno1", "eno2"], "node_selector": {}}]


def test_mtu_between_hosts_and_against_the_vlan_config():
    def nics(br, mgmt):
        return [{"name": "vms-br", "mtu": br}, {"name": "mgmt-br", "mtu": mgmt}, {"name": "eno1", "mtu": 9000}]
    hosts = [host("a", nics=nics(9000, 1500)), host("b", nics=nics(9000, 1500)), host("c", nics=nics(1500, 1499)),
             host("d")]
    got, counts = run("HOST-MTU", hosts, vlanconfigs=VLAN)
    assert "vms-br MTU 1500, below the cluster network vms MTU 9000" in got["c"][1]
    assert "mgmt-br MTU 1499, 2 other node(s) 1500" in got["c"][1]
    assert counts == {"pass": 2, "finding": 1, "na": 1}


def test_link_bond_and_nic_errors():
    def nics(speed2, carrier2=1, errs=0.0):
        return [{"name": "eno1", "speed_mbps": 25000, "carrier": 1, "rx_errors": errs},
                {"name": "eno2", "speed_mbps": speed2, "carrier": carrier2, "rx_drops": 0.0}]
    hosts = [host("a", nics=nics(25000), bonds=[{"name": "vms-bo", "active": 2, "slaves": 2}]),
             host("b", nics=nics(25000), bonds=[]),
             host("c", nics=nics(10000, carrier2=0, errs=5.0), bonds=[{"name": "vms-bo", "active": 1, "slaves": 2}]),
             host("d")]
    got, counts = run("HOST-LINK", hosts, vlanconfigs=VLAN)
    assert "eno2 carrier down (uplink of vm-bond)" in got["c"][1]
    assert "different speeds" in got["c"][1] and "eno2 at 10000 Mb/s, 2 other node(s) 25000 Mb/s" in got["c"][1]
    assert counts == {"pass": 2, "finding": 1, "na": 1}
    got, counts = run("HOST-BOND-DEGRADED", hosts)
    assert got == {"c": ("warning", "vms-bo: 1 of 2 members active")} and counts["na"] == 1
    got, _ = run("HOST-NIC-ERRORS", hosts)
    assert got == {"c": ("warning", "eno1 5.0 errors/s")}


def test_cpu_mismatch_critical_for_a_missing_named_model():
    hosts = [host("a", kubevirt_host_model="Skylake-Server", kubevirt_cpu_models=["Skylake-Server"],
                  kubevirt_features=["avx512f", "vmx"], schedulable=True, kubevirt_schedulable=True),
             host("b", kubevirt_host_model="Skylake-Server", kubevirt_cpu_models=["Skylake-Server"],
                  kubevirt_features=["avx512f", "vmx"], schedulable=True, kubevirt_schedulable=True),
             host("c", kubevirt_host_model="Broadwell", kubevirt_cpu_models=["Broadwell"],
                  kubevirt_features=["vmx"], schedulable=True, kubevirt_schedulable=True),
             host("d", schedulable=True, kubevirt_schedulable=True)]
    vms = [vm("v1", "a", cpu_model="Skylake-Server"), vm("v2", "a", cpu_model="host-model")]
    got, counts = run("HOST-CPU-MISMATCH", hosts, vms)
    assert got["c"][0] == "critical" and "not offered here: Skylake-Server" in got["c"][1]
    assert "CPU Broadwell, 2 other node(s) Skylake-Server" in got["c"][1] and "avx512f" in got["c"][1]
    assert counts == {"pass": 2, "finding": 1, "na": 1}


def test_version_skew_per_host():
    hosts = [host("a", kernel="6.12", os_image="Harvester v1.8.2"), host("b", kernel="6.12", os_image="Harvester v1.8.2"),
             host("c", kernel="6.4", os_image="Harvester v1.7.0"), host("d")]
    got, counts = run("HOST-VERSION-SKEW", hosts)
    assert got == {"c": ("info", "kernel 6.4, 2 other node(s) 6.12; OS image Harvester v1.7.0, 2 other node(s) "
                                 "Harvester v1.8.2")}
    assert counts == {"pass": 2, "finding": 1, "na": 1}


def test_clocksource_power_thp_swap():
    unstable = {"clocksource_unstable": {"count": 1, "first": "2026-11-01T00:00:00Z", "last": "2026-11-01T00:00:00Z"}}
    hosts = [host("a", clocksource="tsc", governor="performance", cstates=["POLL", "C1"], thp="always",
                  hugepages_total=0, hugepages_free=0, swap_total_gib=0.0),
             host("b", clocksource="hpet", kernel_events=unstable, governor="powersave", cstates=["C1", "C6"],
                  thp="madvise", hugepages_total=1024, hugepages_free=1024, swap_total_gib=2.0),
             host("c", clocksource="hpet"), host("d", sources=NO_BUNDLE)]
    got, counts = run("HOST-CLOCKSOURCE", hosts)
    assert "unstable 1 time(s)" in got["b"][1] and got["c"][1] == "clocksource hpet"
    assert counts == {"pass": 1, "finding": 2, "na": 1}
    got, counts = run("HOST-POWER-PROFILE", hosts)
    assert got["b"][1] == "deep C-states enabled: C6" and counts["na"] == 2
    got, counts = run("HOST-THP-HUGEPAGES", hosts)
    assert got["b"][1] == "1024 huge pages (2.0 GiB) reserved and none in use; THP madvise" and counts["na"] == 2
    got, counts = run("HOST-SWAP", hosts)
    assert got == {"b": ("warning", "2.0 GiB of swap")} and counts == {"pass": 1, "finding": 1, "na": 2}


def test_clocksource_kvm_clock_is_info_on_a_hypervisor_host():
    hosts = [host("nested", clocksource="kvm-clock", cpu_flags=["fpu", "hypervisor", "vme"]),
             host("bare-metal", clocksource="kvm-clock", cpu_flags=["fpu", "vme"])]
    got, counts = run("HOST-CLOCKSOURCE", hosts)
    assert got["nested"] == ("info", "clocksource kvm-clock (nested or virtualized host)")
    assert got["bare-metal"] == ("warning", "clocksource kvm-clock")
    assert counts == {"pass": 0, "finding": 2, "na": 0}


def test_kernel_errors_escalate_on_uncorrected_mce():
    ev = {"oom_kill": {"count": 3, "first": "2026-11-07T15:02:37Z", "last": "2026-11-07T15:02:37Z"}}
    mce = dict(ev, mce_uncorrected={"count": 1, "first": "", "last": "2026-11-08T00:00:00Z"})
    hosts = [host("a", kernel_events={}, kernel_log_window=["2026-11-01T00:00:00Z", "2026-11-26T00:00:00Z"]),
             host("b", kernel_events=ev, kernel_log_window=["2026-11-01T00:00:00Z", "2026-11-26T00:00:00Z"]),
             host("c", kernel_events=mce), host("d")]
    got, counts = run("HOST-KERNEL-ERRORS", hosts)
    assert got["b"] == ("warning", "3 kernel OOM kill line(s), last 2026-11-07 (kernel log 2026-11-01 to 2026-11-26)")
    assert got["c"][0] == "critical" and counts == {"pass": 1, "finding": 2, "na": 1}


def test_ntp():
    hosts = [host("a", ntp_synchronized=True, ntp_offset_seconds=0.001), host("b", ntp_synchronized=False),
             host("c", ntp_offset_seconds=-0.5), host("d")]
    got, counts = run("HOST-NTP", hosts, settings_read=True, harvester_settings={"ntp-servers": '{"ntpServers":[]}'})
    assert got["b"][1].startswith("clock not synchronised; the ntp-servers setting is empty")
    assert "offset -0.500 s (above 0.1 s)" in got["c"][1]
    assert counts == {"pass": 1, "finding": 2, "na": 1}


def test_na_detail_names_the_missing_source():
    got = RULES["HOST-SWAP"].check_fleet([], ClusterFacts(hosts=[host("a", sources=NO_BUNDLE)]), CFG)
    assert got[1]["na"] == 1
    from harvester_reports.rules import host_rules
    assert "no support bundle given" in host_rules._missing(host("a", sources=NO_BUNDLE), "bundle", "swap")


def test_incomplete_kernel_log_never_passes():
    gap = "current kernel.log not read (above 512 MiB)"
    io = {"io_error": {"count": 500, "first": "2026-11-01T00:00:00Z", "last": "2026-11-02T00:00:00Z"}}
    hosts = [host("a", kernel_events={}, kernel_log_incomplete=gap, disks=[]),
             host("b", kernel_events=io, kernel_log_incomplete=gap, disks=[])]
    for rule in ("HOST-KERNEL-ERRORS", "HOST-DISK-ERRORS"):
        got, counts = run(rule, hosts[:1])
        assert counts == {"pass": 0, "finding": 0, "na": 1}, rule
    got, counts = run("HOST-DISK-ERRORS", hosts[1:])
    assert counts["finding"] == 1 and gap in got["b"][1]
    got, counts = run("HOST-CLOCKSOURCE", [host("c", clocksource="tsc", kernel_log_incomplete=gap)])
    assert counts["na"] == 1


def test_cpu_mismatch_ignores_witness_nodes_and_unknown_model_lists():
    sky = dict(kubevirt_host_model="Skylake-Server", kubevirt_cpu_models=["Skylake-Server"],
               kubevirt_features=["avx512f", "vmx"], schedulable=True, kubevirt_schedulable=True)
    hosts = [host("a", **sky), host("b", **sky),
             # witness node: no virt-handler, so no kubevirt.io/schedulable=true and no cpu-model labels
             host("w", cpu_model="Intel Atom", kubevirt_cpu_models=[], kubevirt_features=[], schedulable=True,
                  kubevirt_schedulable=False),
             # schedulable but its cpu-model labels are not there (yet): unknown, not "nothing offered"
             host("e", kubevirt_host_model="Skylake-Server", kubevirt_cpu_models=[], kubevirt_features=[],
                  schedulable=True, kubevirt_schedulable=True),
             host("u", cpu_model="Intel Atom", schedulable=True)]  # labels not read
    vms = [vm("v1", "a", cpu_model="Skylake-Server")]
    got, counts = run("HOST-CPU-MISMATCH", hosts, vms)
    assert got == {} and counts == {"pass": 3, "finding": 0, "na": 2}
    assert run("HOST-CPU-MISMATCH", hosts)[1] == {"pass": 4, "finding": 0, "na": 1}  # no named model in use


def test_hosts_outside_the_cluster_stay_out_of_comparisons():
    gone = dict(in_cluster=False, iscsi_initiator="iqn.x:1", kernel="6.4", multipath_read=True, multipath=None,
                oem_files=[], nics=[{"name": "eno1", "mtu": 1500}], kubevirt_host_model="Broadwell",
                kubevirt_cpu_models=["Broadwell"], schedulable=True, kubevirt_schedulable=True, swap_total_gib=1.0,
                iscsi_sessions={"iqn.t": 1})
    same = dict(iscsi_initiator="iqn.x:2", kernel="6.12", multipath_read=True, multipath=None,
                oem_files=[{"name": "91-udev.yaml", "categories": ["udev"]}], nics=[{"name": "eno1", "mtu": 9000}],
                kubevirt_host_model="Skylake-Server", kubevirt_cpu_models=["Skylake-Server"], schedulable=True,
                kubevirt_schedulable=True, iscsi_sessions={"iqn.t": 2})
    hosts = [host("a", **dict(same, iscsi_initiator="iqn.x:1")), host("b", **same), host("old", **gone)]
    for rule in ("HOST-ISCSI-INITIATOR-DUP", "HOST-VERSION-SKEW", "HOST-VENDOR-RULES-MISSING", "HOST-MTU",
                 "HOST-CPU-MISMATCH", "HOST-MULTIPATH-PROFILE", "HOST-ISCSI-PATHS", "HOST-LINK"):
        got, counts = run(rule, hosts)
        assert "old" not in got and "a" not in got, rule
        assert counts["na"] == 1, rule
    assert run("HOST-SWAP", hosts)[0]["old"][1] == "1.0 GiB of swap"  # per-host checks still run


def test_multipath_drop_ins_only_is_still_no_multipath_conf():
    dropin = dict(_mp(""), files=["/etc/multipath/conf.d/99-longhorn.conf"])
    got, _ = run("HOST-MULTIPATH-PROFILE", [host("a", multipath_read=True, multipath=dropin,
                                                 iscsi_sessions={"iqn.2010-06.com.purestorage:fa1": 4})])
    assert "no /etc/multipath.conf" in got["a"][1]
    got, counts = run("HOST-MULTIPATH-PROFILE", [host("b", multipath_read=True, multipath=dropin)])
    assert counts["pass"] == 1


def test_disk_errors_severity_and_what_was_not_checked():
    def io(n, beyond=0):
        ev = {"io_error": {"count": n, "first": "2026-11-01T00:00:00Z", "last": "2026-11-02T00:00:00Z"}}
        if beyond:
            ev["beyond_end"] = {"count": beyond, "first": "2026-11-01T00:00:00Z", "last": "2026-11-01T00:00:00Z"}
        return ev
    failing = [{"model": "SSD", "rotational": False, "scheduler": "none", "count": 1, "names": ["sda"],
                "smart": "FAILED"}]
    hosts = [host("few", kernel_events=io(5), disks=[]), host("many", kernel_events=io(100), disks=[]),
             host("beyond", kernel_events=io(5, beyond=1), disks=[]),
             host("smart", kernel_events=io(5), disks=failing),
             host("klog-only", kernel_events={}), host("disks-only", disks=failing),
             host("disks-ok", disks=[])]
    got, counts = run("HOST-DISK-ERRORS", hosts)
    assert got["few"][0] == "info" and got["many"][0] == "warning" and got["beyond"][0] == "warning"
    assert got["smart"][0] == "critical"
    assert got["disks-only"][0] == "critical" and "kernel log" in got["disks-only"][1] \
        and "I/O errors not checked" in got["disks-only"][1]
    assert counts == {"pass": 0, "finding": 5, "na": 2}
    cfg = dict(CFG, host_disk_io_error_lines_warn=3)
    findings, _ = RULES["HOST-DISK-ERRORS"].check_fleet([], ClusterFacts(hosts=hosts[:1]), cfg)
    assert findings[0].severity == "warning"
    na = {f: d for f, d in [(h.name, RULES["HOST-DISK-ERRORS"].check_fleet([], ClusterFacts(hosts=[h]), CFG))
                            for h in hosts[4:]]}
    assert na["klog-only"][1]["na"] == 1 and na["disks-ok"][1]["na"] == 1


def test_powersave_under_intel_pstate_is_not_flagged_alone():
    hosts = [host("pstate", governor="powersave", cpufreq_driver="intel_pstate", cstates=["POLL", "C1"]),
             host("unknown", governor="powersave", cstates=["POLL", "C1"]),
             host("acpi", governor="powersave", cpufreq_driver="acpi-cpufreq", cstates=["POLL", "C1"]),
             host("deep", governor="powersave", cpufreq_driver="intel_pstate", cstates=["C1", "C6"])]
    got, counts = run("HOST-POWER-PROFILE", hosts)
    assert set(got) == {"acpi", "deep"} and got["deep"][1] == "deep C-states enabled: C6"
    assert "powersave" in got["acpi"][1] and "acpi-cpufreq" in got["acpi"][1]


def test_reserved_memory_follows_the_tiered_formula_or_a_flat_override():
    from harvester_reports.rules.host_rules import GKE_RESERVED, reserved_need
    assert round(reserved_need(1024, CFG), 2) == 27.24 and round(reserved_need(256, CFG), 2) == 11.88
    assert round(reserved_need(16, CFG), 2) == 2.6 and reserved_need(2, CFG) == 1.0  # floor host_reserved_min_gib
    hosts = [host("a", memory_gib=256, alloc_memory_gib=248, reserved_memory_gib=8)]
    got, _ = run("HOST-RESERVED-LOW", hosts)
    assert "below 11.9 GiB" in got["a"][1] and "tiered" in got["a"][1]
    flat = dict(CFG, host_reserved_min_percent=3.0)
    findings, counts = RULES["HOST-RESERVED-LOW"].check_fleet([], ClusterFacts(hosts=hosts), flat)
    assert findings == [] and counts["pass"] == 1  # 3 % of 256 GiB = 7.7 GiB
    assert GKE_RESERVED in RULES["HOST-RESERVED-LOW"].references


def test_reserved_tiers_are_validated():
    import pytest
    from harvester_reports.errors import ConfigError
    assert merge_config({"host_reserved_tiers": [[8, 20], [8, 10]]})["host_reserved_tiers"] == [[8, 20], [8, 10]]
    for bad in ([[4]], [[4, "x"]], [[-1, 5]], [[4, 120]], "25%"):
        with pytest.raises(ConfigError, match="host_reserved_tiers"):
            merge_config({"host_reserved_tiers": bad})
