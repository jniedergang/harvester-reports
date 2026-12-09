"""0.11.0 host and cluster rules: load, CPU and disk snapshots, kernel taint, third-party modules,
OS image consistency and CPU mitigations (finding, pass and na for each, synthetic HostRecords)."""
from harvester_reports.model import ClusterFacts
from test_rules_host import CFG, NO_BUNDLE, RULES, host, run


def cpu(at="07:21:00", seconds=3, **all_):
    base = {"usr": 5.0, "sys": 5.0, "iowait": 0.0, "irq": 0.0, "soft": 0.5, "steal": 0.0, "guest": 20.0, "idle": 69.5}
    base.update(all_)
    return {"at": at, "seconds": seconds, "samples": 3, "cpus": 8, "all": base,
            "max_soft": {"cpu": "0", "pct": 1.0}, "max_irq": {"cpu": "0", "pct": 0.0}}


def test_load_per_thread_thresholds():
    hosts = [host("calm", threads=32, load_avg=[10.0, 12.0, 16.0], load_at="07:20:57"),
             host("busy", threads=32, load_avg=[40.0, 38.0, 36.0], load_at="07:20:57"),
             host("over", threads=32, load_avg=[60.0, 55.0, 50.0], load_at="07:20:57"),
             host("nothreads", load_avg=[1.0, 1.0, 1.0]), host("none", threads=32), host("nobundle", sources=NO_BUNDLE)]
    got, counts = run("HOST-LOAD-HIGH", hosts)
    assert got["busy"][0] == "info" and got["over"][0] == "warning" and "calm" not in got
    assert got["over"][1].startswith("load average 60, 55, 50 (1, 5, 15 min) at 07:20:57 on 32 threads: "
                                     "1.56 per thread over 15 minutes, above 1.5")
    assert "HOST-CPU-OVERCOMMIT" in got["over"][1] and "MET-VCPU-DELAY" in got["over"][1]
    assert counts == {"pass": 1, "finding": 2, "na": 3}
    got, _ = run("HOST-LOAD-HIGH", hosts[:2], config=dict(CFG, host_load_per_thread_info=1.2))
    assert not got


def test_cpu_snapshot_iowait_steal_and_interrupt_pinning():
    pinned = cpu()
    pinned["max_soft"] = {"cpu": "7", "pct": 99.67}
    hosts = [host("ok", cpu_snapshot=cpu()), host("io", cpu_snapshot=cpu(iowait=25.0)),
             host("steal", cpu_snapshot=cpu(steal=6.5)), host("pinned", cpu_snapshot=pinned), host("none")]
    got, counts = run("HOST-CPU-SNAPSHOT", hosts)
    assert set(got) == {"io", "steal", "pinned"} and all(v[0] == "info" for v in got.values())
    assert got["io"][1].startswith("iowait 25% (above 20%); snapshot of 3 s at 07:21:00")
    assert "steal 6.5% (above 5%)" in got["steal"][1] and "nested or virtualised" in got["steal"][1]
    assert "CPU 7 at 99.67% softirq" in got["pinned"][1]
    assert counts == {"pass": 1, "finding": 3, "na": 1}


def test_disk_io_snapshot_needs_util_and_await():
    def io(*devs):
        return {"reports": 4, "seconds": 3, "since_boot_only": False, "device_count": 10,
                "devices": [dict(zip(("device", "util", "await", "r_s", "w_s", "aqu_sz"), d)) for d in devs]}
    fs = [{"mount": "/usr/local", "device": "/dev/sda5", "type": "ext4", "size": "147G", "use_pct": 20},
          {"mount": "/var/lib/harvester/extra-disks/abc", "device": "/dev/nvme0n1", "type": "ext4", "size": "3T",
           "use_pct": 40}]
    longhorn = [{"name": "d1", "path": "/var/lib/harvester/extra-disks/abc"}]
    hosts = [host("slow", disk_io_snapshot=io(("nvme0n1", 97.0, 35.0, 10, 900, 30), ("sda", 95, 25, 1, 50, 2)),
                  filesystems=fs, longhorn_disks=longhorn),
             host("busyfast", disk_io_snapshot=io(("sdb", 99.0, 0.8, 10, 2000, 1))),
             host("boot", disk_io_snapshot=dict(io(("sdb", 99.0, 80, 1, 1, 1)), since_boot_only=True, reports=1)),
             host("none")]
    got, counts = run("HOST-DISK-IO-SNAPSHOT", hosts)
    assert list(got) == ["slow"] and got["slow"][0] == "info"
    assert got["slow"][1].startswith("nvme0n1 (Longhorn disk) 97% util, await 35 ms, queue 30; sda (OS disk) 95% util")
    assert "snapshot of 3 s" in got["slow"][1]
    assert counts == {"pass": 1, "finding": 1, "na": 2}  # a single report holds only the averages since boot


def test_kernel_taint_grades_by_letter():
    hosts = [host("clean", kernel_tainted=0, kernel_taint_flags=[]),
             host("oops", kernel_tainted=(1 << 7) | (1 << 12), kernel_taint_flags=["D", "O"]),
             host("vendor", kernel_tainted=(1 << 12) | (1 << 13) | 1, kernel_taint_flags=["P", "O", "E"]),
             host("patched", kernel_tainted=1 << 15, kernel_taint_flags=["K"]),
             host("odd", kernel_tainted=1 << 25, kernel_taint_flags=["bit 25"]), host("none"),
             host("nosupport", kernel_tainted=1 << 31, kernel_taint_flags=["n"])]
    got, counts = run("HOST-KERNEL-TAINTED", hosts)
    assert got["nosupport"] == ("info", "tainted 2147483648: n (unsupported module loaded (SUSE kernels)); modules: "
                                        "see HOST-MODULES-THIRD-PARTY")
    assert got["oops"][0] == "warning" and got["vendor"][0] == got["patched"][0] == got["odd"][0] == "info"
    assert got["oops"][1].startswith("tainted 4224: D (kernel died recently (oops or BUG)), O (")
    assert "HOST-MODULES-THIRD-PARTY" in got["vendor"][1] and "bit 25" in got["odd"][1]
    assert counts == {"pass": 1, "finding": 5, "na": 1}


def test_third_party_modules_are_listed():
    mod = {"name": "vendor_fc", "version": "14.2.1", "signer": "Vendor Inc.", "intree": ""}
    hosts = [host("vendor", modules_checked=200, third_party_modules=[mod, {"name": "x", "version": "", "signer": "",
                                                                           "intree": ""},
                                                                      {"name": "y", "version": "1", "signer": "Other CA",
                                                                       "intree": "Y"}]),
             host("suse", modules_checked=190, third_party_modules=[]), host("none")]
    got, counts = run("HOST-MODULES-THIRD-PARTY", hosts)
    assert got["vendor"] == ("info", "3 of 200 loaded module(s) not SUSE in-tree: vendor_fc 14.2.1 (out of tree, "
                                     "signed by Vendor Inc.), x (out of tree, unsigned), y 1 (signed by Other CA)")
    assert counts == {"pass": 1, "finding": 1, "na": 1}


def test_cpu_vulnerable_statuses():
    hosts = [host("ok", cpu_vulnerabilities={"l1tf": "Not affected", "spectre_v2": "Mitigation: eIBRS"}),
             host("vuln", cpu_vulnerabilities={"spectre_v2": "Vulnerable: eIBRS with unprivileged eBPF",
                                               "mds": "Vulnerable; SMT vulnerable", "l1tf": "Not affected"}),
             host("none")]
    got, counts = run("HOST-CPU-VULNERABLE", hosts)
    assert got["vuln"] == ("info", "mds: Vulnerable; SMT vulnerable; spectre_v2: Vulnerable: eIBRS with unprivileged "
                                   "eBPF (a security and performance trade-off chosen by the operator)")
    assert counts == {"pass": 1, "finding": 1, "na": 1}


# --- cluster rules -------------------------------------------------------------------------------

def pk(kernel="6.12.0-1.1", ucode="20260210-1.1", count=500, digest="aaaa"):
    return {"count": count, "digest": digest, "versions": {"kernel-default": kernel, "ucode-intel": ucode}}


def test_os_image_skew_kernel_and_packages_is_a_warning():
    hosts = [host("a", kernel="6.12.0-1-default", os_packages=pk(), packages_differing=[], image_build_date="2026-08-06 01:49:02"),
             host("b", kernel="6.12.0-1-default", os_packages=pk(), packages_differing=[], image_build_date="2026-08-06 01:49:02"),
             host("c", kernel="6.12.0-2-default", os_packages=pk("6.12.0-2.1", digest="bbbb"),
                  image_build_date="2026-10-01 10:00:00", packages_differing_count=3, packages_differing=[
                      {"name": "kernel-default", "version": "6.12.0-2.1", "others": "6.12.0-1.1"},
                      {"name": "containerd", "version": "2.1.5-1.1", "others": "2.1.4-1.1"},
                      {"name": "zlib", "version": "1.3.1-2.1", "others": "1.3.1-1.1"}])]
    got, counts = run("CLUSTER-OS-IMAGE-SKEW", hosts, packages_differing_total=3)
    sev, detail = got["nodes/os-image"]
    assert sev == "warning" and counts == {"pass": 0, "finding": 1, "na": 0}
    assert detail.startswith("kernel release differs: 6.12.0-1-default on a, b; 6.12.0-2-default on c. "
                             "3 package(s) differ: kernel-default 6.12.0-2.1 on c, 6.12.0-1.1 on the 2 other node(s); "
                             "containerd 2.1.5-1.1 on c, 2.1.4-1.1 on the 2 other node(s); zlib")
    assert detail.endswith("zlib 1.3.1-2.1 on c, 1.3.1-1.1 on the 2 other node(s). "
                           "Image build dates: 2026-08-06 on a, b; 2026-10-01 on c.")


def test_os_image_skew_microcode_only_is_info():
    diff = [{"name": "ucode-intel", "version": "20260512-1.1", "others": "20260210-1.1"}]
    hosts = [host("a", kernel="k", os_packages=pk(), packages_differing=[]),
             host("b", kernel="k", os_packages=pk(ucode="20260512-1.1", digest="cccc"), packages_differing=diff,
                  packages_differing_count=1)]
    got, _ = run("CLUSTER-OS-IMAGE-SKEW", hosts)
    assert got["nodes/os-image"][0] == "info" and "microcode only" in got["nodes/os-image"][1]


def test_os_image_skew_pass_single_node_and_na():
    same = [host(n, kernel="k", os_packages=pk(), packages_differing=[]) for n in "ab"]
    got, counts = run("CLUSTER-OS-IMAGE-SKEW", same)
    assert not got and counts == {"pass": 1, "finding": 0, "na": 0}
    assert run("CLUSTER-OS-IMAGE-SKEW", [host("solo")])[1] == {"pass": 1, "finding": 0, "na": 0}
    assert run("CLUSTER-OS-IMAGE-SKEW", [host("a", os_packages=pk()), host("b")])[1] == {"pass": 0, "finding": 0, "na": 1}
    assert run("CLUSTER-OS-IMAGE-SKEW", [])[1] == {"pass": 0, "finding": 0, "na": 1}
    gone = [host("a", kernel="k", os_packages=pk(), packages_differing=[]),
            host("b", kernel="k", os_packages=pk(), packages_differing=[]),
            host("old", kernel="other", os_packages=pk(digest="zz"), in_cluster=False)]
    assert run("CLUSTER-OS-IMAGE-SKEW", gone)[1]["pass"] == 1  # a bundle-only host is not compared


def test_mitigation_skew_within_one_cpu_model():
    m = "Intel(R) Xeon(R) Gold 6100 CPU @ 2.10GHz"
    v_ok = {"spectre_v2": "Mitigation: eIBRS", "l1tf": "Not affected"}
    v_off = {"spectre_v2": "Vulnerable", "l1tf": "Not affected"}
    hosts = [host("a", cpu_model=m, cpu_vulnerabilities=v_ok), host("b", cpu_model=m, cpu_vulnerabilities=v_ok),
             host("c", cpu_model=m, cpu_vulnerabilities=v_off),
             host("d", cpu_model="AMD EPYC 9000", cpu_vulnerabilities=v_off), host("e", cpu_model=m)]
    got, counts = run("CLUSTER-MITIGATION-SKEW", hosts)
    assert got == {"cpu-model/" + m: ("info", "spectre_v2: Mitigation: eIBRS on a, b; Vulnerable on c")}
    assert counts == {"pass": 0, "finding": 1, "na": 0}
    same = [host("a", cpu_model=m, cpu_vulnerabilities=v_ok), host("b", cpu_model=m, cpu_vulnerabilities=v_ok)]
    assert run("CLUSTER-MITIGATION-SKEW", same)[1] == {"pass": 1, "finding": 0, "na": 0}
    assert run("CLUSTER-MITIGATION-SKEW", [host("solo")])[1] == {"pass": 1, "finding": 0, "na": 0}
    assert run("CLUSTER-MITIGATION-SKEW", [host("a", cpu_model=m, cpu_vulnerabilities=v_ok), host("b", cpu_model=m)])[1] == \
        {"pass": 0, "finding": 0, "na": 1}
    mixed = [host("a", cpu_model=m, cpu_vulnerabilities=v_ok), host("d", cpu_model="AMD", cpu_vulnerabilities=v_off)]
    assert run("CLUSTER-MITIGATION-SKEW", mixed)[1] == {"pass": 0, "finding": 0, "na": 1}  # nothing compared


def test_new_rules_are_not_evaluable_without_hosts():
    for rid in ("HOST-LOAD-HIGH", "HOST-CPU-SNAPSHOT", "HOST-DISK-IO-SNAPSHOT", "HOST-KERNEL-TAINTED",
                "HOST-MODULES-THIRD-PARTY", "HOST-CPU-VULNERABLE", "CLUSTER-OS-IMAGE-SKEW", "CLUSTER-MITIGATION-SKEW"):
        assert RULES[rid].check_fleet([], ClusterFacts(), CFG) == ([], {"pass": 0, "finding": 0, "na": 1}), rid


def test_os_image_skew_total_comes_from_the_build_time_count():
    many = [{"name": "p%03d" % i, "version": "2", "others": "1"} for i in range(100)]
    hosts = [host("a", kernel="k", os_packages=pk(), packages_differing=many, packages_differing_count=150),
             host("b", kernel="k", os_packages=pk(digest="b"), packages_differing=[dict(d, version="3") for d in many],
                  packages_differing_count=150)]
    got, _ = run("CLUSTER-OS-IMAGE-SKEW", hosts, packages_differing_total=300)
    assert "300 package(s) differ" in got["nodes/os-image"][1]
    got, _ = run("CLUSTER-OS-IMAGE-SKEW", hosts)  # a report without the total: a lower bound
    assert "at least 150 package(s) differ" in got["nodes/os-image"][1]


def test_mitigation_skew_ignores_hosts_without_a_cpu_model():
    v_ok, v_off = {"spectre_v2": "Mitigation: eIBRS"}, {"spectre_v2": "Vulnerable"}
    hosts = [host("a", cpu_vulnerabilities=v_ok), host("b", cpu_vulnerabilities=v_off)]
    assert run("CLUSTER-MITIGATION-SKEW", hosts) == ({}, {"pass": 0, "finding": 0, "na": 1})
