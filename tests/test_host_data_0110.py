"""0.11.0 supportconfig data: load averages, CPU and disk snapshots, kernel taint, third-party modules,
CPU vulnerabilities, packages and image build date (parsers on synthetic excerpts in the formats of
real files)."""
from harvester_reports.sources.nodes import (WANTED, SupportConfig, decode_taint, parse_iostat, parse_modules,
                                             parse_mpstat, parse_rpm, parse_supportconfig, parse_tainted,
                                             parse_uptime, parse_vulnerabilities, read_supportconfig)
from hostdata import (BASE_PACKAGES, health_0110, iostat, modules, mpstat, rpm, supportconfig_files, txz,
                      vulnerabilities)


def body(text):
    """The body of a single-section fragment."""
    return text.split("\n", 2)[2]


def test_the_new_files_are_read():
    assert "modules.txt" in WANTED and "rpm.txt" in WANTED


def test_uptime_load_averages_and_time():
    out = parse_uptime(" 07:20:57  up 18 days 16:44,  0 users,  load average: 30.78, 26.77, 25.69")
    assert out == {"load_avg": [30.78, 26.77, 25.69], "load_at": "07:20:57"}
    assert parse_uptime(" 10:01:02 up 3 min,  1 user,  load average: 0.08, 0.02, 0.01")["load_avg"] == [0.08, 0.02, 0.01]
    assert parse_uptime("") is None and parse_uptime("garbage") is None
    # a locale with decimal commas
    assert parse_uptime(" 07:20:57 up 2 days,  3:04,  0 users,  load average: 0,52, 0,58, 0,59")["load_avg"] == \
        [0.52, 0.58, 0.59]


def test_mpstat_reads_the_average_lines_by_column_name():
    rows = {"all": (7.64, 10.40, 0.5, 0.0, 0.33, 0.0, 20.58, 61.04), "0": (9, 15, 0, 0, 1, 0, 24, 51),
            "1": (1, 1, 0, 2.5, 100, 0, 0, 0)}
    snap = parse_mpstat(body(mpstat(rows)), "/bin/mpstat -P ALL 1 3")
    assert snap["at"] == "07:21:00" and snap["seconds"] == 3 and snap["samples"] == 3 and snap["cpus"] == 2
    assert snap["all"]["usr"] == 7.64 and snap["all"]["guest"] == 20.58 and snap["all"]["iowait"] == 0.5
    assert snap["all"]["idle"] == 61.04 and snap["all"]["steal"] == 0.0
    assert snap["max_soft"] == {"cpu": "1", "pct": 100.0} and snap["max_irq"] == {"cpu": "1", "pct": 2.5}


def test_mpstat_older_sysstat_with_am_pm_times_and_no_average_lines():
    rows = {"all": (5, 5, 25, 0, 0, 6, 0, 59), "0": (5, 5, 25, 0, 0, 6, 0, 59)}
    snap = parse_mpstat(body(mpstat(rows, ampm=True, average=False, samples=2)), "/usr/bin/mpstat -P ALL 2 2")
    assert snap["at"] == "07:21:00 AM" and snap["samples"] == 2 and snap["seconds"] == 4
    assert snap["all"]["iowait"] == 25.0 and snap["all"]["steal"] == 6.0
    assert parse_mpstat("", "/bin/mpstat -P ALL 1 3") is None


def test_tainted_value_and_decoding():
    assert parse_tainted("0\n\n\nKernel Status -- Not Tainted") == 0
    assert parse_tainted("12289\n") == 12289
    assert parse_tainted("") is None and parse_tainted("File not found") is None
    assert decode_taint(0) == []
    assert [x[0] for x in decode_taint(12289)] == ["P", "O", "E"]
    assert decode_taint(1 << 7) == [("D", "kernel died recently (oops or BUG)")]
    letters = [x[0] for x in decode_taint((1 << 4) | (1 << 9) | (1 << 14) | (1 << 16) | (1 << 25))]
    assert letters == ["M", "W", "L", "X", "bit 25"]
    # SUSE kernels: TAINT_NO_SUPPORT, bit 31, letter n (patches.suse/add-suse-supported-flag.patch)
    assert decode_taint(2147483648) == [("n", "unsupported module loaded (SUSE kernels)")]


def test_vulnerabilities_with_and_without_the_path_prefix():
    statuses = {"l1tf": "Not affected", "spectre_v2": "Vulnerable: eIBRS with unprivileged eBPF",
                "itlb_multihit": "KVM: Mitigation: Split huge pages"}
    for prefix in (True, False):
        assert parse_vulnerabilities(body(vulnerabilities(statuses, prefix=prefix))) == statuses
    assert parse_vulnerabilities("") is None


def test_iostat_skips_the_since_boot_report_and_averages_the_others():
    since_boot = {"sda": (100, 100, 1, 1, 0.1, 5), "sdb": (0, 0, 0, 0, 0, 0)}
    busy = {"sda": (10, 300, 2, 30, 8, 96), "sdb": (0, 0, 0, 0, 0, 0), "dm-0": (1, 1, 0.5, 0.5, 0, 1)}
    calmer = {"sda": (10, 100, 2, 10, 2, 90), "sdb": (0, 0, 0, 0, 0, 0), "dm-0": (1, 1, 0.5, 0.5, 0, 1)}
    io = parse_iostat(body(iostat([since_boot, busy, calmer])), "/bin/iostat -x 1 3")
    assert io["reports"] == 3 and io["seconds"] == 2 and io["since_boot_only"] is False and io["device_count"] == 3
    sda = io["devices"][0]
    assert sda["device"] == "sda" and sda["util"] == 93.0 and sda["w_s"] == 200.0 and sda["w_await"] == 20.0
    assert sda["r_await"] == 2.0 and sda["aqu_sz"] == 5.0 and sda["await"] == 20.0
    assert [d["device"] for d in io["devices"]] == ["sda", "dm-0"]  # idle sdb left out


def test_iostat_old_sysstat_header_and_a_single_report():
    io = parse_iostat(body(iostat([{"sda": (5, 6, 3, 4, 0.5, 12)}], old=True)), "/usr/bin/iostat -x 1 1")
    assert io["since_boot_only"] is True and io["reports"] == 1 and io["seconds"] == 0
    assert io["devices"][0]["aqu_sz"] == 0.5 and io["devices"][0]["await"] == 4.0 and io["devices"][0]["util"] == 12.0
    assert parse_iostat("", "/bin/iostat -x 1 4") is None


def test_modules_third_party_by_intree_or_signer():
    sc = SupportConfig({"modules.txt": modules([
        ("8021q", {"version": "1.8"}), ("ice", {}),
        ("vendor_fc", {"version": "14.2.1", "intree": "", "signer": "Vendor Inc. Secure Boot", "license_": "GPL"}),
        ("unsigned_mod", {"version": "2.0", "intree": "", "signer": ""}),
        ("kmp_oot", {"version": "1.2", "intree": "", "signer": "SUSE Linux Enterprise Secure Boot Signkey"}),
        ("odd_signer", {"signer": "Some Other CA"})])})
    out = parse_modules(sc)
    assert out["modules_checked"] == 6
    # no intree line = out of tree (the kernel prints intree only for in-tree modules), even signed by SUSE
    assert [m["name"] for m in out["third_party_modules"]] == ["kmp_oot", "odd_signer", "unsigned_mod", "vendor_fc"]
    fc = next(m for m in out["third_party_modules"] if m["name"] == "vendor_fc")
    assert fc == {"name": "vendor_fc", "version": "14.2.1", "signer": "Vendor Inc. Secure Boot", "intree": ""}
    assert next(m for m in out["third_party_modules"] if m["name"] == "odd_signer")["intree"] == "Y"
    assert next(m for m in out["third_party_modules"] if m["name"] == "unsigned_mod")["signer"] == ""
    assert parse_modules(SupportConfig({})) is None


def test_rpm_package_map_and_image_build_date():
    pk = dict(BASE_PACKAGES, **{"kernel-default": "6.12.0-1.1, 6.12.0-2.1"})
    sc = SupportConfig({"rpm.txt": rpm(pk)})
    out = parse_rpm(sc)
    assert out["packages"]["kernel-default"] == "6.12.0-1.1, 6.12.0-2.1"
    assert out["packages"]["ucode-intel"] == "20260210-1.1" and "gpg-pubkey" not in out["packages"]
    assert "NAME" not in out["packages"] and len(out["packages"]) == len(BASE_PACKAGES)
    assert out["image_build_date"] == "2026-08-06 01:49:02"


def test_rpm_falls_back_on_the_last_list_for_the_package_map():
    out = parse_rpm(SupportConfig({"rpm.txt": rpm(queryformat=False)}))
    assert out["packages"]["elemental-toolkit"] == "1.1.8-1.18" and out["packages"]["ucode-amd"] == "20251203-1.1"
    out = parse_rpm(SupportConfig({"rpm.txt": rpm(last=False)}))
    assert out["packages"]["coreutils"] == "9.6-1.2" and "image_build_date" not in out
    assert parse_rpm(SupportConfig({})) is None


def test_supportconfig_puts_the_new_facts_together():
    files = supportconfig_files()
    files["basic-health-check.txt"] = health_0110(tainted="4097", uptime_bin="/usr/bin")
    files["fs-diskio.txt"] += iostat([{"sda": (1, 1, 1, 1, 0, 1)}, {"sda": (1, 2, 1, 3, 0.2, 4)}])
    files["modules.txt"] = modules([("8021q", {}), ("vendor_fc", {"intree": "", "signer": ""})])
    files["rpm.txt"] = rpm()
    sc = read_supportconfig(txz(files))
    out = parse_supportconfig(sc)
    assert not sc.problems
    assert out["load_avg"] == [3.1, 2.5, 2.25] and out["load_at"] == "07:20:57"
    assert out["cpu_snapshot"]["all"]["guest"] == 20.58
    assert out["disk_io_snapshot"]["devices"][0]["w_await"] == 3.0
    assert out["kernel_tainted"] == 4097 and out["kernel_taint_flags"] == ["P", "O"]
    assert out["third_party_modules"][0]["name"] == "vendor_fc" and out["modules_checked"] == 2
    assert out["cpu_vulnerabilities"]["l1tf"] == "Not affected"
    assert out["packages"]["systemd"] == "257.1-1.1" and out["image_build_date"].startswith("2026-08-06")
    for key in ("uptime", "mpstat", "iostat", "tainted", "modules", "vulnerabilities", "rpm"):
        assert out["sections"][key] is True, key


def test_missing_new_sections_leave_the_facts_out():
    out = parse_supportconfig(read_supportconfig(txz(supportconfig_files())))
    for key in ("load_avg", "cpu_snapshot", "disk_io_snapshot", "kernel_tainted", "third_party_modules",
                "cpu_vulnerabilities", "packages", "image_build_date"):
        assert key not in out, key
    assert out["sections"]["modules"] is False and out["sections"]["rpm"] is False


# --- HostRecord building (hosts.py) ------------------------------------------------------------

def _facts(packages=None, **extra):
    from harvester_reports.sources.nodes import parse_supportconfig, read_supportconfig
    files = supportconfig_files()
    files["basic-health-check.txt"] = health_0110(tainted="1")
    files["rpm.txt"] = rpm(packages)
    files["modules.txt"] = modules([("8021q", {})])
    f = parse_supportconfig(read_supportconfig(txz(files)))
    f["bundle_parts"] = ["supportconfig"]
    f.update(extra)
    return f


def _hosts(host_files):
    from test_hosts import hosts_of, snapshot
    return hosts_of(snapshot(host_files=host_files))


def test_host_records_get_the_new_fields_with_their_source():
    h = _hosts({"node-a": _facts(), "node-b": _facts()})["node-a.example.test"]
    assert h.load_avg == [3.1, 2.5, 2.25] and h.load_at == "07:20:57"
    assert h.cpu_snapshot["all"]["usr"] == 7.64 and h.kernel_tainted == 1 and h.kernel_taint_flags == ["P"]
    assert h.modules_checked == 1 and h.third_party_modules == [] and h.cpu_vulnerabilities["l1tf"] == "Not affected"
    assert h.image_build_date == "2026-08-06 01:49:02"
    assert h.data_sources["load_avg"][0] == "bundle" and h.data_sources["os_packages"][0] == "bundle"
    # the full package list is not kept: a count, a digest and the versions the checks need
    assert h.os_packages["count"] == len(BASE_PACKAGES) and len(h.os_packages["digest"]) == 16
    assert h.os_packages["versions"] == {"kernel-default": "6.12.0-1.1", "ucode-amd": "20251203-1.1",
                                         "ucode-intel": "20260210-1.1"}
    assert h.packages_differing == [] and h.packages_differing_count == 0
    assert not hasattr(h, "packages")


def test_packages_differing_from_the_other_nodes_are_computed_at_build_time():
    from test_hosts import NOW, snapshot
    from harvester_reports.config import merge_config
    from harvester_reports.model import build_model
    snap = snapshot(host_files={"node-a": _facts(), "node-b": _facts(), "node-c": _facts(
        dict(BASE_PACKAGES, **{"ucode-intel": "20260512-1.1", "extra-tool": "1.0-1.1"}))})
    snap.add("Node", snap.objects["Node"] + [dict(snap.objects["Node"][1], metadata={"name": "node-c"})])
    facts = build_model(snap, merge_config({}))[1]
    hosts = {h.name: h for h in facts.hosts}
    assert facts.packages_differing_total == 2  # distinct packages, counted before any cap
    c = hosts["node-c"]
    assert c.packages_differing_count == 2
    assert c.packages_differing == [{"name": "ucode-intel", "version": "20260512-1.1", "others": "20260210-1.1"},
                                    {"name": "extra-tool", "version": "1.0-1.1", "others": "absent"}]
    assert hosts["node-b"].packages_differing == [] and hosts["node-a.example.test"].os_packages["digest"] != c.os_packages["digest"]
    assert NOW


def test_two_nodes_that_differ_are_both_marked():
    hosts = _hosts({"node-a": _facts(), "node-b": _facts(dict(BASE_PACKAGES, **{"kernel-default": "6.12.0-2.1"}))})
    a, b = hosts["node-a.example.test"], hosts["node-b"]
    assert a.packages_differing == [{"name": "kernel-default", "version": "6.12.0-1.1", "others": "6.12.0-2.1"}]
    assert b.packages_differing == [{"name": "kernel-default", "version": "6.12.0-2.1", "others": "6.12.0-1.1"}]


def test_packages_not_compared_with_a_single_readable_node():
    hosts = _hosts({"node-a": _facts(), "node-b": dict(_facts(), packages=None)})
    assert hosts["node-a.example.test"].os_packages["count"] == len(BASE_PACKAGES)
    assert hosts["node-a.example.test"].packages_differing is None and hosts["node-b"].os_packages is None


def test_new_host_fields_survive_the_json_round_trip():
    from harvester_reports import AuditResult
    from test_hosts import snapshot
    from harvester_reports.config import merge_config
    from harvester_reports.model import build_model
    from harvester_reports.rules.base import run_rules
    from harvester_reports.api import ClusterAudit, rules_catalog
    vms, facts = build_model(snapshot(host_files={"node-a": _facts(), "node-b": _facts()}), merge_config({}))
    findings, counts = run_rules(vms, facts, merge_config({}))
    r = AuditResult("0.11.0", "2026-12-09T00:00:00Z", rules_catalog(),
                    [ClusterAudit("c", "bundle", None, vms, facts, findings, counts, [])])
    back = AuditResult.from_dict(r.to_dict()).clusters[0].cluster.hosts[0]
    assert back.load_avg == [3.1, 2.5, 2.25] and back.os_packages["versions"]["kernel-default"] == "6.12.0-1.1"
    assert back.cpu_snapshot == facts.hosts[0].cpu_snapshot and back.packages_differing == []
    old = r.to_dict()
    for h in old["clusters"][0]["cluster"]["hosts"]:
        for key in ("load_avg", "cpu_snapshot", "os_packages", "packages_differing"):
            del h[key]
    assert AuditResult.from_dict(old).clusters[0].cluster.hosts[0].load_avg is None


def test_taint_section_with_a_binary_path_in_its_header():
    from hostdata import section
    sc = SupportConfig({"basic-health-check.txt": section("/bin/cat /proc/sys/kernel/tainted", "4096")})
    out = parse_supportconfig(sc)
    assert out["kernel_tainted"] == 4096 and out["kernel_taint_flags"] == ["O"]


def test_iostat_device_missing_from_some_reports_is_averaged_where_present():
    boot = {"sda": (1, 1, 1, 1, 0, 1)}
    r2 = {"sda": (1, 1, 1, 1, 0, 2), "sdb": (10, 500, 5, 50, 9, 95)}
    r3 = {"sda": (1, 1, 1, 1, 0, 4)}
    io = parse_iostat(body(iostat([boot, r2, r3])), "/bin/iostat -x 1 3")
    assert io["device_count"] == 2
    sdb = next(d for d in io["devices"] if d["device"] == "sdb")
    assert sdb["util"] == 95.0 and sdb["w_await"] == 50.0  # averaged over the one report it appears in
    assert next(d for d in io["devices"] if d["device"] == "sda")["util"] == 3.0


def test_rpm_last_dates_in_another_locale_format():
    from hostdata import section
    rows = ["ucode-intel-20260210-1.1.x86_64             Thu 06 Aug 2026 01:49:03 AM UTC",
            "coreutils-9.6-1.2.x86_64                    Wed 05 Aug 2026 11:00:00 PM UTC",
            "systemd-257.1-1.1.x86_64                    2026-08-04T10:00:00 CEST"]
    out = parse_rpm(SupportConfig({"rpm.txt": section("/bin/rpm -qa --last", "\n".join(rows))}))
    assert out["image_build_date"] == "2026-08-06 01:49:03" and out["packages"]["coreutils"] == "9.6-1.2"
    # a date in a language strptime cannot read: no build date, the package map is still read
    weird = ["ucode-intel-20260210-1.1.x86_64             jeu. 06 août 2026 01:49:03 CEST"]
    out = parse_rpm(SupportConfig({"rpm.txt": rpm(last=False) + section("/bin/rpm -qa --last", "\n".join(weird))}))
    assert "image_build_date" not in out and out["packages"]["ucode-intel"] == "20260210-1.1"


def test_report_json_never_holds_the_full_package_list():
    import json
    from harvester_reports import AuditResult
    from harvester_reports.api import ClusterAudit
    from harvester_reports.config import merge_config
    from harvester_reports.model import build_model
    from test_hosts import snapshot
    vms, facts = build_model(snapshot(host_files={"node-a": _facts(), "node-b": _facts()}), merge_config({}))
    text = json.dumps(AuditResult("0.11.0", "", [], [ClusterAudit("c", "bundle", None, vms, facts, [], {}, [])]).to_dict())
    assert '"packages":' not in text and "coreutils" not in text and "openssl-3" not in text
    assert "kernel-default" in text  # key versions only


NEW_FIELDS = ("load_avg", "load_at", "cpu_snapshot", "disk_io_snapshot", "kernel_tainted", "kernel_taint_flags",
              "modules_checked", "third_party_modules", "cpu_vulnerabilities", "os_packages", "image_build_date",
              "packages_differing", "packages_differing_count")


def test_a_0100_report_without_the_new_fields_loads_and_renders():
    from harvester_reports import AuditResult, render_csv, render_html
    from demo_report import demo_result
    old = demo_result().to_dict()
    for c in old["clusters"]:
        c["cluster"].pop("packages_differing_total", None)
        for h in c["cluster"]["hosts"]:
            for key in NEW_FIELDS:
                h.pop(key)
            for key in [k for k in h if k.startswith("ksm_") or k == "event_times"]:  # 0.12.0 fields
                h.pop(key)
    result = AuditResult.from_dict(old)
    assert all(h.load_avg is None and h.os_packages is None for h in result.clusters[0].cluster.hosts)
    html = render_html(result)
    assert "<h3>OS image</h3>" not in html and "load 15 min / threads" in html
    rows = render_csv(result)["hosts.csv"].splitlines()
    assert rows[0].endswith("load_1,load_5,load_15,load_per_thread,kernel_tainted,taint_flags,image_build_date,"
                            "ucode_intel,ucode_amd,ksm,ksm_saved_mib")
    assert all(r.endswith(",,,,,,,,,,") for r in rows[1:])
