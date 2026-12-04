"""0.9.0 supportconfig data: journal storage events, link flaps and NIC firmware, filesystems,
SMART details and D/Z processes (parsers on synthetic excerpts in the formats of real files)."""
from harvester_reports.sources import nodes
from harvester_reports.sources.nodes import (host_filesystems, parse_boot, parse_df, parse_journal, parse_kernel_log,
                                             parse_supportconfig, read_node, read_supportconfig)
from hostdata import (HPE_LOGICAL, SAN_LUN, SMART_DENIED, TRUENAS_LUN, basic_health, boot_dmesg, journal, kernel_log, smart_ata, smart_nvme,
                      smart_scsi, smartmon, supportconfig_files, txz)

STREAMED = {"messages.txt": parse_journal, "boot.txt": parse_boot}

STORAGE_LINES = [
    ("2026-11-07T15:51:50+00:00", "multipathd[3527]", "3624a9370000000000000000000000aa: sdcd - tur checker reports path is down"),
    ("2026-11-07T15:51:51+00:00", "multipathd[3527]", "3624a9370000000000000000000000aa: sdce - tur checker reports path is down"),
    ("2026-11-07T15:51:52+00:00", "multipathd[3527]", "3624a9370000000000000000000000aa: sdcd - tur checker reports path is down"),
    ("2026-11-07T15:51:53+00:00", "multipathd[3527]", "3624a9370000000000000000000000aa: remaining active paths: 0"),
    ("2026-11-07T15:52:00+00:00", "multipathd[3527]", "3624a9370000000000000000000000ab: remaining active paths: 1"),
    ("2026-11-07T16:03:05+00:00", "kernel", " connection6:0: detected conn error (1020)"),
    ("2026-11-07T16:03:16+00:00", "kernel", " session6: session recovery timed out after 10 secs"),
    ("2026-11-08T09:00:00+00:00", "iscsid[2100]", "iscsid: connection7:0 login rejected: initiator failed authorization with target"),
    ("2026-11-08T09:10:00+00:00", "multipathd[3527]", "65:16: reinstated"),
    ("2026-11-08T09:20:00+00:00", "kernel", "device-mapper: multipath: 254:3: Failing path 65:32."),
]
LINK_LINES = [
    ("2026-11-09T10:00:00+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Down"),
    ("2026-11-09T10:00:05+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Up, 25 Gbps Full Duplex"),
    ("2026-11-09T11:00:00+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Down"),
    ("2026-11-09T12:00:00+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Down"),
    ("2026-11-09T12:30:00+00:00", "kernel", "mlx5_core 0000:5e:00.0 ens2f0np0: Link down"),
    ("2026-11-09T12:31:00+00:00", "kernel", "mgmt-bo: (slave ens2f1): link status definitely down, disabling slave"),
    ("2026-11-09T12:32:00+00:00", "kernel", "[qede_unload:2442(hvboot0)]Link is down"),
    ("2026-11-09T12:33:00+00:00", "kernel", "[qede_link_update:2629(ens3f4)]Link is down"),
    ("2026-11-09T12:34:00+00:00", "kernel", "tap0001: Link is down"),
    ("2026-11-09T12:35:00+00:00", "kernel", "ata3: SATA link down (SStatus 0 SControl 300)"),
]
FW_LINES = ["qede 37:00.00: Storm FW 8.59.1.0, Management FW 8.65.7.0 [MBI 8.65.23] [eth0]",
            "qede 37:00.01: Storm FW 8.59.1.0, Management FW 8.65.7.0 [MBI 8.65.23] [eth1]",
            "i40e 0000:3b:00.0: fw 8.5.67516 api 1.15 nvm 8.50 0x8000b6e2 1.3179.0 [8086:1572] [8086:0006]",
            "mlx5_core 0000:5e:00.0: firmware version: 16.35.2000",
            "smartpqi 0000:13:00.0: Firmware version: 8.00"]


def blocks(text, size=7):
    data = text.encode()
    return (data[i:i + size] for i in range(0, len(data), size))


def test_journal_counts_storage_events_by_kind_and_day():
    out = parse_journal(blocks(journal(lines=STORAGE_LINES), size=64))
    ev = out["storage_events"]
    kinds = ev["kinds"]
    # sdcd reported down twice while down is one episode; sdce one; "Failing path 65:32" (sds) one
    assert kinds["path_down"]["count"] == 3 and kinds["path_down"]["lines"] == 4 and ev["path_devices"] == 3
    assert kinds["path_down"]["days"] == {"2026-11-07": 2, "2026-11-08": 1}
    assert kinds["all_paths_down"]["count"] == 1  # "remaining active paths: 1" is not counted
    assert kinds["all_paths_down"]["first"] == "2026-11-07T15:51:53Z"
    assert kinds["iscsi_conn_error"]["count"] == 1 and kinds["iscsi_recovery_timeout"]["count"] == 1
    assert kinds["iscsi_login_rejected"]["count"] == 1 and kinds["path_reinstated"]["count"] == 1
    assert ev["window"] == ["2026-11-20T08:00:00Z", "2026-11-26T07:21:56Z"]


def test_path_down_episodes_merge_multipathd_repeats_and_the_kernel_line_of_one_failure():
    mp = "multipathd[3527]"
    wwid = "3624a9370000000000000000000000ac"
    lines = [("2026-11-10T08:00:00+00:00", "kernel", "device-mapper: multipath: 254:7: Failing path 69:16."),
             ("2026-11-10T08:00:01+00:00", mp, "%s: sdcd - tur checker reports path is down" % wwid),
             ("2026-11-10T08:00:06+00:00", mp, "%s: sdcd - tur checker reports path is down" % wwid),
             ("2026-11-10T08:00:11+00:00", mp, "%s: sdcd - tur checker reports path is down" % wwid),
             ("2026-11-10T08:05:00+00:00", mp, "%s: sdcd - tur checker reports path is up" % wwid),
             ("2026-11-10T08:05:00+00:00", mp, "69:16: reinstated"),
             ("2026-11-10T09:00:00+00:00", mp, "%s: sdcd - tur checker reports path is down" % wwid),
             ("2026-11-10T09:00:00+00:00", mp, "%s: sdce - tur checker reports path is down" % wwid),
             ("2026-11-10T09:00:05+00:00", mp, "%s: sdce - tur checker reports path is down" % wwid)]
    ev = parse_journal(blocks(journal(lines=lines), size=100))["storage_events"]
    down = ev["kinds"]["path_down"]
    assert (down["count"], down["lines"], ev["path_devices"]) == (3, 7, 2)  # sdcd twice, sdce once
    assert down["first"] == "2026-11-10T08:00:00Z" and down["last"] == "2026-11-10T09:00:05Z"
    assert ev["paths_down_at_end"] == 2


def test_sd_device_numbers_map_to_their_names():
    assert [nodes._path_key(x) for x in ("8:0", "8:16", "8:17", "65:0", "69:16", "259:1", "sdcd")] == [
        "sda", "sdb", "sdb", "sdq", "sdcd", "259:1", "sdcd"]
    assert nodes._path_key("135:240") == "sdiv"  # index 255, the last disk of the classic minors


def test_iscsi_connection_errors_are_counted_per_event_not_per_line():
    lines = [("2026-11-21T00:05:42+00:00", "kernel", " connection8:0: detected conn error (1020)"),
             ("2026-11-21T00:05:42+00:00", "iscsid[3559]", "iscsid: Kernel reported iSCSI connection 8:0 error (1020 - "
                                                          "ISCSI_ERR_TCP_CONN_CLOSE: TCP connection closed) state (1)"),
             ("2026-11-21T00:05:44+00:00", "kernel", " connection8:0: detected conn error (1020)"),
             ("2026-11-21T00:05:44+00:00", "kernel", " connection5:0: detected conn error (1020)")]
    conn = parse_journal(blocks(journal(lines=lines), size=80))["storage_events"]["kinds"]["iscsi_conn_error"]
    assert (conn["count"], conn["lines"]) == (3, 4)


def test_journal_times_and_days_are_utc():
    lines = [("2026-11-08T00:30:00+01:00", "multipathd[3527]", "36000aa: sdb - tur checker reports path is down"),
             ("2026-11-08T00:31:00+0100", "kernel", " session3: session recovery timed out after 10 secs")]
    ev = parse_journal(blocks(journal(lines=lines), size=4096))["storage_events"]
    assert ev["kinds"]["path_down"]["first"] == "2026-11-07T23:30:00Z"
    assert ev["kinds"]["path_down"]["days"] == {"2026-11-07": 1}
    assert ev["kinds"]["iscsi_recovery_timeout"]["days"] == {"2026-11-07": 1}


def test_link_flaps_per_interface_without_unloads_virtual_or_sata_links():
    out = parse_journal(blocks(journal(lines=LINK_LINES), size=4096))
    flaps = out["journal_link_flaps"]
    assert set(flaps) == {"ens1f0", "ens2f0np0", "ens2f1", "ens3f4"}
    assert flaps["ens1f0"] == {"downs": 3, "first": "2026-11-09T10:00:00Z", "last": "2026-11-09T12:00:00Z"}


def test_nic_firmware_from_boot_dmesg_and_kernel_log():
    out = parse_boot(blocks(boot_dmesg(FW_LINES), size=4096))["boot_nic_firmware"]
    assert out == {"qede": {"Storm FW 8.59.1.0, Management FW 8.65.7.0": 2},
                   "i40e": {"fw 8.5.67516 api 1.15 nvm 8.50": 1}, "mlx5_core": {"16.35.2000": 1}}
    log = kernel_log(["Nov 06 10:00:01.000001 node-a kernel: " + l for l in FW_LINES[:1]]
                     + ["Nov 09 10:00:00.000001 node-a kernel: ice 0000:3b:00.0 ens1f0: NIC Link is Down"])
    k = parse_kernel_log([log], "2026-11-26T07:00:00Z")
    assert k["kernel_nic_firmware"] == {"qede": {"Storm FW 8.59.1.0, Management FW 8.65.7.0": 1}}
    assert k["kernel_link_flaps"]["ens1f0"]["downs"] == 1 and k["kernel_link_flaps"]["ens1f0"]["last"].startswith("2026-11-09")


def test_boot_scan_stops_after_its_cap(monkeypatch):
    monkeypatch.setattr(nodes, "BOOT_SCAN_MAX", 10)
    monkeypatch.setattr(nodes, "KERNEL_CHUNK", 64)
    text = boot_dmesg(["filler line %d" % i for i in range(50)] + FW_LINES)
    assert parse_boot(blocks(text, 64))["boot_nic_firmware"] == {}


def test_link_flaps_merge_keeps_the_source_with_most_downs():
    j = {"eth0": {"downs": 2, "first": "a", "last": "b"}}
    k = {"eth0": {"downs": 5, "first": "c", "last": "d"}, "eth1": {"downs": 1, "first": "", "last": ""}}
    assert nodes.merge_link_flaps(j, k) == {"eth0": k["eth0"], "eth1": k["eth1"]}
    assert nodes.merge_link_flaps(None, None) is None and nodes.merge_link_flaps({}, None) == {}


def test_df_keeps_host_filesystems_only_with_inodes():
    sc = nodes.SupportConfig({"basic-health-check.txt": basic_health()})
    fs = host_filesystems(sc.section("basic-health-check.txt", "/bin/df -hT"), sc.section("basic-health-check.txt", "/bin/df -i"))
    assert [f["mount"] for f in fs] == ["/oem", "/usr/local", "/var/lib/harvester/defaultdisk"]
    usr = fs[1]
    assert (usr["device"], usr["type"], usr["use_pct"], usr["inode_pct"], usr["size"]) == ("/dev/sda5", "ext4", 21, 3, "147G")


def test_df_joins_a_wrapped_device_name_and_dedups_bind_mounts():
    text = "\n".join([nodes_df_head(), "/dev/mapper/a-very-long-volume-group-name-root", "xfs 100G 90G 10G 90% /",
                      "/dev/sdb1 ext4 100G 10G 90G 10% /var/lib/longhorn", "/dev/sdb1 ext4 100G 10G 90G 10% /var/lib/longhorn/x"])
    rows = parse_df(text)
    assert rows[0]["device"] == "/dev/mapper/a-very-long-volume-group-name-root" and rows[0]["use_pct"] == 90
    assert [f["mount"] for f in host_filesystems(text, "")] == ["/", "/var/lib/longhorn"]
    assert host_filesystems("", "") is None


def nodes_df_head():
    return "Filesystem     Type      Size  Used Avail Use% Mounted on"


def _facts(**files):
    sc_files = supportconfig_files()
    sc_files.update(files)
    return parse_supportconfig(read_supportconfig(txz(sc_files), streamed=STREAMED))


def test_stuck_processes_d_and_z_with_their_commands():
    ps = ["root       34093   33459  0.0  0.0      0     0 Zs   00:00:00 [timeout] <defunct>",
          "root        4242       2  0.0  0.0      0     0 D    00:00:01 [kworker/u96:2+flush-254:3]",
          "107         5150       1  9.0  6.3 9999999 99999 Dl   01:00:00 /usr/bin/qemu-system-x86_64 -name guest=demo_vm1"]
    p = _facts(**{"basic-health-check.txt": basic_health(ps_rows=ps)})["stuck_processes"]
    assert (p["d"], p["z"]) == (2, 1) and p["d_cmds"][0] == "[kworker/u96:2+flush-254:3]"
    assert p["z_cmds"] == ["[timeout] <defunct>"]
    assert _facts(**{"basic-health-check.txt": basic_health()})["stuck_processes"] == {"d": 0, "z": 0, "d_cmds": [],
                                                                                      "z_cmds": [], "ignored": 0}
    # ps produced nothing (the top 10 lists are empty too): unknown, not "no stuck process"
    f = _facts(**{"basic-health-check.txt": basic_health(top=False)})
    assert "stuck_processes" not in f and f["sections"]["processes"] is False


def test_smart_details_of_ata_nvme_and_scsi_disks():
    sm = smartmon({"sda": smart_ata(realloc=12, pending=2, life=15, temp=44), "nvme0n1": smart_nvme(used=91, media=3),
                   "sdb": smart_scsi(used=4, defects=7, unc=5), "sdc": SMART_DENIED, "sdd": SAN_LUN})
    f = _facts(**{"fs-smartmon.txt": sm})
    disks = {d["device"]: d for d in f["smart_disks"]}
    ata, nvme, scsi = disks["sda"], disks["nvme0n1"], disks["sdb"]
    assert (ata["type"], ata["model"], ata["serial"], ata["health"]) == ("ata", "SSD 960GB DEMO", "DEMO0001", "PASSED")
    assert (ata["reallocated"], ata["pending"], ata["uncorrectable"], ata["wear_pct"], ata["temperature_c"],
            ata["power_on_hours"]) == (12, 2, 0, 85, 44, 12000)
    assert (nvme["type"], nvme["wear_pct"], nvme["media_errors"], nvme["temperature_c"], nvme["power_on_hours"],
            nvme["critical_warning"]) == ("nvme", 91, 3, 38, 21345, 0)
    assert (scsi["type"], scsi["model"], scsi["wear_pct"], scsi["reallocated"], scsi["uncorrectable"],
            scsi["temperature_c"], scsi["power_on_hours"]) == ("scsi", "DEMO SAS SSD 800", 4, 7, 5, 30, 30123)
    assert f["smart_unreadable"] == 1 and f["smart_san"] == 1 and len(disks) == 3


def test_smart_all_denied_and_absent():
    f = _facts(**{"fs-smartmon.txt": smartmon({"sda": SMART_DENIED, "sdb": SMART_DENIED})})
    assert f["smart_disks"] == [] and f["smart_unreadable"] == 2
    files = supportconfig_files()
    del files["fs-smartmon.txt"]
    assert "smart_disks" not in parse_supportconfig(read_supportconfig(txz(files)))


def test_messages_and_boot_are_streamed_never_kept():
    files = supportconfig_files()
    files["messages.txt"] = journal(lines=STORAGE_LINES + LINK_LINES)
    files["boot.txt"] = boot_dmesg(FW_LINES)
    sc = read_supportconfig(txz(files), streamed=STREAMED)
    assert "messages.txt" not in sc.files and "boot.txt" not in sc.files
    assert sc.streamed["messages.txt"]["storage_events"]["kinds"]["path_down"]["count"] == 3
    assert "qede" in sc.streamed["boot.txt"]["boot_nic_firmware"]
    assert "hardware.txt" in sc.files and "etc.txt" in sc.files  # the members after them are still read
    # without streamed parsers both members are skipped, as before
    assert not read_supportconfig(txz(files)).streamed


def test_a_streamed_parser_that_stops_early_keeps_the_archive_in_sync():
    files = supportconfig_files()
    files["boot.txt"] = boot_dmesg(["x" * 200] * 200)

    def first_block_only(blocks):
        next(blocks)
        return {"seen": 1}
    sc = read_supportconfig(txz(files), streamed={"boot.txt": first_block_only})
    assert sc.streamed["boot.txt"] == {"seen": 1} and "etc.txt" in sc.files and "systemd.txt" in sc.files


def test_read_node_merges_journal_kernel_log_and_boot(tmp_path):
    files = supportconfig_files()
    files["messages.txt"] = journal(lines=LINK_LINES[:4])
    files["boot.txt"] = boot_dmesg(FW_LINES)
    files["basic-health-check.txt"] = basic_health()
    tree = nodes.NodeTree("node-a")
    data = txz(files)
    tree.add("scc/scc_supportconfig_node-a-AbCd.txz", len(data), lambda: __import__("io").BytesIO(data))
    log = kernel_log(["Nov 25 10:00:00.000001 node-a kernel: ixgbe 0000:01:00.0 eno1: NIC Link is Down"]).encode()
    tree.add("logs/kernel.log", len(log), lambda: __import__("io").BytesIO(log))
    facts, errors = read_node(tree, "2026-11-26T07:00:00Z")
    assert errors == []
    assert facts["link_flaps"]["ens1f0"]["downs"] == 3 and facts["link_flaps"]["eno1"]["downs"] == 1
    assert facts["nic_firmware"]["qede"] == {"Storm FW 8.59.1.0, Management FW 8.65.7.0": 2}
    assert facts["storage_events"]["window"][0] == "2026-11-20T08:00:00Z"
    assert [f["mount"] for f in facts["filesystems"]][0] == "/oem"
    assert not any(k.startswith(("journal_", "kernel_link", "kernel_nic", "boot_")) for k in facts)


def test_a_bonded_nic_flap_logged_by_the_driver_and_by_bonding_counts_once():
    # each real flap of a bond slave is logged twice: by the NIC driver and by bonding
    lines = []
    for hour in ("10", "11"):
        lines += [("2026-11-09T%s:00:00+00:00" % hour, "kernel", "ice 0000:3b:00.1 ens1f1: NIC Link is Down"),
                  ("2026-11-09T%s:00:01+00:00" % hour, "kernel",
                   "bond-mgmt: (slave ens1f1): link status definitely down, disabling slave"),
                  ("2026-11-09T%s:00:09+00:00" % hour, "kernel", "ice 0000:3b:00.1 ens1f1: NIC Link is up 25 Gbps Full Duplex")]
    flaps = parse_journal(blocks(journal(lines=lines), size=4096))["journal_link_flaps"]
    assert flaps["ens1f1"]["downs"] == 2  # below host_link_flaps_warn (3)
    assert flaps["ens1f1"]["last"].startswith("2026-11-09T11:00:0")
    # a slave seen by bonding only (driver without link lines) is still counted
    only_bond = [("2026-11-09T10:00:00+00:00", "kernel", "bond0: (slave eno2): link status definitely down, disabling slave")]
    assert parse_journal(blocks(journal(lines=only_bond), size=4096))["journal_link_flaps"]["eno2"]["downs"] == 1


def test_a_failing_streamed_parser_is_recorded_and_the_rest_of_the_archive_kept():
    files = supportconfig_files()
    files["messages.txt"] = journal(lines=STORAGE_LINES)
    files["boot.txt"] = boot_dmesg(FW_LINES)

    def broken(blocks):
        next(blocks)
        raise ValueError("unexpected journal layout")
    sc = read_supportconfig(txz(files), streamed={"messages.txt": broken, "boot.txt": parse_boot})
    assert "messages.txt" not in sc.streamed and "qede" in sc.streamed["boot.txt"]["boot_nic_firmware"]
    assert "etc.txt" in sc.files and "systemd.txt" in sc.files
    assert [(c, m.split(":")[0]) for c, m in sc.problems] == [("host_files_unreadable", "messages.txt parser failed")]
    f = parse_supportconfig(sc)
    assert "storage_events" not in f and f["sections"]["journal"] is False and f["cpu_model"]


def test_a_failing_section_parser_keeps_the_other_host_facts(monkeypatch):
    def broken(sc):
        raise IndexError("list index out of range")
    monkeypatch.setattr(nodes, "parse_smart_details", broken)
    files = supportconfig_files()
    files["basic-health-check.txt"] = basic_health()
    tree = nodes.NodeTree("node-a")
    data = txz(files)
    tree.add("scc/scc_supportconfig_node-a-AbCd.txz", len(data), lambda: __import__("io").BytesIO(data))
    facts, errors = read_node(tree, "2026-11-26T07:00:00Z")
    assert "supportconfig" in facts["bundle_parts"] and facts["cpu_model"] and facts["filesystems"]
    assert "smart_disks" not in facts
    assert [e["code"] for e in errors] == ["host_files_unreadable"]
    assert "SMART details parser failed: IndexError" in errors[0]["message"]


def test_a_failing_kernel_log_parser_keeps_the_supportconfig(monkeypatch):
    def broken(*a, **kw):
        raise KeyError("x")
    monkeypatch.setattr(nodes, "parse_kernel_log", broken)
    tree = nodes.NodeTree("node-a")
    data = txz(supportconfig_files())
    tree.add("scc/scc_supportconfig_node-a-AbCd.txz", len(data), lambda: __import__("io").BytesIO(data))
    log = kernel_log([]).encode()
    tree.add("logs/kernel.log", len(log), lambda: __import__("io").BytesIO(log))
    facts, errors = read_node(tree, "2026-11-26T07:00:00Z")
    assert facts["cpu_model"] and "kernel_events" not in facts and "kernel log" not in facts["bundle_parts"]
    assert "kernel log parser failed: KeyError" in errors[0]["message"]


def test_an_unexpected_failure_reading_one_node_does_not_stop_the_others(tmp_path, monkeypatch):
    for host in ("node-a", "node-b"):
        oem = tmp_path / "nodes" / host / "configs" / "oem"
        oem.mkdir(parents=True)
        (oem / "90_multipath.yaml").write_text("name: multipath settings\n")
    real = nodes.oem_categories

    def flaky(text):
        if flaky.calls == 0:
            flaky.calls += 1
            raise TypeError("unexpected")
        return real(text)
    flaky.calls = 0
    monkeypatch.setattr(nodes, "oem_categories", flaky)
    hosts, errors = nodes.load_bundle_hosts(str(tmp_path), workers=1)
    assert set(hosts) == {"node-a", "node-b"}
    assert sum(1 for h in hosts.values() if h.get("oem_files")) == 1
    assert [e["code"] for e in errors] == ["host_files_unreadable"] and "TypeError" in errors[0]["message"]


def test_nic_firmware_of_the_last_boot_only(monkeypatch):
    # the journal spans two boots: the card was updated in between
    old = "qede 37:00.00: Storm FW 8.50.0.0, Management FW 8.60.0.0 [MBI 8.60.1] [eth0]"
    new = FW_LINES[0]
    lines = ["2026-11-01T08:00:00+00:00 node-a kernel: Linux version 6.4.0-150600.23-default (geeko@buildhost)",
             "2026-11-01T08:00:05+00:00 node-a kernel: " + old,
             "2026-11-15T09:00:00+00:00 node-a kernel: Linux version 6.4.0-150600.23-default (geeko@buildhost)",
             "2026-11-15T09:00:05+00:00 node-a kernel: " + new]
    for chunk in (nodes.KERNEL_CHUNK, 150):  # one block, then one line or so per block
        monkeypatch.setattr(nodes, "KERNEL_CHUNK", chunk)
        fw = parse_journal(blocks(journal(lines=lines), size=64))["journal_nic_firmware"]
        assert fw == {"qede": {"Storm FW 8.59.1.0, Management FW 8.65.7.0": 1}}, chunk


def test_read_node_takes_the_firmware_of_boot_txt_over_older_logs():
    files = supportconfig_files()
    files["boot.txt"] = boot_dmesg(FW_LINES[:1])
    tree = nodes.NodeTree("node-a")
    data = txz(files)
    tree.add("scc/scc_supportconfig_node-a-AbCd.txz", len(data), lambda: __import__("io").BytesIO(data))
    # the kernel log still holds the probe lines of the previous boot, older firmware
    log = kernel_log(["Nov 01 08:00:00.000001 node-a kernel: Linux version 6.4.0-150600.23-default",
                      "Nov 01 08:00:05.000001 node-a kernel: qede 37:00.00: Storm FW 8.50.0.0, Management FW "
                      "8.60.0.0 [MBI 8.60.1] [eth0]"]).encode()
    tree.add("logs/kernel.log", len(log), lambda: __import__("io").BytesIO(log))
    facts, _ = read_node(tree, "2026-11-26T07:00:00Z")
    assert facts["nic_firmware"] == {"qede": {"Storm FW 8.59.1.0, Management FW 8.65.7.0": 1}}


def test_smart_leaves_out_mixed_case_san_vendors_and_raid_logical_volumes():
    f = _facts(**{"fs-smartmon.txt": smartmon({"sda": HPE_LOGICAL, "sdb": TRUENAS_LUN, "sdc": SAN_LUN,
                                               "nvme0n1": smart_nvme(spare=5, spare_threshold=10)})})
    assert [d["device"] for d in f["smart_disks"]] == ["nvme0n1"]
    assert (f["smart_san"], f["smart_logical"]) == (2, 1)
    nvme = f["smart_disks"][0]
    assert (nvme["available_spare"], nvme["available_spare_threshold"]) == (5, 10)


def test_stuck_processes_leave_out_supportconfig_and_its_children():
    scc = "root        5500    5400  1.0  0.0  20000  9000 S    00:00:02 /bin/bash /sbin/supportconfig -A"
    child = "root        5555    5500  0.0  0.0   8000  2000 D    00:00:00 /usr/bin/lsblk -i -o NAME,KNAME"
    grandchild = "root        5600    5555  0.0  0.0   8000  2000 D    00:00:00 /usr/sbin/smartctl --all /dev/sdc"
    worker = "root        4242       2  0.0  0.0      0     0 D    00:00:01 [kworker/u96:2+flush-254:3]"
    ps = [child, grandchild, worker,
          "root        5700       1  0.0  0.0   8000  2000 D    00:00:00 /usr/lib/supportconfig/resources/scc-collect"]
    p = _facts(**{"basic-health-check.txt": basic_health(ps_rows=ps, ps_all=[scc, child, grandchild, worker])})[
        "stuck_processes"]
    assert (p["d"], p["d_cmds"], p["ignored"]) == (1, ["[kworker/u96:2+flush-254:3]"], 3)
