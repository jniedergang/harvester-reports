"""0.9.0 host rules from the supportconfig data: finding, pass and na for each (synthetic HostRecords)."""
from test_rules_host import CFG, NO_BUNDLE, OK, host, run

DAY = "2026-11-07T15:51:53Z"
CAPTURED = "2026-11-08T07:00:00Z"  # the day after DAY: events of DAY are recent


def events(window_end=CAPTURED, day=DAY, **kinds):
    return {"kinds": {k: {"count": n, "lines": n * 3, "first": day, "last": day, "days": {day[:10]: n}}
                      for k, n in kinds.items()},
            "window": ["2026-11-01T00:00:00Z", window_end], "path_devices": 3}


def captured(at):
    return dict(OK, bundle={"status": "ok", "detail": "supportconfig", "captured_at": at})


def test_storage_path_events_grades_by_evidence():
    hosts = [host("lost", storage_events=events(path_down=4, all_paths_down=1)),
             host("timeout", storage_events=events(iscsi_recovery_timeout=2)),
             host("many", storage_events=events(path_down=8, iscsi_conn_error=3)),
             host("few", storage_events=events(path_down=2, path_reinstated=2)),
             host("evict", storage_events=events(kubelet_eviction=1)),
             host("calm", storage_events=events(path_reinstated=5)),
             host("none", storage_events=events()), host("nobundle", sources=NO_BUNDLE)]
    got, counts = run("HOST-STORAGE-PATH-EVENTS", hosts)
    assert got["lost"][0] == got["timeout"][0] == "critical"
    assert "all paths lost 1 event(s)" in got["lost"][1] and "path down 4 episode(s) on 3 path(s), 12 lines" in got["lost"][1]
    assert got["many"][0] == "warning" and "busiest day 2026-11-07 (11 events)" in got["many"][1]
    assert got["few"][0] == got["evict"][0] == "info"
    assert "reinstated" not in got["few"][1]  # context only, not a failure
    assert "journal 2026-11-01 to 2026-11-08 (7 days)" in got["few"][1]
    assert counts == {"pass": 2, "finding": 5, "na": 1}


def test_storage_path_events_older_than_the_recent_window_are_graded_lower():
    late = "2026-11-26T07:07:50Z"  # DAY is 18 full days before this capture
    hosts = [host("old-lost", storage_events=events(window_end=late, all_paths_down=1), sources=captured(late)),
             host("old-many", storage_events=events(window_end=late, path_down=12), sources=captured(late)),
             host("recent-lost", storage_events=events(all_paths_down=1), sources=captured(CAPTURED))]
    got, _ = run("HOST-STORAGE-PATH-EVENTS", hosts)
    assert got["old-lost"][0] == "warning" and got["recent-lost"][0] == "critical"
    assert got["old-lost"][1].startswith("every path of a LUN lost on 2026-11-07, older than 7 days; all paths lost "
                                         "1 event(s), 3 lines, 2026-11-07 15:51 to 2026-11-07 15:51, 18 day(s) "
                                         "before the capture")
    assert got["old-many"][0] == "info"
    cfg = dict(CFG, host_storage_events_recent_days=30)
    from test_rules_host import RULES
    from harvester_reports.model import ClusterFacts
    findings, _ = RULES["HOST-STORAGE-PATH-EVENTS"].check_fleet([], ClusterFacts(hosts=hosts), cfg)
    assert {f.target: f.severity for f in findings}["old-lost"] == "critical"


def test_link_flaps_threshold_per_interface():
    flap = {"downs": 3, "first": DAY, "last": DAY}
    hosts = [host("a", link_flaps={"ens1f0": flap, "ens1f1": {"downs": 1, "first": DAY, "last": DAY}}),
             host("b", link_flaps={"ens1f0": {"downs": 2, "first": DAY, "last": DAY}}), host("c", link_flaps={}),
             host("d", sources=NO_BUNDLE)]
    got, counts = run("HOST-LINK-FLAPS", hosts)
    assert list(got) == ["a"] and got["a"][1].startswith("1 interface(s) with 3 or more link downs: ens1f0 3 down(s)")
    assert counts == {"pass": 2, "finding": 1, "na": 1}


def test_nic_firmware_skew_against_the_majority():
    q, old = "Storm FW 8.59.1.0, Management FW 8.65.7.0", "Storm FW 8.50.0.0, Management FW 8.60.0.0"
    hosts = [host("a", nic_firmware={"qede": {q: 10}}), host("b", nic_firmware={"qede": {q: 10}}),
             host("c", nic_firmware={"qede": {old: 10}, "mlx5_core": {"16.35.2000": 2}}),
             host("d", nic_firmware={}), host("e"), host("gone", nic_firmware={"qede": {old: 1}}, in_cluster=False)]
    got, counts = run("HOST-NIC-FIRMWARE-SKEW", hosts)
    assert list(got) == ["c"] and got["c"][0] == "info"
    assert got["c"][1] == "qede firmware %s, 2 other node(s) %s" % (old, q)
    assert counts == {"pass": 2, "finding": 1, "na": 3}


def test_filesystem_usage_and_inodes():
    def fs(mount, use, inode=1):
        return {"mount": mount, "device": "/dev/sda5", "type": "ext4", "size": "147G", "use_pct": use, "inode_pct": inode}
    hosts = [host("full", filesystems=[fs("/usr/local", 96), fs("/oem", 1)]),
             host("busy", filesystems=[fs("/var/lib/harvester/defaultdisk", 87)]),
             host("inodes", filesystems=[fs("/usr/local", 20, 90)]), host("ok", filesystems=[fs("/usr/local", 21, 3)]),
             host("unknown")]
    got, counts = run("HOST-FS-FULL", hosts)
    assert got["full"] == ("critical", "/usr/local 96% space used (/dev/sda5, 147G)")
    assert got["busy"][0] == "warning" and got["inodes"] == ("warning", "/usr/local 90% inodes used (/dev/sda5, 147G)")
    assert counts == {"pass": 1, "finding": 3, "na": 1}


def test_disk_health_thresholds_and_unreadable_disks():
    base = {"device": "sda", "model": "SSD DEMO", "serial": "S1", "type": "ata", "health": "PASSED"}
    hosts = [host("worn", smart_disks=[dict(base, wear_pct=85)], smart_unreadable=0),
             host("nvme", smart_disks=[dict(base, type="nvme", critical_warning=4)], smart_unreadable=0),
             host("sectors", smart_disks=[dict(base, pending=2, reallocated=5)], smart_unreadable=1),
             host("hot", smart_disks=[dict(base, temperature_c=70)], smart_unreadable=0),
             host("fine", smart_disks=[dict(base, wear_pct=3, reallocated=0, temperature_c=30)], smart_unreadable=0),
             host("denied", smart_disks=[], smart_unreadable=4, smart_san=0),
             host("san", smart_disks=[], smart_unreadable=0, smart_san=12), host("absent")]
    got, counts = run("HOST-DISK-HEALTH", hosts)
    assert got["worn"] == ("warning", "sda (SSD DEMO, serial S1) 85% of its endurance used")
    assert got["nvme"][0] == "critical" and "critical warning 0x04" in got["nvme"][1]
    assert got["sectors"][0] == "warning" and "2 pending sector(s)" in got["sectors"][1]
    assert "5 reallocated sector(s)" in got["sectors"][1] and "could not read 1 disk(s)" in got["sectors"][1]
    assert got["hot"] == ("warning", "sda (SSD DEMO, serial S1) at 70 C")
    assert counts == {"pass": 2, "finding": 4, "na": 2}
    hosts = [host("few", smart_disks=[dict(base, reallocated=5)], smart_unreadable=0)]
    assert run("HOST-DISK-HEALTH", hosts)[0]["few"][0] == "info"


def test_stuck_processes():
    def ps(d, z=0):
        return {"d": d, "z": z, "d_cmds": ["[kworker/u96:%d]" % i for i in range(d)], "z_cmds": ["x"] * z}
    hosts = [host("many", stuck_processes=ps(3, 1)), host("one", stuck_processes=ps(1)),
             host("z", stuck_processes={"d": 0, "z": 1, "d_cmds": [], "z_cmds": ["[timeout] <defunct>"]}),
             host("ok", stuck_processes=ps(0)), host("unknown")]
    got, counts = run("HOST-STUCK-PROCESSES", hosts)
    assert got["many"][0] == "warning" and got["many"][1].startswith("3 process(es) in D state") and "1 zombie" in got["many"][1]
    assert got["one"][0] == "info"  # one short D state is common (a flush, a probe)
    assert got["z"] == ("info", "1 zombie process(es) at capture: [timeout] <defunct>")
    assert counts == {"pass": 1, "finding": 3, "na": 1}
    from test_rules_host import RULES
    from harvester_reports.model import ClusterFacts
    findings, _ = RULES["HOST-STUCK-PROCESSES"].check_fleet(
        [], ClusterFacts(hosts=[host("one", stuck_processes=ps(1))]), dict(CFG, host_stuck_processes_warn=1))
    assert findings[0].severity == "warning"


def test_the_host_panel_shows_the_supportconfig_data():
    from harvester_reports.report.html import _host_topics
    h = host("a", filesystems=[{"mount": "/usr/local", "device": "/dev/sda5", "type": "ext4", "size": "147G",
                                "use_pct": 21, "inode_pct": 3}],
             smart_disks=[{"device": "sda", "model": "SSD DEMO", "serial": "S1", "health": "PASSED", "wear_pct": 4}],
             smart_unreadable=2, storage_events=events(path_down=4), link_flaps={"ens1f0": {"downs": 3, "last": DAY}},
             nic_firmware={"qede": {"Storm FW 8.59.1.0, Management FW 8.65.7.0": 10}},
             stuck_processes={"d": 1, "z": 0, "d_cmds": ["[kworker/u96:2]"], "z_cmds": []},
             data_sources={"filesystems": ["bundle", "2026-11-26T07:07:50Z"]})
    rows = {label: text for _, items in _host_topics(h) for label, text, _ in items}
    assert rows["Filesystems"] == "/usr/local: 21% of 147G, inodes 3% (/dev/sda5 ext4)"
    assert rows["SMART (local disks)"].startswith("sda: SSD DEMO, serial S1, PASSED, wear % 4")
    assert "2 disk(s) not readable" in rows["SMART (local disks)"]
    assert rows["Storage path events (journal)"].startswith("path_down: 4")
    assert rows["Link downs (logs)"] == "ens1f0: 3, last 2026-11-07T15:51:53"
    assert rows["NIC firmware"] == "qede: Storm FW 8.59.1.0, Management FW 8.65.7.0 (10)"
    assert rows["Processes in D / Z state"] == "D: 1 [kworker/u96:2]"
    assert "Filesystems" not in {label for _, items in _host_topics(host("b")) for label, _, _ in items}


def test_disk_health_nvme_spare_below_threshold_and_raid_logical_volumes_only():
    base = {"device": "nvme0n1", "model": "NVME DEMO", "serial": "N1", "type": "nvme", "health": "PASSED"}
    hosts = [host("spare", smart_disks=[dict(base, available_spare=5, available_spare_threshold=10)],
                  smart_unreadable=0),
             host("spare-ok", smart_disks=[dict(base, available_spare=50, available_spare_threshold=10)],
                  smart_unreadable=0),
             host("raid", smart_disks=[], smart_unreadable=0, smart_san=0, smart_logical=2)]
    got, counts = run("HOST-DISK-HEALTH", hosts)
    assert got["spare"] == ("critical", "nvme0n1 (NVME DEMO, serial N1) available spare 5% below its threshold 10%")
    assert "spare-ok" not in got and "raid" not in got
    assert counts == {"pass": 1, "finding": 1, "na": 1}


def test_storage_events_logged_after_the_bundle_time_are_not_in_the_future():
    # the supportconfig of a node runs after the bundle's start time: its journal can end later
    ev = events(window_end="2026-11-26T07:25:00Z", day="2026-11-26T07:20:00Z", path_down=2)
    ev["window"][0] = "2026-11-26T03:00:00Z"
    got, _ = run("HOST-STORAGE-PATH-EVENTS", [host("a", storage_events=ev, sources=captured("2026-11-26T07:07:50Z"))])
    assert "0 day(s) before the capture" in got["a"][1] and "-1 day" not in got["a"][1]
    assert "journal 2026-11-26 to 2026-11-26 (4 hours)" in got["a"][1]
