"""Host data of a support bundle: supportconfig parsing, safe archive reading, kernel log, OEM."""
import io
import os
import zipfile

import pytest

from harvester_reports.sources import nodes
from harvester_reports.sources.nodes import (SupportConfig, UnsafeArchive, load_bundle_hosts, parse_iscsi,
                                             parse_kernel_log, parse_lsblk, parse_multipath, parse_reserved,
                                             parse_supportconfig, read_supportconfig, safe_name)
from hostdata import PURE_MULTIPATH, kernel_log, lsblk, section, supportconfig_files, txz


def facts(**kw):
    return parse_supportconfig(read_supportconfig(txz(supportconfig_files(**kw))))


def test_sections_are_indexed_by_their_command_header():
    sc = SupportConfig(supportconfig_files())
    assert "Model name" in sc.section("hardware.txt", "/bin/lscpu")
    assert sc.section("hardware.txt", "/proc/cpuinfo") is None
    assert sc.section("memory.txt", "/sbin/sysctl -a", prefix=True).startswith("vm.swappiness")


def test_supportconfig_facts():
    f = facts(numa=2, swap_kib=1048576, thp="madvise")
    assert f["cpu_model"].startswith("Intel(R) Xeon(R) Gold 6100")
    assert (f["sockets"], f["cores_per_socket"], f["threads_per_core"], f["threads"]) == (2, 8, 2, 32)
    assert f["numa_nodes"] == 2 and f["numa_cpus"] == [16, 16]
    assert f["swap_total_gib"] == 1.0 and f["thp"] == "madvise" and f["meminfo_total_gib"] == 256.0
    assert "vmx" in f["cpu_flags"]
    assert f["iscsi_initiator"] == "iqn.1996-04.de.suse:01:aaaa0001"
    assert f["iscsi_sessions"] == {"iqn.2010-06.com.example:array.1": 4}
    assert f["iscsi_node_paths"] == {"iqn.2010-06.com.example:array.1": 4}
    assert f["iscsi_timeouts"]["node.session.timeo.replacement_timeout"] == "120"
    pure = f["multipath"]["devices"][0]
    assert pure["vendor"] == "PURE" and pure["no_path_retry"] == "0" and pure["path_selector"] == "service-time 0"
    assert f["multipath"]["defaults"]["find_multipaths"] == "yes"
    assert f["ntp_synchronized"] is True and f["harvester_version"] == "v1.8.2"
    assert [d["names"] for d in f["disks"]] == [["sda"], ["sdb"]]
    assert f["disks"][0]["model"] == "SSD 960GB DEMO" and f["disks"][0]["smart"] == "PASSED"
    assert f["disks"][0]["count"] == 1
    assert f["dm_schedulers"] == {"none": 1}
    assert "governor" not in f  # cpupower not installed in the supportconfig container
    assert f["sections"]["lscpu"] and not f["sections"]["cpupower"]


def test_missing_sections_leave_facts_out():
    files = supportconfig_files()
    del files["hardware.txt"], files["fs-iscsi.txt"]
    f = parse_supportconfig(read_supportconfig(txz(files)))
    assert "cpu_model" not in f and "iscsi_initiator" not in f
    assert f["sections"]["lscpu"] is False and f["sections"]["iscsi"] is False
    assert parse_supportconfig(read_supportconfig(txz(supportconfig_files(multipath=None))))["multipath"] is None


def test_iscsi_sessions_unreadable_but_counted_from_errors():
    files = supportconfig_files()
    err = "\n".join("iSCSI ERROR: Failed to read 'username': permission deny when reading "
                    "'/sys/class/iscsi_session/session%d/username' # x" % i for i in (1, 2, 3)) + \
        "\niscsiadm: No active sessions."
    files["fs-iscsi.txt"] = files["fs-iscsi.txt"].replace(
        files["fs-iscsi.txt"].split("# /sbin/iscsiadm -m session\n")[1].split("\n\n")[0], err)
    f = parse_supportconfig(read_supportconfig(txz(files)))
    assert "iscsi_sessions" not in f and f["iscsi_session_count"] == 3


def test_parse_iscsi_excludes_longhorn_targets_from_sessions_and_node_records():
    # A Longhorn v1 volume is its own local iSCSI session (one per node where it is attached), not
    # a storage-array path: mixed with a real array target, only the array one should remain.
    array, longhorn = "iqn.2010-06.com.example:array.1", "iqn.2019-10.io.longhorn:pvc-1111-2222"
    sessions = "\n".join(["tcp: [1] 192.0.2.10:3260,1 %s (non-flash)" % array,
                         "tcp: [2] 192.0.2.11:3260,1 %s (non-flash)" % array,
                         "tcp: [3] 127.0.0.1:3260,1 %s (non-flash)" % longhorn])
    node_records = "\n".join(["192.0.2.10:3260,4294967295 %s" % array,
                              "192.0.2.11:3260,4294967295 %s" % array,
                              "127.0.0.1:3260,4294967295 %s" % longhorn])
    sc = SupportConfig({"fs-iscsi.txt": section("/sbin/iscsiadm -m session", sessions) +
                        section("/sbin/iscsiadm -m node", node_records)})
    out = parse_iscsi(sc)
    assert out["iscsi_sessions"] == {array: 2}
    assert out["iscsi_node_paths"] == {array: 2}


def test_parse_iscsi_only_longhorn_targets_reads_as_no_sessions():
    longhorn = "iqn.2019-10.io.longhorn:pvc-3333-4444"
    sessions = "tcp: [1] 127.0.0.1:3260,1 %s (non-flash)" % longhorn
    sc = SupportConfig({"fs-iscsi.txt": section("/sbin/iscsiadm -m session", sessions)})
    out = parse_iscsi(sc)
    assert out["iscsi_sessions"] == {}  # sessions were readable, just none of them an array target


def test_lsblk_keeps_a_model_with_spaces_in_one_cell():
    disks, dm = parse_lsblk(lsblk([("nvme0n1", "nvme0n1", "Demo NVMe 3.84TB", "3.5T", 0, "none"),
                                   ("sdc", "sdc", "HDD 8TB", "7.3T", 1, "bfq")]))
    assert disks[0]["model"] == "Demo NVMe 3.84TB" and disks[0]["rotational"] is False
    assert disks[1]["rotational"] is True and disks[1]["scheduler"] == "bfq"
    assert parse_lsblk("") == ([], {})


def test_disks_are_grouped_by_model_rotational_and_scheduler():
    from harvester_reports.sources.nodes import group_disks
    paths = [{"name": "sd%s" % c, "model": "FlashArray", "size": "1T", "rotational": False, "scheduler": "none",
              "smart": ""} for c in "bcdefgh"]
    local = {"name": "sda", "model": "SSD", "size": "1T", "rotational": False, "scheduler": "none", "smart": "FAILED"}
    groups = group_disks(paths + [local])
    assert [(g["model"], g["count"], len(g["names"])) for g in groups] == [("FlashArray", 7, 5), ("SSD", 1, 1)]
    assert groups[1]["smart"] == "FAILED"


def test_long_member_names_in_pax_headers_are_read():
    files = supportconfig_files()
    data = txz({"hardware.txt": files["hardware.txt"]}, prefix="scc_supportconfig_" + "x" * 120)
    assert "hardware.txt" in read_supportconfig(data).files


def test_multipath_parser_reads_defaults_devices_and_exceptions():
    mp = parse_multipath('blacklist_exceptions {\n device {\n  vendor "PURE"\n }\n}\n' + PURE_MULTIPATH)
    assert mp["blacklist_exceptions"] == [{"vendor": "PURE"}]
    assert mp["devices"][0]["hardware_handler"] == "1 alua"
    assert mp["defaults"] == {"polling_interval": "10", "find_multipaths": "yes"}


def test_reserved_resources_file():
    text = '# Note\nkubelet-arg+:\n  - "system-reserved=cpu=520m"\n  - "kube-reserved=cpu=780m,memory=1Gi"\n'
    assert parse_reserved(text) == {"system-reserved": "cpu=520m", "kube-reserved": "cpu=780m,memory=1Gi"}


def test_kernel_log_events_window_and_clocksource():
    log = kernel_log([
        "Nov 13 13:23:38.325882 host kernel: Buffer I/O error on dev dm-60, logical block 0, async page read",
        "Nov 13 13:24:00.000000 host kernel: Buffer I/O error on dev dm-61, logical block 0, async page read",
        "Nov 14 02:00:00.000000 host kernel: Out of memory: Killed process 4242 (qemu-system-x86)",
        "Nov 14 02:00:01.000000 host kernel: INFO: task kworker:1 blocked for more than 120 seconds.",
        "Nov 15 03:00:00.000000 host kernel: mce: [Hardware Error]: Machine check events logged",
        "Nov 15 03:00:01.000000 host kernel: sd 1:0:0:1: [sdx] access beyond end of device",
        "Dec 30 03:00:01.000000 host kernel: clocksource: timekeeping watchdog: Marking clocksource 'tsc' as unstable",
    ])
    out = parse_kernel_log(io.StringIO(log), "2026-11-26T07:07:50Z")
    ev = out["kernel_events"]
    assert ev["io_error"] == {"count": 2, "first": "2026-11-13T13:23:38Z", "last": "2026-11-13T13:24:00Z",
                              "devices": {"dm-60": 1, "dm-61": 1}}
    assert ev["oom_kill"]["count"] == 1 and ev["hung_task"]["count"] == 1 and ev["mce"]["count"] == 1
    assert ev["beyond_end"]["count"] == 1 and ev["beyond_end"]["devices"] == {"sdx": 1}  # not also an I/O error
    assert ev["clocksource_unstable"]["first"] == "2025-12-30T03:00:01Z"  # December before a November capture
    assert out["clocksource"] == "tsc"
    assert out["kernel_log_window"] == ["2025-12-30T03:00:01Z", "2026-11-07T15:42:29Z"]  # first and last lines


def test_kernel_log_io_error_device_is_the_top_level_disk():
    log = kernel_log([
        "Nov 13 13:23:38.000000 host kernel: Buffer I/O error on dev sda1, logical block 0, async page read",
        "Nov 13 13:23:39.000000 host kernel: Buffer I/O error on dev sda1, logical block 1, async page read",
        "Nov 13 13:23:40.000000 host kernel: blk_update_request: critical medium error, dev sdb, sector 12 op "
        "0x0:(READ) flags 0x0 phys_seg 1 prio class 0",
        "Nov 13 13:23:41.000000 host kernel: JBD2: I/O error when updating journal superblock for dm-5-8.",
    ])
    ev = parse_kernel_log(io.StringIO(log), "2026-11-26T07:07:50Z")["kernel_events"]
    # sda1 (a partition) rolls up to sda; the JBD2 line still counts but names no device
    assert ev["io_error"]["count"] == 4 and ev["io_error"]["devices"] == {"sda": 2, "sdb": 1}


def test_unsafe_member_names_are_refused():
    assert not safe_name("/etc/passwd") and not safe_name("a/../../b") and not safe_name("C:/x")
    assert safe_name("scc_x/hardware.txt")
    for bad in ("../evil.txt", "/abs/evil.txt", "scc/../../evil.txt"):
        with pytest.raises(UnsafeArchive, match="unsafe"):
            read_supportconfig(txz(supportconfig_files(), extra=[(bad, b"x")]))


def test_archive_size_cap(monkeypatch):
    data = txz(supportconfig_files())
    monkeypatch.setattr(nodes, "MAX_ARCHIVE", 10)
    with pytest.raises(UnsafeArchive, match="archive above"):
        read_supportconfig(data)


def test_garbage_archive_is_unreadable_not_a_crash():
    with pytest.raises(UnsafeArchive, match="unreadable"):
        read_supportconfig(b"not an archive at all")


def test_unwanted_members_are_never_kept():
    sc = read_supportconfig(txz(supportconfig_files()))
    assert "boot.txt" not in sc.files and "hardware.txt" in sc.files


def _node_dir(root, host, scc=True, oem=True, log=True):
    base = os.path.join(root, "nodes", host)
    if scc:
        os.makedirs(os.path.join(base, "scc"))
        with open(os.path.join(base, "scc", "scc_supportconfig_%s-AbCd.txz" % host), "wb") as fh:
            fh.write(txz(supportconfig_files(host=host)))
    if oem:
        os.makedirs(os.path.join(base, "configs", "oem"))
        for name, text in (("91-vendor-udev.yaml", "stages:\n  initramfs:\n  - files:\n    - path: /etc/udev/rules.d/99-x.rules\n"),
                           ("harvester.config", "token: secret-never-read\n"),
                           ("99_settings.yaml", "anything")):
            with open(os.path.join(base, "configs", "oem", name), "w") as fh:
                fh.write(text)
        os.makedirs(os.path.join(base, "configs", "etc", "rancher", "rke2", "config.yaml.d"))
        with open(os.path.join(base, "configs", "etc", "rancher", "rke2", "config.yaml.d",
                               "99-z00-harvester-reserved-resources.yaml"), "w") as fh:
            fh.write('kubelet-arg+:\n  - "system-reserved=cpu=520m"\n')
    if log:
        os.makedirs(os.path.join(base, "logs"))
        with open(os.path.join(base, "logs", "kernel.log"), "w") as fh:
            fh.write(kernel_log())
    os.makedirs(os.path.join(root, "yamls"), exist_ok=True)


def test_bundle_directory_hosts(tmp_path):
    _node_dir(str(tmp_path), "node-a")
    _node_dir(str(tmp_path), "node-b", scc=False)
    hosts, errors = load_bundle_hosts(str(tmp_path), "2026-11-26T07:07:50Z")
    assert errors == []
    a, b = hosts["node-a"], hosts["node-b"]
    assert a["cpu_model"].startswith("Intel") and a["clocksource"] == "tsc"
    assert a["oem_files"] == [{"name": "91-vendor-udev.yaml", "categories": ["udev"]}]
    assert a["kubelet_reserved"] == {"system-reserved": "cpu=520m"}
    assert a["bundle_parts"] == ["supportconfig", "kernel log", "OEM files"]
    assert "cpu_model" not in b and b["bundle_parts"] == ["kernel log", "OEM files"]
    assert "secret-never-read" not in repr(hosts)


def test_zipped_bundle_with_nested_node_zips(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("node-a/scc/scc_supportconfig_node-a-x.txz", txz(supportconfig_files()))
        z.writestr("node-a/logs/kernel.log", kernel_log())
        z.writestr("../escape/logs/kernel.log", "x")
    outer = tmp_path / "sb.zip"
    with zipfile.ZipFile(str(outer), "w") as z:
        z.writestr("supportbundle_x/yamls/cluster/v1/nodes.yaml", "items: []\n")
        z.writestr("supportbundle_x/nodes/node-a.zip", inner.getvalue())
        z.writestr("supportbundle_x/nodes/sub/node-b/logs/kernel.log", kernel_log())
    hosts, errors = load_bundle_hosts(str(outer), "2026-11-26T07:07:50Z")
    assert sorted(hosts) == ["node-a", "node-b"]
    assert hosts["node-a"]["threads"] == 32 and hosts["node-b"]["clocksource"] == "tsc"
    assert [e["code"] for e in errors] == ["host_files_unsafe"]


def test_corrupt_supportconfig_is_a_partial_error(tmp_path):
    base = tmp_path / "nodes" / "node-a" / "scc"
    base.mkdir(parents=True)
    (base / "scc_supportconfig_node-a-x.txz").write_bytes(b"garbage")
    (tmp_path / "yamls").mkdir()
    hosts, errors = load_bundle_hosts(str(tmp_path))
    assert hosts["node-a"]["bundle_parts"] == []
    assert errors[0]["code"] == "host_files_unreadable" and errors[0]["target"] == "node-a"


# --- kernel logs read from a bundle directory: bounded, regular files only -------------------

def _tree(files):
    """A NodeTree from {rel: (recorded size, bytes)}."""
    tree = nodes.NodeTree("node-a")
    for rel, (size, data) in files.items():
        tree.add(rel, size, lambda data=data: io.BytesIO(data))
    return tree


IO_LINE = b"Nov 22 10:00:00.000001 node-a kernel: blk_update_request: I/O error, dev sdb, sector 0\n"


def test_kernel_log_symlink_and_fifo_are_skipped_not_followed(tmp_path):
    _node_dir(str(tmp_path), "node-a", scc=False, oem=False, log=False)
    logs = tmp_path / "nodes" / "node-a" / "logs"
    logs.mkdir(parents=True)
    secret = tmp_path / "outside.txt"
    secret.write_bytes(IO_LINE * 3)
    os.symlink(str(secret), str(logs / "kernel.log"))
    os.mkfifo(str(logs / "kernel.log.1"))  # opening it would block the audit
    hosts, errors = load_bundle_hosts(str(tmp_path), "2026-11-26T07:07:50Z")
    assert "kernel_events" not in hosts.get("node-a", {})
    unsafe = [e for e in errors if e["code"] == "host_files_unsafe"]
    assert len(unsafe) == 2 and all("not a regular file" in e["message"] for e in unsafe)


def test_kernel_log_is_read_up_to_its_recorded_size_only():
    data = kernel_log().encode() + IO_LINE * 5
    facts, errors = nodes.read_node(_tree({"logs/kernel.log": (len(kernel_log()), data)}), "2026-11-26T07:07:50Z")
    assert errors == [] and facts["kernel_events"] == {}


def test_a_log_without_newlines_is_cut_and_the_buffer_stays_bounded(monkeypatch):
    monkeypatch.setattr(nodes, "KERNEL_CHUNK", 64 * 1024)
    monkeypatch.setattr(nodes, "MAX_LINE", 16 * 1024)
    pieces = [b"x" * 4096] * 1024 + [b"\n" + IO_LINE]  # 4 MiB on one line, then an event
    sizes = [end for block, end in nodes._chunks(iter(pieces))]
    assert max(sizes) <= 64 * 1024 + 16 * 1024 + 4096 + 1
    out = parse_kernel_log(iter(pieces), "2026-11-26T07:07:50Z")
    assert out["kernel_events"]["io_error"]["count"] == 1


def test_oversized_current_kernel_log_is_an_error_and_marks_the_log_incomplete(monkeypatch):
    monkeypatch.setattr(nodes, "MAX_KERNEL_LOG", 1000)
    rotated = kernel_log().encode()
    facts, errors = nodes.read_node(_tree({"logs/kernel.log": (5000, b"x" * 5000),
                                           "logs/kernel.log.1": (len(rotated), rotated)}), "2026-11-26T07:07:50Z")
    assert [e["code"] for e in errors] == ["host_files_too_large"] and "logs/kernel.log " in errors[0]["message"]
    assert facts["kernel_events"] == {} and "kernel.log" in facts["kernel_log_incomplete"]
    assert "kernel log" in facts["bundle_parts"]
    facts, errors = nodes.read_node(_tree({"logs/kernel.log": (5000, b"x" * 5000)}), "2026-11-26T07:07:50Z")
    assert "kernel_events" not in facts and "kernel log" not in facts["bundle_parts"]
    assert facts["kernel_log_incomplete"]


def test_rotated_logs_without_the_current_one_are_incomplete():
    rotated = kernel_log().encode()
    facts, errors = nodes.read_node(_tree({"logs/kernel.log.1": (len(rotated), rotated)}), "2026-11-26T07:07:50Z")
    assert errors == [] and "absent" in facts["kernel_log_incomplete"]


# --- supportconfig archive: extended headers, size limits, partial reads ---------------------

from hostdata import pax_records, raw_txz, tar_header, tar_member  # noqa: E402

HW = supportconfig_files()["hardware.txt"].encode()
MEM = supportconfig_files()["memory.txt"].encode()


def test_gnu_long_name_and_long_link_headers_keep_the_stream_in_sync():
    long_dir = "scc_supportconfig_" + "y" * 150
    data = raw_txz(tar_member("././@LongLink", (long_dir + "/hardware.txt").encode() + b"\0", b"L"),
                   tar_member("trunc", HW),
                   tar_member("././@LongLink", b"/" + b"z" * 300 + b"\0", b"K"),
                   tar_member(long_dir[:90] + "/link", b"", b"2"),
                   tar_member("scc/memory.txt", MEM))
    sc = read_supportconfig(data)
    assert sorted(sc.files) == ["hardware.txt", "memory.txt"] and sc.problems == []


def test_pax_size_overrides_the_header_size():
    data = raw_txz(tar_member("pax", pax_records(path="scc/boot.txt", size=len(HW)), b"x"),
                   tar_member("short", HW, header_size=0),
                   tar_member("pax", pax_records(path="scc/" + "q" * 200 + "=a\nb/hardware.txt"), b"x"),
                   tar_member("short", HW),
                   tar_member("scc/memory.txt", MEM))
    sc = read_supportconfig(data)
    assert sc.files["hardware.txt"] == HW.decode() and "memory.txt" in sc.files


def test_negative_or_malformed_sizes_are_refused():
    negative = b"\xff" * 11 + b"\x00"  # base-256 encoding of a negative number
    with pytest.raises(UnsafeArchive, match="negative"):
        read_supportconfig(raw_txz(tar_header("scc/hardware.txt", 0, size_field=negative)))
    for bad in ("-5", "abc"):
        with pytest.raises(UnsafeArchive, match="size"):
            read_supportconfig(raw_txz(tar_member("pax", pax_records(size=bad), b"x"), tar_member("scc/hardware.txt", HW)))


def test_one_oversized_member_is_skipped_and_the_rest_kept():
    files = supportconfig_files()
    files["hardware.txt"] += "x" * 50000
    sc = read_supportconfig(txz(files), max_member=40000)
    assert "hardware.txt" not in sc.files and "memory.txt" in sc.files and "systemd.txt" in sc.files
    assert sc.problems == [("host_files_too_large", "supportconfig member hardware.txt above the 40000 byte limit, "
                                                    "skipped")]


def test_decompression_budget_stops_the_archive_and_keeps_what_was_read():
    bomb = b"\0" * (16 * 1024 * 1024)
    data = raw_txz(tar_member("scc/hardware.txt", HW), tar_member("scc/boot.txt", bomb), tar_member("scc/memory.txt", MEM))
    sc = read_supportconfig(data, max_total=6 * 1024 * 1024)
    assert "hardware.txt" in sc.files and "memory.txt" not in sc.files
    assert sc.problems[0][0] == "host_files_too_large" and "decompressed" in sc.problems[0][1]
    assert "memory.txt" in read_supportconfig(data).files


def test_member_count_limit_keeps_what_was_read():
    sc = read_supportconfig(txz(supportconfig_files()), max_members=2)
    assert list(sc.files) == ["basic-environment.txt"] and "more than 2 members" in sc.problems[0][1]


def test_partial_archive_problems_reach_the_node_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(nodes, "MAX_MEMBER", 500)
    _node_dir(str(tmp_path), "node-a", oem=False, log=False)
    hosts, errors = load_bundle_hosts(str(tmp_path))
    assert "supportconfig" in hosts["node-a"]["bundle_parts"] and "cpu_model" not in hosts["node-a"]
    assert hosts["node-a"]["ntp_synchronized"] is True
    assert {e["code"] for e in errors} == {"host_files_too_large"} and all(e["target"] == "node-a" for e in errors)


def _zipped_bundle(path, hosts):
    with zipfile.ZipFile(str(path), "w") as z:
        z.writestr("supportbundle_x/yamls/cluster/v1/nodes.yaml", "items: []\n")
        for h in hosts:
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as zi:
                zi.writestr("%s/logs/kernel.log" % h, kernel_log())
            z.writestr("supportbundle_x/nodes/%s.zip" % h, inner.getvalue())


def test_nested_node_zips_are_loaded_one_at_a_time(tmp_path, monkeypatch):
    _zipped_bundle(tmp_path / "sb.zip", ["node-a", "node-b", "node-c"])
    log, real_open, real_read = [], nodes._open_nested_zip, nodes.read_node
    monkeypatch.setattr(nodes, "_open_nested_zip", lambda data, label, errors: log.append("open") or
                        real_open(data, label, errors))
    monkeypatch.setattr(nodes, "read_node", lambda tree, capture: log.append("read") or real_read(tree, capture))
    hosts, errors = load_bundle_hosts(str(tmp_path / "sb.zip"), workers=1)
    assert sorted(hosts) == ["node-a", "node-b", "node-c"] and errors == []
    assert log == ["open", "read"] * 3


def test_node_workers_default_and_override(monkeypatch):
    monkeypatch.delenv("HARVESTER_REPORTS_NODE_WORKERS", raising=False)
    assert nodes._workers(None) == nodes.WORKERS <= 3
    monkeypatch.setenv("HARVESTER_REPORTS_NODE_WORKERS", "1")
    assert nodes._workers(None) == 1 and nodes._workers(5) == 5
    monkeypatch.setenv("HARVESTER_REPORTS_NODE_WORKERS", "lots")
    assert nodes._workers(None) == nodes.WORKERS and nodes._workers(0) == 1


# --- multipath drop-ins ------------------------------------------------------------------------

LONGHORN_DROPIN = 'blacklist {\n  device {\n    vendor "IET"\n    product "VIRTUAL-DISK"\n  }\n}\n'


def _etc(*sections):
    from hostdata import section
    return "".join(section(head, body, conf=True) for head, body in sections)


def test_multipath_drop_ins_are_merged_after_multipath_conf_in_name_order():
    files = supportconfig_files()
    queue = 'devices {\n  device {\n    vendor "PURE"\n    product "FlashArray"\n    no_path_retry queue\n  }\n}\n'
    files["etc.txt"] = _etc(("/etc/multipath/conf.d/99-longhorn.conf", LONGHORN_DROPIN),
                            ("/etc/multipath/conf.d/50-site.conf", queue + "defaults {\n  polling_interval 5\n}\n"),
                            ("/etc/multipath.conf", PURE_MULTIPATH),
                            ("/etc/multipath/conf.d/notes.txt", queue.replace("queue", "fail")))
    mp = parse_supportconfig(read_supportconfig(txz(files)))["multipath"]
    assert mp["files"] == ["/etc/multipath.conf", "/etc/multipath/conf.d/50-site.conf",
                           "/etc/multipath/conf.d/99-longhorn.conf"]
    assert len(mp["devices"]) == 1 and mp["devices"][0]["no_path_retry"] == "queue"
    assert mp["devices"][0]["path_selector"] == "service-time 0"  # kept from multipath.conf
    assert mp["defaults"] == {"polling_interval": "5", "find_multipaths": "yes"}


def test_drop_ins_without_multipath_conf():
    files = supportconfig_files()
    files["etc.txt"] = _etc(("/etc/multipath.conf", "File not found"),
                            ("/etc/multipath/conf.d/99-longhorn.conf", LONGHORN_DROPIN))
    mp = parse_supportconfig(read_supportconfig(txz(files)))["multipath"]
    assert mp["files"] == ["/etc/multipath/conf.d/99-longhorn.conf"] and mp["devices"] == []


# --- cpupower ----------------------------------------------------------------------------------

IDLE_INFO = """CPUidle driver: intel_idle
CPUidle governor: menu
analyzing CPU 0:

Number of idle states: 4
Available idle states: POLL C1 C1E C6
POLL:
Flags/Description: CPUIDLE CORE POLL IDLE
Latency: 0
Usage: 1000
Duration: 2000
C1:
Flags/Description: MWAIT 0x00
Latency: 2
Usage: 3000
Duration: 4000
C1E (DISABLED) :
Flags/Description: MWAIT 0x01
Latency: 10
Usage: 0
Duration: 0
C6:
Flags/Description: MWAIT 0x20
Latency: 133
Usage: 5
Duration: 6
analyzing CPU 1:
C9:
Latency: 1
"""
FREQ_INFO = """analyzing CPU 0:
  driver: intel_pstate
  CPUs which run at the same hardware frequency: 0
  available cpufreq governors: performance powersave
  current policy: frequency should be within 1000 MHz and 3.70 GHz.
                  The governor "powersave" may decide which speed to use
                  within this range.
"""


def test_cpupower_idle_info_disabled_marker_on_the_state_line():
    from harvester_reports.sources.nodes import parse_cpupower
    out = parse_cpupower(FREQ_INFO, IDLE_INFO)
    assert out == {"governor": "powersave", "cpufreq_driver": "intel_pstate", "cstates": ["POLL", "C1", "C6"]}
    disabled_line = "C1:\nLatency: 2\nDisabled: no\nC6:\nLatency: 133\nDisabled: yes\n"
    assert parse_cpupower(None, disabled_line) == {"cstates": ["C1"]}
    assert parse_cpupower("ERROR: Command not found or not executable", "ERROR: Command not found") == {}
    assert parse_cpupower("", "analyzing CPU 0:\nNumber of idle states: 0\n") == {}
