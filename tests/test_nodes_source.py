"""Host data of a support bundle: supportconfig parsing, safe archive reading, kernel log, OEM."""
import io
import os
import zipfile

import pytest

from harvester_reports.sources import nodes
from harvester_reports.sources.nodes import (SupportConfig, UnsafeArchive, load_bundle_hosts, parse_kernel_log,
                                             parse_lsblk, parse_multipath, parse_reserved, parse_supportconfig,
                                             read_supportconfig, safe_name)
from hostdata import PURE_MULTIPATH, kernel_log, lsblk, supportconfig_files, txz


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
    assert ev["io_error"] == {"count": 2, "first": "2026-11-13T13:23:38Z", "last": "2026-11-13T13:24:00Z"}
    assert ev["oom_kill"]["count"] == 1 and ev["hung_task"]["count"] == 1 and ev["mce"]["count"] == 1
    assert ev["beyond_end"]["count"] == 1  # not also counted as an I/O error
    assert ev["clocksource_unstable"]["first"] == "2025-12-30T03:00:01Z"  # December before a November capture
    assert out["clocksource"] == "tsc"
    assert out["kernel_log_window"] == ["2025-12-30T03:00:01Z", "2026-11-07T15:42:29Z"]  # first and last lines


def test_unsafe_member_names_are_refused():
    assert not safe_name("/etc/passwd") and not safe_name("a/../../b") and not safe_name("C:/x")
    assert safe_name("scc_x/hardware.txt")
    for bad in ("../evil.txt", "/abs/evil.txt", "scc/../../evil.txt"):
        with pytest.raises(UnsafeArchive, match="unsafe"):
            read_supportconfig(txz(supportconfig_files(), extra=[(bad, b"x")]))


def test_member_and_archive_size_caps(monkeypatch):
    data = txz(supportconfig_files())
    with pytest.raises(UnsafeArchive, match="above"):
        read_supportconfig(data, max_member=100)
    with pytest.raises(UnsafeArchive, match="members"):
        read_supportconfig(data, max_members=2)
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
