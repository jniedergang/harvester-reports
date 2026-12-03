"""Synthetic host data for the tests and the demo fixture: supportconfig files built from the
section headers seen in real support bundles, with invented values only (no customer data)."""
import io
import tarfile

HEADER_CMD = "#==[ Command ]======================================#"
HEADER_CONF = "#==[ Configuration File ]===========================#"
LSBLK = ("/bin/lsblk -i -o 'NAME,KNAME,MAJ:MIN,FSTYPE,LABEL,RO,RM,MODEL,SIZE,OWNER,GROUP,MODE,ALIGNMENT,MIN-IO,"
         "OPT-IO,PHY-SEC,LOG-SEC,ROTA,SCHED,MOUNTPOINT,DISC-ALN,DISC-GRAN,DISC-MAX,DISC-ZERO'")


def section(head, body, conf=False):
    return "%s\n# %s\n%s\n\n" % (HEADER_CONF if conf else HEADER_CMD, head, body.rstrip("\n"))


def lscpu(model="Intel(R) Xeon(R) Gold 6100 CPU @ 2.10GHz", sockets=2, cores=8, threads=2, numa=2,
          flags="fpu vme de pse tsc msr pae mce vmx avx2 avx512f constant_tsc nonstop_tsc"):
    total = sockets * cores * threads
    per = total // numa
    lines = ["Architecture:                            x86_64", "CPU(s):                                  %d" % total,
             "Model name:                              %s" % model,
             "Thread(s) per core:                      %d" % threads, "Core(s) per socket:                      %d" % cores,
             "Socket(s):                               %d" % sockets, "Flags:                                   %s" % flags,
             "NUMA node(s):                            %d" % numa]
    for n in range(numa):
        lines.append("NUMA node%d CPU(s):                       %d-%d" % (n, n * per, n * per + per - 1))
    return "\n".join(lines)


def meminfo(total_kib=268435456, swap_kib=0, huge_total=0, huge_free=0):
    return ("MemTotal:       %d kB\nMemFree:        1000000 kB\nSwapTotal:      %d kB\nSwapFree:       %d kB\n"
            "HugePages_Total:    %d\nHugePages_Free:     %d\nHugepagesize:       2048 kB\n"
            % (total_kib, swap_kib, swap_kib, huge_total, huge_free))


def lsblk(rows):
    """rows: (name, kname, model, size, rota, sched); a name starting with |- or `- is a child."""
    head = ("NAME" + " " * 41 + "KNAME   MAJ:MIN FSTYPE LABEL RO RM MODEL                  SIZE OWNER GROUP MODE       "
            "ALIGNMENT MIN-IO OPT-IO PHY-SEC LOG-SEC ROTA SCHED       MOUNTPOINT DISC-ALN DISC-GRAN DISC-MAX DISC-ZERO")
    cols = {c: head.index(c) for c in ("NAME", "KNAME", "MODEL", "SIZE", "ROTA", "SCHED")}
    out = [head]
    for name, kname, model, size, rota, sched in rows:
        line = [" "] * len(head)

        def put(text, at):
            for i, ch in enumerate(text):
                if at + i < len(line):
                    line[at + i] = ch
                else:
                    line.append(ch)
        put(name, cols["NAME"])
        put(kname, cols["KNAME"])
        put(model, cols["MODEL"])
        put(size.rjust(4), cols["SIZE"] + len("SIZE") - max(len(size), 4))
        put(str(rota), cols["ROTA"] + 3)
        put(sched, cols["SCHED"])
        out.append("".join(line).rstrip())
    return "\n".join(out)


PURE_MULTIPATH = """defaults {
    polling_interval 10
    find_multipaths yes
}
devices {
    device {
        vendor                      "PURE"
        product                     "FlashArray"
        path_selector               "service-time 0"
        hardware_handler            "1 alua"
        path_grouping_policy        group_by_prio
        prio                        alua
        failback                    immediate
        path_checker                tur
        fast_io_fail_tmo            10
        no_path_retry               0
        features                    0
        dev_loss_tmo                600
    }
}
"""


def supportconfig_files(host="node-a", model=None, numa=2, total_kib=268435456, swap_kib=0, thp="always",
                        initiator="iqn.1996-04.de.suse:01:aaaa0001", sessions=4, target="iqn.2010-06.com.example:array.1",
                        multipath=PURE_MULTIPATH, ntp="yes", scheduler="none", smart="PASSED", huge=(0, 0),
                        harvester="v1.8.2"):
    hw = section("/bin/lscpu", lscpu(model=model or "Intel(R) Xeon(R) Gold 6100 CPU @ 2.10GHz", numa=numa))
    hw += section("/proc/cmdline", "BOOT_IMAGE=(loop0)/boot/vmlinuz console=tty1 root=LABEL=COS_STATE panic=0")
    hw += section("cpupower frequency-info", "ERROR: Command not found or not executable")
    mem = section("/proc/meminfo", meminfo(total_kib, swap_kib, *huge))
    mem += section("/sbin/sysctl -a 2>/dev/null | grep ^vm", "vm.swappiness = 60\nvm.overcommit_memory = 1")
    mem += section("/sys/kernel/mm/transparent_hugepage/enabled",
                   " ".join("[%s]" % m if m == thp else m for m in ("always", "madvise", "never")))
    disk = section(LSBLK, lsblk([("sda", "sda", "SSD 960GB DEMO", "894G", 0, scheduler),
                                 ("|-sda1", "sda1", "", "64M", 0, scheduler),
                                 ("sdb", "sdb", "FlashArray", "2T", 0, "mq-deadline"),
                                 ("`-3624a9370000000000000000000000001", "dm-0", "", "2T", 0, "none")]))
    smart_body = "smartctl 7.5\n=== START OF READ SMART DATA SECTION ===\nSMART overall-health self-assessment test result: %s\n" % smart
    smartmon = section("/sbin/smartctl --all /dev/sda", smart_body)
    iscsi = section("/etc/iscsi/initiatorname.iscsi", "InitiatorName=%s" % initiator, conf=True)
    iscsi += section("/etc/iscsi/iscsid.conf", "node.session.timeo.replacement_timeout = 120\n"
                     "node.session.err_timeo.abort_timeout = 15", conf=True)
    lines = ["tcp: [%d] 192.0.2.%d:3260,1 %s (non-flash)" % (i + 1, 10 + i, target) for i in range(sessions)]
    iscsi += section("/sbin/iscsiadm -m session", "\n".join(lines) or "iscsiadm: No active sessions.")
    iscsi += section("/sbin/iscsiadm -m node", "\n".join("192.0.2.%d:3260,4294967295 %s" % (10 + i, target)
                                                         for i in range(sessions)))
    etc = section("/etc/multipath.conf", multipath if multipath is not None else "File not found", conf=True)
    systemd = section("/bin/timedatectl --no-pager status",
                      "               Local time: Thu 2026-11-26 07:21:44 UTC\nSystem clock synchronized: %s\n"
                      "              NTP service: active" % ntp)
    basic = section("/etc/harvester-release.yaml", "harvester: %s\nos: Harvester %s" % (harvester, harvester), conf=True)
    return {"hardware.txt": hw, "memory.txt": mem, "fs-diskio.txt": disk, "fs-smartmon.txt": smartmon,
            "fs-iscsi.txt": iscsi, "etc.txt": etc, "systemd.txt": systemd, "basic-environment.txt": basic,
            "boot.txt": section("/bin/uname -a", "Linux %s 6.12.0-1-default" % host)}


def txz(files, prefix="scc_supportconfig_node-a-AbCdEf", extra=()):
    """A supportconfig archive in memory; extra: (name, bytes) members added as-is."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tf:
        for name, text in sorted(files.items()):
            data = text.encode()
            info = tarfile.TarInfo("%s/%s" % (prefix, name))
            info.size, info.mtime = len(data), 1764000000
            tf.addfile(info, io.BytesIO(data))
        for name, data in extra:
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1764000000
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def kernel_log(events=()):
    """Syslog-style kernel lines, as in logs/kernel.log of a bundle."""
    base = ["Nov 07 15:42:29.821012 localhost kernel: Linux version 6.12.0-1-default",
            "Nov 07 15:42:29.873005 localhost kernel: clocksource: Switched to clocksource tsc-early",
            "Nov 07 15:42:29.904936 localhost kernel: clocksource: Switched to clocksource tsc"]
    return "\n".join(base + list(events)) + "\n"



DEMO_TARGET = "iqn.2010-06.com.purestorage:flasharray.demo0001"
QUEUEING = PURE_MULTIPATH.replace("no_path_retry               0", "no_path_retry               queue")
UDEV_OEM = ("name: vendor udev rules\nstages:\n  initramfs:\n    - files:\n        - path: /etc/udev/rules.d/99-vendor.rules\n"
            "          content: 'ACTION==\"add\", SUBSYSTEM==\"block\", ATTR{queue/scheduler}=\"none\"'\n")
MULTIPATH_OEM = "name: multipath\nstages:\n  initramfs:\n    - commands:\n        - systemctl enable multipathd\n"


def write_demo_nodes(bundle_dir):
    """The host files of the demo fixture bundle (node-a, node-b, node-c; node-d is not collected),
    with a few deliberate anomalies for the host rules and the screenshots."""
    import os
    nodes = {
        "node-a": dict(files=dict(sessions=3), kernel=[], oem=("91-vendor-udev.yaml", "99-multipath.yaml")),
        "node-b": dict(files=dict(swap_kib=4194304, initiator="iqn.1996-04.de.suse:01:aaaa0002"),
                       kernel=["Nov 20 03:12:44.000001 node-b kernel: watchdog: BUG: soft lockup - CPU#3 stuck for 23s!",
                               "Nov 21 08:00:00.000001 node-b kernel: Memory cgroup out of memory: Killed process 4242 "
                               "(qemu-kvm)"],
                       oem=("91-vendor-udev.yaml", "99-multipath.yaml")),
        "node-c": dict(files=dict(model="Intel(R) Xeon(R) Gold 6200 CPU @ 2.50GHz", multipath=QUEUEING,
                                  initiator="iqn.1996-04.de.suse:01:aaaa0003", huge=(512, 512)),
                       kernel=["Nov 22 10:00:00.000001 node-c kernel: blk_update_request: I/O error, dev sdb, sector 0"],
                       oem=("99-multipath.yaml",)),
    }
    for host, spec in nodes.items():
        base = os.path.join(bundle_dir, "nodes", host)
        files = dict(host=host, target=DEMO_TARGET, total_kib=67108864, **spec["files"])
        files.setdefault("initiator", "iqn.1996-04.de.suse:01:aaaa0001")
        sc = supportconfig_files(**files)
        sc["hardware.txt"] = sc["hardware.txt"].replace(lscpu(), lscpu(
            model=files.get("model", "Intel(R) Xeon(R) Gold 6100 CPU @ 2.10GHz"), sockets=1, cores=8, threads=2, numa=2))
        for sub in ("scc", "logs", os.path.join("configs", "oem")):
            os.makedirs(os.path.join(base, sub), exist_ok=True)
        with open(os.path.join(base, "scc", "scc_supportconfig_%s-Demo01.txz" % host), "wb") as fh:
            fh.write(txz(sc, prefix="scc_supportconfig_%s-Demo01" % host))
        with open(os.path.join(base, "logs", "kernel.log"), "w") as fh:
            fh.write(kernel_log(spec["kernel"]))
        for name in spec["oem"]:
            with open(os.path.join(base, "configs", "oem", name), "w") as fh:
                fh.write(UDEV_OEM if "udev" in name else MULTIPATH_OEM)


def demo_node_exporter():
    """Fake node-exporter answers for the demo (the fixture nodes have no address: matched by nodename)."""
    def series(host, device=None, value="1", **labels):
        m = {"instance": host + ":9100"}
        if device:
            m["device"] = device
        m.update(labels)
        return {"metric": m, "value": [0, value]}
    hosts = ("node-a", "node-b", "node-c", "node-d")
    mtu = {"node-a": "9000", "node-b": "9000", "node-c": "1500", "node-d": "9000"}
    return {
        "node_uname_info": [series(h, nodename=h) for h in hosts],
        "node_network_mtu_bytes": [s for h in hosts for s in (series(h, "mgmt-br", "1500"), series(h, "vmnet-br", mtu[h]),
                                                             series(h, "eth1", mtu[h]))],
        "node_network_speed_bytes": [series(h, "eth1", "1250000000" if h != "node-b" else "125000000") for h in hosts],
        "node_network_carrier": [series(h, "eth1", "1") for h in hosts],
        "node_bonding_active": [series(h, master="mgmt-bo", value="2" if h != "node-a" else "1") for h in hosts],
        "node_bonding_slaves": [series(h, master="mgmt-bo", value="2") for h in hosts],
        "node_timex_sync_status": [series(h, value="1" if h != "node-d" else "0") for h in hosts],
        "node_timex_offset_seconds": [series(h, value="0.002") for h in hosts],
        "count by (instance, governor)": [series(h, governor="powersave" if h == "node-c" else "performance",
                                                 value="16") for h in hosts],
    }


def tar_header(name, size, typeflag=b"0", size_field=None):
    """One raw ustar header block; size_field: raw 12 bytes for the size (e.g. a base-256 negative)."""
    import tarfile as _tf
    info = _tf.TarInfo(name)
    info.size, info.mtime, info.type = max(size, 0), 1764000000, typeflag
    block = bytearray(info.tobuf(_tf.USTAR_FORMAT, "utf-8", "surrogateescape")[:512])
    if size_field is not None:
        block[124:136] = size_field
        block[148:156] = b" " * 8
        block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def tar_member(name, data, typeflag=b"0", header_size=None):
    pad = (512 - len(data) % 512) % 512
    return tar_header(name, len(data) if header_size is None else header_size, typeflag) + data + b"\0" * pad


def pax_records(**kw):
    out = b""
    for key, value in kw.items():
        rec = (" %s=%s\n" % (key, value)).encode()
        n = len(rec) + 1
        while len(str(n)) + len(rec) != n:
            n += 1
        out += str(n).encode() + rec
    return out


def raw_txz(*members):
    import lzma
    return lzma.compress(b"".join(members) + b"\0" * 1024, format=lzma.FORMAT_XZ)
