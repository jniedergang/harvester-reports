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

