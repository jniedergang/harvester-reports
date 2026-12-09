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
    smartmon = section("/sbin/smartctl --all /dev/sda", smart_ata(health=smart))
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


# 0.9.0: journal, basic health check, SMART details and dmesg, in the formats of real
# supportconfigs (journalctl --output=short-iso, df -hT, ps through awk, smartctl --all); values invented.
def journal(host="node-a", lines=()):
    """messages.txt: the journal section, lines (time, unit, message) or ready-made strings."""
    body = ["2026-11-20T08:00:00+00:00 %s systemd[1]: Started Session 1 of User rancher." % host]
    for line in lines:
        body.append(line if isinstance(line, str) else "%s %s %s: %s" % (line[0], host, line[1], line[2]))
    body.append("2026-11-26T07:21:56+00:00 %s supportconfig[4242]: System Logs..." % host)
    return section("/bin/journalctl --no-pager --output=short-iso --lines 200000", "\n".join(body))


DF_HEAD = "Filesystem     Type      Size  Used Avail Use% Mounted on"


def basic_health(df_rows=None, inode_rows=None, ps_rows=(), top=True, ps_all=()):
    """basic-health-check.txt: df -hT, df -i, the D/Z awk filter and the top 10 lists."""
    df_rows = df_rows if df_rows is not None else [
        "/dev/loop0     ext2      3.0G  2.1G  722M  75% /", "overlay        overlay   252G   15M  252G   1% /var",
        "/dev/sda5      ext4      147G   29G  111G  21% /usr/local", "/dev/sda2      ext4       42M  127K   39M   1% /oem",
        "tmpfs          tmpfs     126G   12K  126G   1% /var/lib/kubelet/pods/0000/volumes/kubernetes.io~projected/x",
        "/dev/sda6      ext4      269G   24G  232G  10% /var/lib/harvester/defaultdisk",
        "/dev/longhorn/pvc-0001 ext4 10G 9.9G 100M 99% /var/lib/kubelet/plugins/kubernetes.io/csi/x/mount"]
    inode_rows = inode_rows if inode_rows is not None else [
        "/dev/loop0        196608  35835    160773   19% /", "/dev/sda5        9830400 254585   9575815    3% /usr/local",
        "/dev/sda2          12824     26     12798    1% /oem", "/dev/sda6       17956864     40  17956824    1% /var/lib/harvester/defaultdisk"]
    out = section("/bin/df -hT", "\n".join([DF_HEAD] + list(df_rows)))
    out += section("/bin/df -i", "\n".join(["Filesystem        Inodes  IUsed     IFree IUse% Mounted on"] + list(inode_rows)))
    out += ("#==[ Checking Health of Processes ]=================#\n"
            "# awk '$8 ~ /D|Z/' /var/log/scc_supportconfig_node-a-AbCdEf/psout.Demo01\n%s\n\n" % "\n".join(ps_rows))
    rows = " 3.1 4242 107      /usr/bin/qemu-system-x86_64 -name guest=demo_vm1" if top else ""
    out += "#==[ Summary ]======================================#\n# Top 10 Memory Processes\n%%MEM   PID USER     CMD\n%s\n\n" % rows
    if ps_all:
        out += section("/bin/ps axwwo user,pid,ppid,%cpu,%mem,vsz,rss,stat,time,cmd",
                       "\n".join(["USER         PID    PPID %CPU %MEM    VSZ   RSS STAT     TIME CMD"] + list(ps_all)))
    return out


def smart_ata(model="SSD 960GB DEMO", serial="DEMO0001", health="PASSED", realloc=0, pending=0, unc=0, life=97,
              temp=31, hours=12000):
    return ("smartctl 7.5 2025-04-30 r5714 [x86_64-linux-6.12.0-1-default] (SUSE RPM)\n"
            "=== START OF INFORMATION SECTION ===\nDevice Model:     %s\nSerial Number:    %s\n\n"
            "=== START OF READ SMART DATA SECTION ===\nSMART overall-health self-assessment test result: %s\n\n"
            "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n"
            "  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       %d\n"
            "  9 Power_On_Hours          0x0032   099   099   000    Old_age   Always       -       %d\n"
            "177 Wear_Leveling_Count     0x0013   %03d   %03d   000    Pre-fail  Always       -       42\n"
            "194 Temperature_Celsius     0x0022   069   052   000    Old_age   Always       -       %d (Min/Max 20/48)\n"
            "197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       %d\n"
            "198 Offline_Uncorrectable   0x0010   100   100   000    Old_age   Offline      -       %d\n"
            % (model, serial, health, realloc, hours, life, life, temp, pending, unc))


def smart_nvme(model="NVME DEMO 1.6TB", serial="NVDEMO01", used=3, temp=38, media=0, warning="0x00", spare=100,
               spare_threshold=10):
    return ("smartctl 7.5\n=== START OF INFORMATION SECTION ===\nModel Number:                       %s\n"
            "Serial Number:                      %s\n\n=== START OF SMART DATA SECTION ===\n"
            "SMART overall-health self-assessment test result: PASSED\n\nSMART/Health Information (NVMe Log 0x02)\n"
            "Critical Warning:                   %s\nTemperature:                        %d Celsius\n"
            "Available Spare:                    %d%%\nAvailable Spare Threshold:          %d%%\n"
            "Percentage Used:                    %d%%\n"
            "Power On Hours:                     21,345\nMedia and Data Integrity Errors:    %d\n"
            % (model, serial, warning, temp, spare, spare_threshold, used, media))


def smart_scsi(vendor="DEMO", product="SAS SSD 800", serial="SASDEMO1", used=2, defects=0, unc=0, temp=30):
    return ("smartctl 7.5\n=== START OF INFORMATION SECTION ===\nVendor:               %s\nProduct:              %s\n"
            "Serial number:        %s\n\n=== START OF READ SMART DATA SECTION ===\nSMART Health Status: OK\n\n"
            "Percentage used endurance indicator: %d%%\nCurrent Drive Temperature:     %d C\n"
            "Accumulated power on time, hours:minutes 30123:12\nElements in grown defect list: %d\n\n"
            "Error counter log:\n           Errors Corrected by           Total   Correction     Gigabytes    Total\n"
            "               ECC          rereads/    errors   algorithm      processed    uncorrected\n"
            "           fast | delayed   rewrites  corrected  invocations   [10^9 bytes]  errors\n"
            "read:          0        0         0         0          0      12345.678           %d\n"
            "write:         0        0         0         0          0       9876.543           0\n"
            % (vendor, product, serial, used, temp, defects, unc))


SMART_DENIED = ("smartctl 7.5 2025-04-30 r5714 [x86_64-linux-6.12.0-1-default] (SUSE RPM)\n"
                "Copyright (C) 2002-25, Bruce Allen, Christian Franke, www.smartmontools.org\n\n"
                "Smartctl open device: /dev/sdc failed: Operation not permitted\n")
HPE_LOGICAL = ("smartctl 7.5\n=== START OF INFORMATION SECTION ===\nVendor:               HP\n"
               "Product:              LOGICAL VOLUME\nRevision:             7.00\nSerial number:        PDNLL0DEMO01\n"
               "SMART support is:     Unavailable - device lacks SMART capability.\n")
TRUENAS_LUN = ("smartctl 7.5\n=== START OF INFORMATION SECTION ===\nVendor:               TrueNAS\n"
               "Product:              iSCSI Disk\nSerial number:        DEMOLUN2\nSMART Health Status: OK\n")
SAN_LUN = ("smartctl 7.5\n=== START OF INFORMATION SECTION ===\nVendor:               PURE\nProduct:              FlashArray\n"
           "Serial number:        DEMOLUN1\nSMART Health Status: OK\n")


def smartmon(disks):
    """fs-smartmon.txt from {device: smartctl output}."""
    return "".join(section("/sbin/smartctl --all /dev/%s" % dev, body) for dev, body in disks.items())


def boot_dmesg(lines=()):
    """boot.txt: dmesg -T of the boot, then the journal of the boot."""
    return (section("/bin/uname -a", "Linux node-a 6.12.0-1-default")
            + section("/bin/dmesg -T", "\n".join("[Fri Nov  6 10:00:%02d 2026] [  T648] %s" % (i, l) for i, l in enumerate(lines)))
            + section("/bin/journalctl --boot=0 --no-pager --output=short-iso", "2026-11-06T10:00:00+00:00 node-a kernel: x"))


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


QEDE_FW = "qede 37:00.%02d: Storm FW %s, Management FW 8.65.7.0 [MBI 8.65.23] [eth%d]"


def demo_extra(host):
    """0.9.0 supportconfig files of the demo nodes: journal, basic health check, SMART, dmesg."""
    t = "2026-11-2%dT%02d:%02d:00+00:00"
    if host == "node-a":
        lines = [(t % (4, 15, m), "multipathd[3527]", "3624a93700000000000000000000000%d: sd%s - tur checker reports path "
                  "is down" % (m % 4, "cdef"[m % 4])) for m in range(30)]
        lines += [(t % (4, 15, 31), "multipathd[3527]", "3624a937000000000000000000000001: remaining active paths: 0"),
                  (t % (4, 15, 40), "multipathd[3527]", "65:16: reinstated"),
                  (t % (4, 16, 3), "kernel", " connection6:0: detected conn error (1020)")]
        return {"messages.txt": journal(host, lines), "basic-health-check.txt": basic_health(),
                "fs-smartmon.txt": smartmon({"sda": smart_ata(), "sdb": SAN_LUN}),
                "boot.txt": boot_dmesg([QEDE_FW % (i, "8.50.1.0", i) for i in range(2)])}
    if host == "node-b":
        lines = [(t % (5, 9, m * 7), "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is %s" % ("Down" if m % 2 == 0 else "Up"))
                 for m in range(8)]
        df = ["/dev/sda5      ext4      147G  134G   13G  91% /usr/local",
              "/dev/sda6      ext4      269G   24G  232G  10% /var/lib/harvester/defaultdisk"]
        ps = ["root        4242       2  0.0  0.0      0     0 D    00:00:01 [kworker/u96:2+flush-254:3]"]
        return {"messages.txt": journal(host, lines), "basic-health-check.txt": basic_health(df_rows=df, ps_rows=ps),
                "fs-smartmon.txt": smartmon({"sda": smart_ata(serial="DEMO0002"), "sdc": SMART_DENIED}),
                "boot.txt": boot_dmesg([QEDE_FW % (i, "8.59.1.0", i) for i in range(2)])}
    ps = ["root       34093   33459  0.0  0.0      0     0 Zs   00:00:00 [timeout] <defunct>"]
    return {"messages.txt": journal(host, [(t % (5, 10, 0), "multipathd[3527]", "65:32: reinstated")]),
            "basic-health-check.txt": basic_health(ps_rows=ps),
            "fs-smartmon.txt": smartmon({"sda": smart_ata(serial="DEMO0003"),
                                         "nvme0n1": smart_nvme(used=88, serial="NVDEMO03")}),
            "boot.txt": boot_dmesg([QEDE_FW % (i, "8.59.1.0", i) for i in range(2)])}


def demo_0110(host):
    """0.11.0 supportconfig sections of the demo nodes: node-b has a busy disk, I/O wait, a taint and an
    out-of-tree module, and spectre_v2 not mitigated (node-a has the same CPU model); node-c runs a newer
    microcode and another zlib (OS image skew); node-a has a load above its thread count."""
    vulns = dict(VULNS, spectre_v2="Vulnerable") if host == "node-b" else VULNS
    load = {"node-a": (21.0, 20.5, 20.0), "node-b": (4.1, 3.5, 3.2)}.get(host, (2.0, 1.5, 1.2))
    rows = None
    if host == "node-b":
        rows = {"all": (5.0, 8.0, 25.0, 0.0, 0.4, 0.0, 12.0, 49.6), "0": (5.0, 8.0, 25.0, 0.0, 0.4, 0.0, 12.0, 49.6)}
    health = health_0110(load=load, cpu_rows=rows, tainted="12288" if host == "node-b" else "0", vulns=vulns)
    disk = {"sda": (2, 40, 1.0, 2.0, 0.1, 6), "sdb": (5, 20, 0.5, 0.8, 0.1, 3)}
    busy = dict(disk, sda=(20, 900, 4.0, 30.0, 12.0, 95)) if host == "node-b" else disk
    io_ = iostat([disk, busy, busy, busy])
    mods = [("8021q", {"version": "1.8"}), ("dm_multipath", {}), ("qede", {"version": "8.74.1.0"})]
    if host == "node-b":
        mods.append(("demofc", {"version": "1.0.3", "intree": "", "signer": ""}))
    packages, build = BASE_PACKAGES, "Thu Aug  6 01:49:02 2026"
    if host == "node-c":
        packages = dict(BASE_PACKAGES, **{"ucode-intel": "20260512-1.1", "zlib": "1.3.1-2.1"})
        build = "Thu Oct  1 10:00:00 2026"
    else:
        packages = dict(BASE_PACKAGES, zlib="1.3.1-1.1")
    return {"health": health, "iostat": io_, "modules.txt": modules(mods), "rpm.txt": rpm(packages, build=build)}


def write_demo_nodes(bundle_dir):
    """The host files of the demo fixture bundle (node-a, node-b, node-c; node-d is not collected),
    with a few deliberate anomalies for the host rules and the screenshots. Regenerate with
    `python3 -c "import sys; sys.path.insert(0, 'tests'); import hostdata; hostdata.write_demo_nodes('tests/fixtures/bundle')"`."""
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
        sc.update(demo_extra(host))
        extra = demo_0110(host)
        sc["basic-health-check.txt"] = extra.pop("health") + sc["basic-health-check.txt"]
        sc["fs-diskio.txt"] += extra.pop("iostat")
        sc.update(extra)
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


# 0.11.0: load, CPU and disk snapshots, kernel taint, modules, CPU vulnerabilities and packages, in
# the formats of real supportconfigs (uptime, mpstat -P ALL, iostat -x, modinfo, rpm); values invented.
MPSTAT_COLS = "%usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle"


def mpstat(rows, samples=3, ampm=False, average=True, cpus=4):
    """mpstat -P ALL 1 <samples>: rows {cpu: (usr, sys, iowait, irq, soft, steal, guest, idle)}, the same
    values in every sample; ampm: older sysstat times (07:21:00 AM, two tokens)."""
    def t(s):
        return "07:21:%02d%s" % (s, " AM" if ampm else "")
    out = ["Linux 6.12.0-1-default (demo-host) \t11/26/26 \t_x86_64_\t(%d CPU)" % cpus, ""]
    def line(stamp, cpu, v):
        usr, sys_, iowait, irq, soft, steal, guest, idle = v
        return "%s %7s %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f" % (
            stamp, cpu, usr, 0, sys_, iowait, irq, soft, steal, guest, 0, idle)
    for s in range(samples):
        out.append("%s     CPU    %s" % (t(s), MPSTAT_COLS))
        for cpu, v in rows.items():
            out.append(line(t(s + 1), cpu, v))
        out.append("")
    if average:
        out.append("Average:     CPU    %s" % MPSTAT_COLS)
        for cpu, v in rows.items():
            out.append(line("Average:", cpu, v))
    return "\n".join(out)


VULNS = {"l1tf": "Not affected", "meltdown": "Not affected", "spectre_v1": "Mitigation: usercopy/swapgs barriers",
         "spectre_v2": "Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; RSB filling",
         "itlb_multihit": "KVM: Mitigation: Split huge pages"}


def vulnerabilities(statuses=None, prefix=True):
    statuses = VULNS if statuses is None else statuses
    path = "/sys/devices/system/cpu/vulnerabilities/"
    head = "/bin/grep -H . " + " ".join(path + n for n in sorted(statuses))
    return section(head, "\n".join("%s%s:%s" % (path if prefix else "", n, s) for n, s in sorted(statuses.items())))


def health_0110(load=(3.10, 2.50, 2.25), cpu_rows=None, tainted="0", vulns=None, ampm=False, average=True,
                uptime_bin="/bin"):
    """basic-health-check.txt sections read by 0.11.0."""
    rows = cpu_rows or {"all": (7.64, 10.40, 0.00, 0.00, 0.33, 0.00, 20.58, 61.04),
                        "0": (9.00, 15.00, 0.00, 0.00, 1.00, 0.00, 24.00, 51.00),
                        "1": (6.00, 6.00, 0.00, 0.00, 0.00, 0.00, 18.00, 70.00)}
    out = section("%s/uptime" % uptime_bin, " 07:20:57  up 18 days 16:44,  0 users,  load average: %.2f, %.2f, %.2f" % load)
    out += vulnerabilities(vulns)
    out += section("%s/mpstat -P ALL 1 3" % uptime_bin, mpstat(rows, ampm=ampm, average=average))
    if tainted is not None:
        out += section("/proc/sys/kernel/tainted", "%s\n\n\nKernel Status -- %s" % (
            tainted, "Not Tainted" if tainted == "0" else "Tainted"), conf=True)
    return out


IOSTAT_NEW = ("Device            r/s     rkB/s   rrqm/s  %rrqm r_await rareq-sz     w/s     wkB/s   wrqm/s  %wrqm w_await "
              "wareq-sz     d/s     dkB/s   drqm/s  %drqm d_await dareq-sz     f/s f_await  aqu-sz  %util")
IOSTAT_OLD = "Device:         rrqm/s   wrqm/s     r/s     w/s    rkB/s    wkB/s avgrq-sz avgqu-sz   await r_await w_await  svctm  %util"


def iostat(reports, old=False):
    """iostat -x 1 <n>: reports = [{device: (r/s, w/s, r_await, w_await, aqu-sz, %util)}], the first one
    being the averages since boot."""
    out = ["Linux 6.12.0-1-default (demo-host) \t11/26/26 \t_x86_64_\t(4 CPU)", ""]
    for rep in reports:
        out += ["avg-cpu:  %user   %nice %system %iowait  %steal   %idle",
                "          28.91    0.00   11.24    0.04    0.00   59.82", "", IOSTAT_OLD if old else IOSTAT_NEW]
        for dev, (r, w, ra, wa, q, u) in rep.items():
            if old:
                out.append("%-15s %8.2f %8.2f %7.2f %7.2f %8.2f %8.2f %8.2f %8.2f %7.2f %7.2f %7.2f %6.2f %6.2f" % (
                    dev, 0, 0, r, w, r * 4, w * 4, 8, q, max(ra, wa), ra, wa, 0.1, u))
            else:
                out.append("%-12s %8.2f %9.2f %8.2f %6.2f %7.2f %8.2f %7.2f %9.2f %8.2f %6.2f %7.2f %8.2f %7.2f %9.2f "
                           "%8.2f %6.2f %7.2f %8.2f %7.2f %7.2f %7.2f %6.2f" % (
                               dev, r, r * 4, 0, 0, ra, 4, w, w * 4, 0, 0, wa, 4, 0, 0, 0, 0, 0, 0, 0, 0, q, u))
        out.append("")
    return section("/bin/iostat -x 1 %d" % len(reports), "\n".join(out))


def modinfo(name, version="", intree="Y", signer="SUSE Linux Enterprise Secure Boot CA", license_="GPL"):
    """One modinfo block; intree="" leaves the intree line out, as the kernel does for an out-of-tree module."""
    lines = ["filename:       /usr/lib/modules/6.12.0-1-default/%s/%s.ko.zst" % (
        "kernel/drivers" if intree == "Y" else "updates", name)]
    if version:
        lines.append("version:        %s" % version)
    lines += ["license:        %s" % license_, "srcversion:     0123456789ABCDEF0123456"]
    if intree:
        lines.append("intree:         %s" % intree)
    lines += ["name:           %s" % name, "vermagic:       6.12.0-1-default SMP preempt mod_unload modversions "]
    if signer:
        lines += ["sig_id:         PKCS#7", "signer:         %s" % signer, "sig_key:        01:02:03:04",
                  "sig_hashalgo:   sha256", "signature:      0A:0B:0C:0D:", "\t\t0E:0F:10:11"]
    return "\n".join(lines)


def modules(mods):
    """modules.txt: lsmod, then one modinfo per module; mods = [(name, modinfo kwargs)]."""
    out = section("/sbin/lsmod | sort", "\n".join(["Module                  Size  Used by"]
                                                   + ["%-22s 16384  0" % n for n, _ in mods]))
    for name, kw in mods:
        out += section("/sbin/modinfo %s" % name, modinfo(name, **kw))
    return out


RPM_QF = 'rpm -qa --queryformat "%-35{NAME} %-35{DISTRIBUTION} %{VERSION}-%{RELEASE}\\n" | sort -k 1,2 -t " " -i'
BASE_PACKAGES = {"kernel-default": "6.12.0-1.1", "ucode-intel": "20260210-1.1", "ucode-amd": "20251203-1.1",
                 "coreutils": "9.6-1.2", "systemd": "257.1-1.1", "elemental-toolkit": "1.1.8-1.18",
                 "openssl-3": "3.5.0-1.4"}


def rpm(packages=None, last=True, queryformat=True, build="Thu Aug  6 01:49:02 2026"):
    """rpm.txt: the NAME / DISTRIBUTION / VERSION-RELEASE list and rpm -qa --last (newest first)."""
    packages = BASE_PACKAGES if packages is None else packages
    out = section('/bin/rpm -qa --queryformat "%{DISTRIBUTION}\\n" | sort | uniq', "SUSE Linux 16")
    if queryformat:
        rows = ["%-35s %-35s %s" % ("NAME", "DISTRIBUTION", "VERSION")]
        for name, ver in sorted(packages.items()):
            for v in ver.split(", "):
                rows.append("%-35s %-35s %s" % (name, "SUSE Linux 16", v))
        rows.append("%-35s %-35s %s" % ("gpg-pubkey", "(none)", "09d9ea69-645b99ce"))
        out += section(RPM_QF, "\n".join(rows))
    if last:
        rows = []
        for i, (name, ver) in enumerate(sorted(packages.items())):
            arch = "noarch" if name.startswith("ucode-amd") else "x86_64"
            date = build if i == 0 else "Thu Aug  6 01:4%d:00 2026" % (i % 9)
            rows.append("%-45s %s" % ("%s-%s.%s" % (name, ver.split(", ")[0], arch), date))
        out += section("/bin/rpm -qa --last", "\n".join(rows))
    return out
