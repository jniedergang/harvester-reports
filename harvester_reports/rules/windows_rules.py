"""0.4.0 Windows and SQL Server rules."""
from harvester_reports.guest_network import GUEST_NICS_NOT_GIVEN, receive_buffers
from harvester_reports.rules.base import Rule
from harvester_reports.rules.common import KV_HW, SUSE_WIN, evaluate, windows_scope
from harvester_reports.rules.fleet_rules import _vbs_default_windows

KV_MEM_HOTPLUG = "https://kubevirt.io/user-guide/compute/memory_hotplug/"
KV_CPU_HOTPLUG = "https://kubevirt.io/user-guide/compute/cpu_hotplug/"
KV_NUMA = "https://kubevirt.io/user-guide/compute/numa/"
VMDP = "https://github.com/SUSE/vmdp/releases"
MS_SQL_LIMITS = "https://learn.microsoft.com/en-us/sql/sql-server/compute-capacity-limits-by-edition-of-sql-server"
MS_WIN_REQ = "https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements"
MS_NETADV = "https://learn.microsoft.com/en-us/powershell/module/netadapter/set-netadapteradvancedproperty"

EPS_GIB = 1 / 64  # 16 MiB: units in the VMI status mix decimal and binary suffixes
SQL_STANDARD_SOCKETS = 4
SQL_MAX_LP_PER_NUMA = 64


def _memory_hotplug(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        boot, cur, top = vm.memory_at_boot_gib, vm.memory_current_gib, vm.memory_max_guest_gib
        if boot is not None and cur is not None and cur > boot + EPS_GIB:
            return ("finding", "memory hot-added: %g GiB at boot, %g GiB now (no VMDP virtio-mem driver)" % (boot, cur),
                    "critical")
        if vm.hot_memory_change:
            return ("finding", "HotMemoryChange condition reported: the guest has no VMDP virtio-mem driver for it",
                    "critical")
        if top is None and boot is None:
            return ("na", "memory hotplug state unknown (VM not running)")
        return ("pass", "")
    return evaluate("WIN-MEMORY-HOTPLUG-NO-DRIVER", "warning", vms, check)


def _sql_sockets(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        if vm.sockets > SQL_STANDARD_SOCKETS:
            return ("finding", "%d sockets: SQL Server Standard uses at most %d" % (vm.sockets, SQL_STANDARD_SOCKETS), "warning")
        if vm.sockets > 1:
            return ("finding", "%d sockets (CPU hotplug adds sockets): prefer cores" % vm.sockets, "info")
        return ("pass", "")
    return evaluate("WIN-SQL-SOCKET-LIMIT", "warning", vms, check)


def _sql_64lp(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        if vm.vcpu > SQL_MAX_LP_PER_NUMA and not vm.numa:
            return ("finding", "%d vCPU in one NUMA node" % vm.vcpu)
        return ("pass", "")
    return evaluate("WIN-SQL-64LP-NUMA", "critical", vms, check)


def _tpm(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        # same detection as WIN-VBS-NESTED: build number wins, else the name/version (Windows 11 / Server 2025)
        recent = _vbs_default_windows(vm)
        if recent is None:
            return ("na", "Windows version unknown")
        if not recent:
            return ("pass", "")
        notes = []
        if not vm.tpm:
            notes.append("no TPM")
        elif vm.tpm == "ephemeral":
            notes.append("non-persistent TPM (state lost at each restart)")
        if vm.firmware != "efi" or not vm.secure_boot:
            notes.append("no EFI Secure Boot")
        return ("finding", ", ".join(notes)) if notes else ("pass", "")
    return evaluate("WIN-TPM-NOT-PERSISTENT", "info", vms, check)


def _leftovers(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        items = []
        for d in vm.disks:
            if d.get("kind") != "cdrom":
                continue
            if d.get("source") in ("persistentVolumeClaim", "dataVolume"):
                items.append("CD-ROM %s on volume %s" % (d["name"], d.get("claim") or "?"))
            elif d.get("source") == "containerDisk":
                items.append("CD-ROM %s from a container image" % d["name"])
        return ("finding", ", ".join(items)) if items else ("pass", "")
    return evaluate("WIN-LEFTOVER-DEVICES", "info", vms, check)


def _nic_rx_buffers_status(vm, cfg):
    """(status, detail[, severity]) of WIN-NIC-RX-BUFFERS for one VM: virtio adapters only, the
    emulated ones are HW-EMULATED-NIC's business."""
    from harvester_reports.metrics import metric_value
    out = windows_scope(vm)
    if out:
        return out
    if vm.guest_nics is None:
        return ("na", vm.guest_nics_reason or GUEST_NICS_NOT_GIVEN)
    virtio = [a for a in vm.guest_nics if a.get("model") == "virtio"]
    if not virtio:
        return ("pass", "no virtio adapter (emulated adapters: see HW-EMULATED-NIC)")
    low, judged = [], 0
    for a in virtio:
        kw, prop = receive_buffers(a)
        value, top = (prop or {}).get("value"), (prop or {}).get("max")
        if not all(isinstance(x, int) and not isinstance(x, bool) for x in (value, top)):
            continue
        judged += 1
        if value < top:
            low.append("%s %s %d / %d" % (a.get("adapter", ""), kw, value, top))
    if not judged:
        return ("na", "no virtio adapter reports its receive buffers with a maximum")
    if not low:
        return ("pass", "")
    drops = metric_value(vm, "rx_drops")
    notes = ["%.0f packets dropped in the window" % drops if drops is not None else "drops not measured"]
    severity = "info"
    if vm.multiqueue:
        notes.append("multi-queue is on: compare with 256 under load before raising")
    elif drops is not None and drops > cfg["metrics_rx_drops_warn"]:
        severity = "warning"
        notes.append("single queue with drops above the threshold: raising the buffers is most likely to help")
    return ("finding", "; ".join(low + notes), severity)


def _nic_rx_buffers(vms, cluster, cfg):
    return evaluate("WIN-NIC-RX-BUFFERS", "info", vms, lambda vm: _nic_rx_buffers_status(vm, cfg))


WINDOWS_RULES = [
    Rule("WIN-MEMORY-HOTPLUG-NO-DRIVER", "Windows VM with memory hot-added without a guest driver", "warning",
         "Windows VMs",
         "With the LiveUpdate rollout strategy that Harvester sets, KubeVirt gives most VMs a maxGuest of four "
         "times their memory, and a memory change is applied live through virtio-mem; VMDP has no virtio-mem "
         "driver, so Windows does not see the memory. Critical when memory was actually hot-added (guestCurrent "
         "above guestAtBoot) or a HotMemoryChange condition is reported. Merely being open to hotplug (maxGuest "
         "above guest memory) is not reported: it is true for almost every VM under the LiveUpdate rollout.",
         "Resize Windows VMs with a restart; set maxGuest equal to the guest memory (maxGuest = guest) so that no "
         "live memory change can be attempted at all.",
         True, [KV_MEM_HOTPLUG, VMDP], check_fleet=_memory_hotplug),
    Rule("WIN-SQL-SOCKET-LIMIT", "Windows VM with more vCPU sockets than SQL Server Standard uses", "warning",
         "Windows VMs",
         "SQL Server Standard edition uses at most 4 sockets (or 24 cores); vCPUs beyond 4 sockets are ignored. "
         "CPU hotplug adds sockets, so a VM sized by hotplug grows in sockets. Info above one socket.",
         "Give the VM one socket and more cores (spec.template.spec.domain.cpu) and restart it.",
         True, [MS_SQL_LIMITS, KV_CPU_HOTPLUG], check_fleet=_sql_sockets),
    Rule("WIN-SQL-64LP-NUMA", "Windows VM above 64 vCPU in a single NUMA node", "critical", "Windows VMs",
         "Without NUMA passthrough the guest sees one NUMA node; SQL Server 2022 from CU11 refuses to start with "
         "more than 64 logical processors in one NUMA node. Rare, but blocking.",
         "Enable guestMappingPassthrough NUMA (requires dedicated CPU placement and hugepages) or reduce the vCPU "
         "count to 64.",
         True, [KV_NUMA, MS_SQL_LIMITS], check_fleet=_sql_64lp),
    Rule("WIN-TPM-NOT-PERSISTENT", "Windows 11 / Server 2025 or later without persistent TPM or Secure Boot", "info",
         "Windows VMs (Windows 11, Server 2025 and later)",
         "Windows 11 and Server 2025 expect UEFI Secure Boot and a TPM. Harvester offers only a non-persistent "
         "vTPM: its content is lost at each restart, so BitLocker or other keys sealed in it cannot be used. "
         "Advisory. Older Windows (including Server 2022) is out of scope, and not evaluable when the guest build "
         "is unknown.",
         "Use EFI with Secure Boot for new Windows VMs; do not rely on the vTPM for BitLocker or key storage.",
         True, [MS_WIN_REQ, KV_HW, SUSE_WIN], check_fleet=_tpm),
    Rule("WIN-LEFTOVER-DEVICES", "Windows VM with leftover installation devices", "info", "Windows VMs",
         "An installation ISO left in a CD-ROM keeps a volume attached, and a VMDP container disk CD-ROM is only "
         "needed during installation. Low impact. The default USB tablet input device is not flagged: Harvester "
         "adds it to every VM.",
         "Remove the CD-ROMs once the guest is installed.",
         True, [KV_HW, SUSE_WIN], check_fleet=_leftovers),
    Rule("WIN-NIC-RX-BUFFERS", "Windows guest NIC receive buffers below the adapter maximum", "info",
         "Windows VMs (guest NIC CSV, virtio adapters)",
         "The receive buffers of the guest network adapter (`NumRcb` on SUSE VMDP, `*ReceiveBuffers`, "
         "`MaxRxBuffers` or `Init.MaxRxBuffers` on other drivers) default to 256; when they fill up, packets "
         "are dropped towards the guest. The value and its maximum come from the adapter itself, read in the "
         "guest by `scripts/collect-guest-drivers.ps1 -NicOutFile` (no other source exposes them). What the "
         "report cannot know: a higher value costs guest non-paged memory and is only worth it under load, and "
         "the evidence is mixed: repeated lab runs showed no confirmed gain, while one operator measured a "
         "nightly batch 1.5 hours faster after raising it from 256 to 4096, together with other changes (VMDP "
         "update, CPU settings). Hence info by default, and warning only on a single-queue VM whose measured "
         "drops (MET-RX-DROPS) are above their threshold. With multi-queue on, a lab campaign saw raising the "
         "buffers from 256 to 1024 increase the drops, as if the buffers were split across the queues: such a "
         "VM never escalates and the maximum is not recommended. Emulated adapters (e1000, rtl8139) are listed "
         "in the report but not evaluated (see HW-EMULATED-NIC). A VMDP upgrade without `/preserve_net_params` "
         "resets the value to its default.",
         "On a single-queue VM with drops, raise Receive Buffers to the maximum the adapter reports: Device "
         "Manager, adapter, Advanced tab, or `Set-NetAdapterAdvancedProperty -Name <adapter> -RegistryKeyword "
         "<keyword> -RegistryValue <max>` (the adapter resets for a moment, no reboot). With multi-queue on, "
         "compare 256 with a higher value under real load before changing anything. Do not set the maximum "
         "everywhere blindly.",
         False, [VMDP, MS_NETADV], check_fleet=_nic_rx_buffers),
]
