"""Help texts of the report (0.12.0): what every column measures, the one-line summary of a rule,
severity, status and stat tile meanings. Shown by the generic data-tip tooltip of the report
script; every string is escaped by the caller like any other text."""
import re

# column label (lower case) -> (meaning, unit, source); "" leaves a part out
COLUMN_HELP = {
    # findings and problems
    "rule": ("Rule identifier; hover it for its title and summary, click it for the why and the fix", "",
             "rule catalogue of harvester-reports"),
    "title": ("What the rule checks, in one line", "", "rule catalogue"),
    "severity": ("critical: act now; warning: should be fixed; info: context or a good practice", "", "rule catalogue"),
    "scope": ("Theme of the rule: which objects it evaluates (VMs, hosts, cluster, Windows VMs...)", "", "rule catalogue"),
    "kind": ("Kind of target of the finding: VM, host, cluster or fleet (a line for several VMs)", "", "finding target"),
    "target": ("Object the finding is about: namespace/VM, host name, cluster or fleet", "", "finding target"),
    "detail": ("What the rule measured on this target and why it is a finding", "", "rule result"),
    "restart": ("yes when the fix needs a stop and start of the VM (a reboot inside the guest is not enough)", "",
                "rule catalogue"),
    "affected vms": ("Distinct VMs with a finding of this rule", "VMs", "rule results"),
    "findings": ("Targets with a finding (VMs, hosts, or cluster lines)", "count", "rule results"),
    "pass": ("Targets checked and found compliant", "count", "rule results"),
    "not evaluable": ("Targets the rule could not check: data missing, not readable or not collected (never counted "
                      "as pass)", "count", "rule results"),
    "crit": ("Critical findings on this row", "count", "rule results"),
    "warn": ("Warning findings on this row", "count", "rule results"),
    "info": ("Information findings on this row", "count", "rule results"),
    "critical": ("Critical findings", "count", "rule results"),
    "warning": ("Warning findings", "count", "rule results"),
    "vm state": ("State of the target VM when the finding is about a VM (Running, Stopped, Paused, Migrating...); "
                 "empty for a host, cluster or fleet line", "", "VirtualMachine status.printableStatus"),
    # clusters
    "cluster": ("Cluster the row belongs to (name given at the audit, or the context)", "", "audit"),
    "source": ("Where the data was read: live (Kubernetes API through kubectl) or bundle (support bundle)", "",
               "audit"),
    "harvester": ("Harvester version (server-version setting)", "", "Setting server-version"),
    "collection": ("complete when every kind was read, else the number of items not collected", "", "audit errors"),
    # VMs
    "namespace": ("Kubernetes namespace of the VM", "", "VirtualMachine metadata"),
    "name": ("VM name; click it for its side panel", "", "VirtualMachine metadata"),
    "vm": ("VM name; click it for its side panel", "", "VirtualMachine metadata"),
    "os family": ("windows, linux or unknown, from the guest agent or the harvesterhci.io/os label", "",
                  "VMI guestOSInfo, VM label"),
    "os": ("Guest operating system as reported by the guest agent", "", "VMI guestOSInfo"),
    "running": ("yes when the VM instance is in phase Running", "", "VirtualMachineInstance status"),
    "node": ("Host the VM runs on (empty when stopped)", "", "VirtualMachineInstance status.nodeName"),
    "vcpu": ("vCPUs of the VM: sockets x cores x threads", "vCPU", "VirtualMachine spec.domain.cpu"),
    "memory gib": ("Guest memory of the VM", "GiB", "VirtualMachine spec.domain.memory.guest (else requests)"),
    "cpu model": ("CPU model given to the guest; empty: the cluster default (host-model unless set)", "",
                  "VirtualMachine spec.domain.cpu.model"),
    "dedicated cpu": ("yes when dedicatedCpuPlacement pins vCPUs to host CPUs", "", "VirtualMachine spec.domain.cpu"),
    "hyper-v": ("Hyper-V enlightenments enabled for the guest", "count", "VirtualMachine spec.domain.features.hyperv"),
    "timers": ("Clock timers declared for the guest", "", "VirtualMachine spec.domain.clock.timer"),
    "nics": ("Network interface models of the VM spec (virtio, e1000...)", "", "VirtualMachine spec.domain.devices"),
    "multiqueue": ("yes when networkInterfaceMultiqueue is on (one queue per vCPU)", "",
                   "VirtualMachine spec.domain.devices"),
    "disk buses": ("Disk buses of the VM (virtio, scsi, sata)", "", "VirtualMachine spec.domain.devices.disks"),
    "cpu limit": ("CPU limit of the virt-launcher compute container", "cores", "VirtualMachine resources.limits"),
    "cpu request": ("CPU request used by the scheduler", "cores", "VirtualMachine resources.requests"),
    "qos": ("Kubernetes QoS class of the virt-launcher pod (Guaranteed, Burstable)", "", "VMI status.qosClass"),
    "machine": ("QEMU machine type (q35...)", "", "VirtualMachine spec.domain.machine"),
    "firmware": ("bios or efi (with Secure Boot when set)", "", "VirtualMachine spec.domain.firmware"),
    "agent": ("yes when the QEMU guest agent is connected", "", "VMI condition AgentConnected"),
    "drivers": ("Windows guest drivers and versions", "", "guest agent (--collect-guest-drivers) or --drivers-csv"),
    "vmware origin": ("yes when a NIC has a VMware MAC prefix (a migrated VM)", "", "VirtualMachine interfaces"),
    "dc": ("yes for a Windows domain controller (name pattern and Windows guest)", "", "dc_name_patterns setting"),
    # hosts
    "host": ("Host (Kubernetes node) name; click it for its side panel", "", "Node"),
    "roles": ("Kubernetes roles of the node (control-plane, etcd, worker)", "", "Node labels"),
    "threads": ("Logical CPUs of the host", "threads", "Node capacity.cpu, else lscpu"),
    "vms": ("Running VMs placed on the host", "VMs", "VirtualMachineInstance status.nodeName"),
    "vcpu ratio": ("vCPUs of the running VMs per host thread", "x", "VMIs and Node capacity"),
    "memory ratio": ("Guest memory of the running VMs over the allocatable memory of the host", "fraction (1 = 100 %)",
                     "VMIs and Node allocatable"),
    "load 15 min / threads": ("15-minute load average per host thread at the capture", "per thread",
                              "uptime of the supportconfig"),
    "kernel": ("Kernel version", "", "Node nodeInfo.kernelVersion"),
    "mtu": ("MTU of the host bridges and bonds", "bytes", "node-exporter (Prometheus)"),
    "iscsi sessions": ("iSCSI sessions per target at the capture", "sessions", "supportconfig fs-iscsi.txt"),
    "ksm": ("Kernel same-page merging on the host: the KSMtuned run setting and the ksmd phase", "",
            "KSMtuned (node.harvesterhci.io)"),
    "ksm saved mib": ("Memory saved by KSM: pages_sharing x 4 KiB", "MiB", "KSMtuned status.sharing"),
    "kubernetes api": ("State of the Kubernetes API source for this host", "", "audit"),
    "support bundle": ("State of the support bundle host files for this host", "", "audit"),
    "prometheus": ("State of the node-exporter source for this host", "", "audit"),
    # guest drivers and adapters
    "driver": ("Driver name as reported by the guest", "", "guest agent or CSV"),
    "version": ("Driver version", "", "guest agent or CSV"),
    "date": ("Driver date", "", "guest agent or CSV"),
    "signature": ("Signature of the driver package catalog (whql, attestation, vendor, unsigned)", "",
                  "scripts/collect-guest-drivers.ps1"),
    "versions (vms)": ("Each version found, with the VMs that have it", "", "guest drivers"),
    "latest known": ("Latest VMDP release known to this version of harvester-reports", "", "vmdp_latest setting"),
    "reason": ("Why there is no data for these VMs", "", "collection"),
    "model": ("Network adapter model as the guest sees it", "", "guest NIC CSV"),
    "driver version": ("Version of the adapter driver in the guest", "", "guest NIC CSV"),
    "adapters": ("Network adapters in the guests", "count", "guest NIC CSV"),
    "adapter": ("Adapter name in the guest", "", "guest NIC CSV"),
    "keyword": ("Advanced property keyword of the adapter driver", "", "guest NIC CSV"),
    "value": ("Value of the setting or property", "", "as read"),
    "note": ("Whether the value is the driver default or its maximum", "", "guest NIC CSV"),
    "receive buffers": ("Receive buffers of the adapter: value / maximum", "buffers", "guest NIC CSV"),
    "transmit buffers": ("Transmit buffers of the adapter: value / maximum", "buffers", "guest NIC CSV"),
    "rss": ("Receive side scaling on or off", "", "guest NIC CSV"),
    "rss queues": ("RSS queues of the adapter", "queues", "guest NIC CSV"),
    "vm multiqueue": ("networkInterfaceMultiqueue of the VM spec", "", "VirtualMachine spec"),
    # cluster tab
    "state": ("ready, not ready, cordoned or in maintenance", "", "Node conditions and annotations"),
    "cpu": ("CPU capacity of the node", "cores", "Node capacity.cpu"),
    "allocatable cpu": ("CPU the scheduler can give to pods", "cores", "Node allocatable.cpu"),
    "allocatable gib": ("Memory the scheduler can give to pods", "GiB", "Node allocatable.memory"),
    "os image": ("Operating system image of the node", "", "Node nodeInfo.osImage"),
    "labels of interest": ("Zone, region, host CPU model and roles labels", "", "Node labels"),
    "setting": ("Setting name", "", "Harvester and Longhorn settings"),
    "network": ("Network attachment definition name", "", "NetworkAttachmentDefinition"),
    "type": ("CNI type of the network (bridge...)", "", "NetworkAttachmentDefinition config"),
    "cluster network": ("Harvester cluster network the network or VLAN config uses", "", "labels and VlanConfig"),
    "disablecontainerinterface": ("Bridge option that hides the veth from the host bridge", "",
                                  "NetworkAttachmentDefinition config"),
    "vlan config": ("VlanConfig name", "", "VlanConfig"),
    "uplink mtu": ("MTU of the uplink of the VLAN config", "bytes", "VlanConfig spec.uplink"),
    "microcode": ("Microcode package versions", "", "supportconfig rpm.txt"),
    "image build date": ("Newest install date in the package list (the image build)", "", "supportconfig rpm.txt"),
    "packages": ("Installed packages", "count", "supportconfig rpm.txt"),
    "packages differing from the other nodes": ("Packages whose version is not the one of the other nodes", "",
                                                "supportconfig rpm.txt"),
    # collection tab
    "resource": ("Kubernetes resource read (the name used in RBAC and kubectl)", "", "harvester-reports"),
    "status": ("read, forbidden (RBAC), error, or absent", "", "collection"),
    "message": ("Message of the error", "", "kubectl or bundle reader"),
    "code": ("Stable error code", "", "harvester-reports errors"),
    "errors": ("Errors of this namespace", "count", "collection"),
    "codes": ("Error codes and their counts", "", "collection"),
    # 0.12.0 views
    "guest memory gib": ("Guest memory of the running VMs on the host", "GiB", "VMIs"),
    "capacity gib": ("Allocatable memory of the host: the capacity mark of the cluster map", "GiB",
                     "Node allocatable.memory"),
    "% of memory capacity": ("Guest memory of running VMs over the allocatable memory", "%", "VMIs and Node"),
    "vcpu capacity": ("Host threads x the overcommit-config cpu ratio: the capacity mark for vCPU", "vCPU",
                      "Node capacity and Setting overcommit-config"),
    "no finding": ("Running VMs without any finding", "VMs", "rule results"),
    "vcpu / thread": ("vCPUs of the running VMs per host thread; the scale ends past the information threshold",
                      "x", "VMIs and Node capacity"),
    "guest memory / allocatable": ("Guest memory of the running VMs over the allocatable memory", "%",
                                   "VMIs and Node allocatable"),
    "load 15 min / thread": ("15-minute load average per host thread at the capture", "per thread",
                             "uptime of the supportconfig"),
    "longhorn storage used": ("Used share of the Longhorn disks of the host", "%", "LonghornNode status.diskStatus"),
    "no host": ("VMs with a finding of this rule that are stopped, or run on a node without host data", "VMs",
                "rule results"),
    "event kind": ("Kind of host journal event", "", "supportconfig messages.txt, kernel log, VMIMs"),
    "events": ("Events with a known time (the most recent 500 per host and kind are kept)", "count",
               "journal parsers"),
    "first": ("Time of the first event shown", "UTC", "journal parsers"),
    "last": ("Time of the last event shown", "UTC", "journal parsers"),
}
# (table, column label) -> help, where the same label means something else in that table
TABLE_HELP = {
    ("hosts", "cpu"): ("CPU model of the host", "", "lscpu of the supportconfig, else the KubeVirt host model label"),
    ("hosts", "memory gib"): ("Physical memory of the host", "GiB", "Node capacity.memory"),
    ("nodes", "memory gib"): ("Memory capacity of the node", "GiB", "Node capacity.memory"),
    ("nodes", "node"): ("Node name", "", "Node metadata"),
    ("clusters", "vms"): ("VMs of the cluster", "VMs", "VirtualMachine"),
    ("synthesis", "vms"): ("VMs with this driver or adapter", "VMs", "guest drivers"),
    ("reasons", "vms"): ("VMs without data for this reason", "VMs", "collection"),
    ("nads", "mtu"): ("MTU set in the network attachment definition", "bytes", "NetworkAttachmentDefinition config"),
    ("hostsources", "host"): ("Host name", "", "Node or bundle"),
    ("upgrade", "state"): ("blocker: a critical finding; to check: a warning or info finding; OK: every target passed; "
                           "not evaluable: the data was not collected", "", "rule results"),
    ("map", "vcpu"): ("vCPUs of the running VMs on the host", "vCPU", "VMIs"),
    ("map", "crit"): ("Running VMs whose worst finding is critical", "VMs", "rule results"),
    ("map", "warn"): ("Running VMs whose worst finding is a warning", "VMs", "rule results"),
    ("map", "info"): ("Running VMs whose worst finding is information", "VMs", "rule results"),
}
SEVERITY_HELP = {
    "critical": "critical: a problem to act on now (data loss, an outage or a failed migration risk)",
    "warning": "warning: a problem that should be fixed (performance, availability or supportability)",
    "info": "info: context or a good practice, not a problem by itself",
    "ok": "no finding",
}
STATUS_HELP = {
    "read": "read: the kind was listed",
    "forbidden": "forbidden: the account may not list it (re-apply the read-only role, see the hint above)",
    "error": "error: the read failed (see the message)",
    "absent": "absent: not present on this cluster or in this bundle",
    "not-recorded": "not recorded: a report written before 0.4.0",
}
# 0.14.0: the "Running VMs only" filter of the Problems tab (first line: the tooltip title)
RUNNING_ONLY_HELP = ("Running VMs only\nShow only the findings on a VM whose state is Running, Migrating or Paused (VM state column); "
                     "stopped VMs and the host, cluster and fleet lines are hidden. Works "
                     "with the other filters.")
KPI_HELP = {
    "VMs": "VirtualMachine objects read",
    "Windows VMs": "VMs whose guest is Windows (guest agent or harvesterhci.io/os label)",
    "running": "VMs whose instance is in phase Running",
    "hosts": "Hosts (Kubernetes nodes, and bundle hosts without a node)",
    "hosts with findings": "Hosts with at least one host finding",
    "critical": "Critical findings; click to list them in Problems",
    "warning": "Warning findings; click to list them in Problems",
    "info": "Information findings; click to list them in Problems",
    "checks not evaluable": "Checks that could not be evaluated (missing or unreadable data), summed over the rules; "
                            "listed per rule in Findings",
}
# 0.14.0: banners and blocks that are not table columns
BANNER_HELP = {
    "bundle_incomplete": "The support bundle has no yamls/ directory: its collector skipped every Kubernetes "
                         "resource (often API discovery failing right after a cold boot). Host files and logs were "
                         "read; every check that needs cluster objects is not evaluable.",
    "generation_errors": "Distinct lines of bundleGenerationError.log, written by the support bundle collector for "
                         "each list or log it could not read (first lines only). Lines about review APIs are common "
                         "and harmless.",
}
SENTENCE_MAX = 220
_SENTENCE = re.compile(r"^(.+?[.!?])(?:\s+(?=[A-Z])|$)", re.S)


def column_help(label, table="") -> str:
    """The tooltip of a column header, "" when the label has none (a test fails on that)."""
    key = str(label).strip().lower()
    if key.startswith(("annotation: ", "label: ")):
        return metadata_column_help(label)
    parts = TABLE_HELP.get((table, key)) or COLUMN_HELP.get(key)
    if not parts:
        return ""
    meaning, unit, source = parts
    return "\n".join([str(label), meaning] + (["Unit: " + unit] if unit else []) + (["Source: " + source] if source else []))


def metadata_column_help(label) -> str:
    """0.14.0: the tooltip of a chosen VM annotation or label column ("annotation: KEY" / "label: KEY")."""
    kind, _, key = str(label).partition(": ")
    option = "--vm-annotation" if kind == "annotation" else "--vm-label"
    return "\n".join([str(label), "Value of the VM %s %s, chosen with %s; empty when the VM does not carry it or the "
                      "target is not a VM" % (kind, key, option), "Source: VirtualMachine metadata.%ss" % kind])


def first_sentence(text) -> str:
    text = str(text or "").replace("`", "").strip()
    m = _SENTENCE.match(text)
    text = m.group(1) if m else text
    if len(text) > SENTENCE_MAX:  # cut at a word, the full text is one click away
        text = text[:SENTENCE_MAX].rsplit(" ", 1)[0].rstrip(",;:(") + " ..."
    return text


def rule_tip(rule) -> str:
    """Title, severity, scope and the first sentence of the rationale of a rule."""
    rule = rule or {}
    return "\n".join(x for x in (str(rule.get("id", "")), str(rule.get("title", "")),
                                 "%s, scope %s" % (rule.get("severity", ""), rule.get("scope", "")),
                                 first_sentence(rule.get("rationale", ""))) if x.strip(", "))


def severity_counts(findings) -> str:
    n = {}
    for f in findings:
        n[f.severity] = n.get(f.severity, 0) + 1
    return ", ".join("%d %s" % (n[s], s) for s in ("critical", "warning", "info") if n.get(s)) or "no finding"


def vm_tip(vm, findings) -> str:
    state = "running on %s" % (vm.node or "an unknown node") if vm.running else "stopped"
    return "\n".join(("%s/%s" % (vm.namespace, vm.name),
                      "%s, %s" % (vm.os_name or vm.os_family, state),
                      "%d vCPU, %g GiB" % (vm.vcpu, round(vm.memory_gib or 0, 2)),
                      "Findings: " + severity_counts(findings)))


def host_tip(h, findings) -> str:
    lines = [h.name]
    if h.vms_running is not None:
        lines.append("%d running VM%s, %s vCPU on %s threads" % (h.vms_running, "" if h.vms_running == 1 else "s",
                                                                 h.vcpu_running, h.threads if h.threads else "?"))
    if h.memory_running_gib is not None:
        lines.append("%g GiB guest memory of %s GiB allocatable" % (h.memory_running_gib,
                                                                   "%g" % h.alloc_memory_gib if h.alloc_memory_gib else "?"))
    lines.append("Findings: " + severity_counts(findings))
    return "\n".join(lines)
