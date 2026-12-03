"""0.4.0 network and cluster rules."""
from collections import defaultdict

from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import KV_CPU_DEDICATED, counts, evaluate, parse_json

HV_CLUSTER_NET = "https://docs.harvesterhci.io/v1.8/networking/index"
HV_SETTINGS = "https://docs.harvesterhci.io/v1.8/advanced/index"
HV_HOST = "https://docs.harvesterhci.io/v1.8/host/"
KV_RUN_STRATEGIES = "https://kubevirt.io/user-guide/compute/run_strategies/"
KV_HW_CPU = "https://kubevirt.io/user-guide/compute/virtual_hardware/"

OBSOLETE_LABEL = "node-labeller.kubevirt.io/obsolete-host-model"
GAP_STRATEGIES = ("Manual", "Once")


def _mtu(vms, cluster, cfg):
    if "VlanConfig" not in cluster.collected:
        return [], counts(n=1)
    by_net = defaultdict(set)
    for vc in cluster.vlanconfigs:
        by_net[vc["cluster_network"]].add(vc["mtu"])
    findings, c = [], counts()
    for net in sorted(by_net):
        if len(by_net[net]) > 1:
            findings.append(Finding("NET-MTU-CONSISTENCY", "warning", "clusternetwork/" + net,
                                    "VLAN configs set different MTUs: %s" % ", ".join(str(m) for m in sorted(by_net[net]))))
            c["finding"] += 1
        else:
            c["pass"] += 1
    for nad in cluster.nads:
        mtus = by_net.get(nad.get("cluster_network") or "")
        if nad.get("mtu") is None or not mtus or len(mtus) != 1:
            continue
        (expected,) = mtus
        if nad["mtu"] != expected:
            findings.append(Finding("NET-MTU-CONSISTENCY", "warning", "%s/%s" % (nad["namespace"], nad["name"]),
                                    "network MTU %d, cluster network %s MTU %d" % (nad["mtu"], nad["cluster_network"], expected)))
            c["finding"] += 1
        else:
            c["pass"] += 1
    if not c["pass"] and not c["finding"]:
        c["pass"] = 1  # no VLAN config: only the management network
    return findings, c


def _run_strategy(vms, cluster, cfg):
    def check(vm):
        if vm.run_strategy in GAP_STRATEGIES:
            return ("finding", "runStrategy %s: not restarted after a node failure or a crash" % vm.run_strategy)
        if vm.running_field is not None:
            return ("finding", "deprecated spec.running: use runStrategy (RerunOnFailure or Always)")
        if not vm.run_strategy:
            return ("na", "run strategy unknown")
        return ("pass", "")
    return evaluate("RUNSTRATEGY-HA-GAP", "info", vms, check)


def _enabled(raw, default):
    if not raw:
        return default
    conf = parse_json(raw)
    return bool(conf.get("enable")) if isinstance(conf, dict) else None


def _resilience(vms, cluster, cfg):
    if not cluster.settings_read:
        return [], counts(n=3)
    s = cluster.harvester_settings
    findings, c = [], counts()

    def absent_note(name):
        # the Setting kind was read but this exact object was never found at all (as opposed to
        # found with an explicit, confirmed empty value): say so, since the finding then reflects
        # Harvester's own default rather than a value actually seen in the snapshot.
        return "" if name in s else " (no %s setting object found: Harvester's default assumed)" % name

    def unit(name, state, severity, detail):
        if state is None:
            c["na"] += 1
        elif state:
            c["pass"] += 1
        else:
            c["finding"] += 1
            findings.append(Finding("CLUSTER-RESILIENCE-SETTINGS", severity, "settings/" + name,
                                    detail + absent_note(name)))

    unit("vm-force-reset-policy", _enabled(s.get("vm-force-reset-policy"), True), "warning",
         "disabled: VMs of a failed node are not restarted elsewhere")
    unit("auto-rotate-rke2-certs", _enabled(s.get("auto-rotate-rke2-certs"), False), "info",
         "disabled: RKE2 certificates must be rotated by hand before they expire")
    ntp_raw = s.get("ntp-servers", "")
    ntp = parse_json(ntp_raw) if ntp_raw else {}
    unit("ntp-servers", None if not isinstance(ntp, dict) else bool(ntp.get("ntpServers")), "warning",
         "no NTP server: guest clocks are set from the host after each migration")
    return findings, c


def _node_hygiene(vms, cluster, cfg):
    if not cluster.nodes:
        return [], counts(n=1)
    findings, c = [], counts()
    for n in cluster.nodes:
        notes = []
        if n.get("unschedulable") or n.get("maintenance"):
            notes.append("cordoned" + (", maintenance %s" % n["maintenance"] if n.get("maintenance") else ""))
        obsolete = (n.get("labels") or {}).get(OBSOLETE_LABEL)
        if obsolete:
            notes.append("obsolete host CPU model %s: host-model VMs cannot be scheduled here" % obsolete)
        if notes:
            findings.append(Finding("NODE-HYGIENE", "info", n["name"], "; ".join(notes)))
            c["finding"] += 1
        else:
            c["pass"] += 1
    # 0.8.0: kernel and OS image differences moved to HOST-VERSION-SKEW (one finding per host)
    managers = [n["name"] for n in cluster.nodes if (n.get("labels") or {}).get("cpumanager") == "true"]
    dedicated = [vm for vm in vms if vm.dedicated_cpu]
    if dedicated and len(managers) < 2:
        findings.append(Finding("NODE-HYGIENE", "info", "nodes/cpumanager",
                                "%d VM(s) with dedicated CPUs, %d node(s) with the CPU manager: they cannot migrate"
                                % (len(dedicated), len(managers))))
        c["finding"] += 1
    else:
        c["pass"] += 1
    return findings, c


CLUSTER_RULES = [
    Rule("NET-MTU-CONSISTENCY", "Inconsistent MTU in a cluster network", "warning", "cluster",
         "VLAN configs of the same cluster network with different MTUs, or a VM network whose MTU differs from "
         "its cluster network, drop large frames depending on the node a VM runs on.",
         "Use one MTU per cluster network in every VLAN config and network definition.",
         False, [HV_CLUSTER_NET], check_fleet=_mtu),
    Rule("RUNSTRATEGY-HA-GAP", "VM not restarted automatically after a failure", "info", "all VMs",
         "With runStrategy Manual or Once, or the deprecated spec.running, a VM stopped by a node failure or a "
         "crash is not restarted by KubeVirt.",
         "Use runStrategy RerunOnFailure (Harvester's default) or Always.",
         False, [KV_RUN_STRATEGIES], check_fleet=_run_strategy),
    Rule("CLUSTER-RESILIENCE-SETTINGS", "Cluster settings that weaken recovery", "info", "cluster",
         "vm-force-reset-policy disabled leaves the VMs of a failed node down; without automatic RKE2 "
         "certificate rotation an expired certificate stops the cluster; without NTP servers the hosts drift, "
         "and the guest clock is set from the host after each live migration.",
         "Enable vm-force-reset-policy and auto-rotate-rke2-certs, and set ntp-servers.",
         False, [HV_SETTINGS], check_fleet=_resilience),
    Rule("NODE-HYGIENE", "Node state differences", "info", "cluster",
         "Cordoned or maintenance nodes reduce capacity, an obsolete host CPU model label keeps host-model VMs "
         "off a node, and dedicated-CPU VMs need the CPU manager on at least two nodes to migrate. Version "
         "differences between nodes are reported per host by HOST-VERSION-SKEW (since 0.8.0).",
         "Finish maintenance, review the CPU model configuration, enable the CPU manager on more nodes.",
         False, [HV_HOST, KV_HW_CPU, KV_CPU_DEDICATED], check_fleet=_node_hygiene),
]
