"""0.9.0 cluster rules on Kubernetes Warning events and PodDisruptionBudgets (scope "cluster").

Both are "not evaluable" when the kind was not read (no right on events or poddisruptionbudgets,
or a report written before 0.9.0)."""
from collections import defaultdict

from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import counts

K8S_EVENTS = "https://kubernetes.io/docs/reference/kubernetes-api/cluster-resources/event-v1/"
K8S_PDB = "https://kubernetes.io/docs/tasks/run-application/configure-pdb/"
K8S_DRAIN = "https://kubernetes.io/docs/tasks/administer-cluster/safely-drain-node/"
KV_MIGRATION_PDB = "https://kubevirt.io/user-guide/cluster_admin/node_maintenance/"
LONGHORN_DRAIN = "https://longhorn.io/docs/1.9.0/maintenance/maintenance/"


def _events_warnings(vms, cluster, cfg):
    events = cluster.all_warning_events()
    if events is None or cluster.event_namespaces == []:
        # not read, or a bundle without any events file: unknown, never "no warning"
        return [], counts(n=1)
    if not events:
        return [], counts(p=1)
    by_reason = defaultdict(list)
    for ev in events:
        by_reason[ev.get("reason") or "unknown"].append(ev)
    limit = cfg["events_repeat_warn"]
    findings = []
    for reason, evs in sorted(by_reason.items(), key=lambda kv: (-sum(e.get("count", 1) for e in kv[1]), kv[0])):
        total = sum(e.get("count", 1) for e in evs)
        kinds = sorted({e.get("kind") or "?" for e in evs})
        objects = {(e.get("kind"), e.get("namespace"), e.get("name")) for e in evs}
        top = max(evs, key=lambda e: (e.get("count", 1), e.get("last") or ""))
        last = max(e.get("last") or "" for e in evs)
        ns = "" if top.get("kind") in ("Node", "PersistentVolume", "StorageClass") else top.get("namespace")
        where = "%s %s" % (top.get("kind") or "?", "/".join(x for x in (ns, top.get("name")) if x))
        detail = "%d event(s), %d occurrence(s) on %d object(s) (%s), last %s; most repeated: %s x%d: %s" % (
            len(evs), total, len(objects), ", ".join(kinds), last[:16].replace("T", " ") or "unknown", where,
            top.get("count", 1), (top.get("message") or "")[:160])
        severity = "warning" if top.get("count", 1) >= limit else "info"
        findings.append(Finding("EVENTS-WARNINGS", severity, "events/" + reason, detail))
    return findings, counts(f=len(findings))


def expected_pdb(p) -> str:
    """Why a PDB that allows no disruption is expected (not reported), else ""."""
    if "VirtualMachineInstance" in (p.get("owners") or []) or p.get("name", "").startswith("kubevirt-disruption-budget-"):
        return "KubeVirt migration budget"
    if p.get("namespace") == "longhorn-system" and (p.get("name", "").startswith("instance-manager-")
                                                   or (p.get("selector") or {}).get("longhorn.io/component")
                                                   == "instance-manager"):
        return "Longhorn instance manager budget"
    return ""


def _pdb_blocks_drain(vms, cluster, cfg):
    pdbs = cluster.pdbs
    if pdbs is None:
        return [], counts(n=1)
    # a bundle holds the budgets of the namespaces it collected only: a VM namespace not among them
    # leaves the drain of its VMs' nodes unknown (cluster.pdb_namespaces None: a live read, all)
    read = None if cluster.pdb_namespaces is None else set(cluster.pdb_namespaces)
    unread = sorted({vm.namespace for vm in vms} - read) if read is not None else []
    findings, unknown = [], 0
    for p in sorted(pdbs, key=lambda x: (x.get("namespace", ""), x.get("name", ""))):
        if expected_pdb(p):
            continue
        if p.get("disruptions_allowed") is None or p.get("expected_pods") is None:
            unknown += 1  # no status yet (or not read): whether it blocks a drain is unknown
            continue
        if p["disruptions_allowed"] > 0 or not p["expected_pods"]:
            continue
        budget = ("minAvailable %s" % p["min_available"] if p.get("min_available") is not None
                  else "maxUnavailable %s" % p.get("max_unavailable"))
        selector = ", ".join("%s=%s" % kv for kv in sorted((p.get("selector") or {}).items())) or "no matchLabels"
        findings.append(Finding("PDB-BLOCKS-DRAIN", "warning", "pdb/%s/%s" % (p.get("namespace"), p.get("name")),
                                "%s with %s of %s pod(s) healthy: no disruption allowed, draining a node that runs one "
                                "of its pods waits (selector %s)" % (budget, p.get("current_healthy"),
                                                                      p.get("expected_pods"), selector)))
    gap = 1 if unread or unknown else 0
    return findings, counts(f=len(findings), n=gap, p=(1 if not findings and not gap else 0))


EVENTS_RULES = [
    Rule("EVENTS-WARNINGS", "Kubernetes Warning events", "info", "cluster",
         "Warning events of the cluster (failed migrations, volume attach or mount failures, evictions, nodes not "
         "ready...) aggregated by reason, with the object most concerned. Events live about an hour unless they "
         "repeat: they show what is failing now. A reason whose event repeated events_repeat_warn times (10) or more "
         "is a warning. The events of a VM, its virt-launcher pod and volumes, and of a node, are shown in their side "
         "panel. A support bundle holds the events of some namespaces only (the Collection tab lists them); without any "
         "events file the rule is not evaluable.",
         "Read the events of the object (`kubectl describe`), fix the cause named by the reason (storage, network, "
         "scheduling), then check that the event stops repeating.",
         False, [K8S_EVENTS], check_fleet=_events_warnings),
    Rule("PDB-BLOCKS-DRAIN", "PodDisruptionBudget that blocks node drains", "warning", "cluster",
         "A PodDisruptionBudget with no disruption allowed (disruptionsAllowed 0, for example minAvailable equal to "
         "the replicas) makes a drain of any node running one of its pods wait forever: maintenance mode and "
         "upgrades stall on that node. Expected budgets are left out: those KubeVirt creates for a VM during its "
         "live migration (owned by the VMI, named kubevirt-disruption-budget-*), and Longhorn's instance manager "
         "budgets, which Longhorn removes itself during a drain according to its node drain policy. Not evaluable when "
         "the PodDisruptionBudgets of a VM namespace were not read (the Collection tab lists the namespaces read from a "
         "support bundle) or a budget has no status yet.",
         "Scale the workload so that at least one disruption is allowed, relax minAvailable or maxUnavailable, or "
         "move the single replica off the node before the maintenance.",
         False, [K8S_PDB, K8S_DRAIN, KV_MIGRATION_PDB, LONGHORN_DRAIN], check_fleet=_pdb_blocks_drain,
         upgrade_blocker=True),
]
