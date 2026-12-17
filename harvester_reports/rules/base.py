from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

SEVERITIES = ("critical", "warning", "info")


@dataclass
class Result:
    status: str  # pass | finding | na
    detail: str = ""


@dataclass
class Finding:
    rule_id: str
    severity: str
    target: str
    detail: str


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    scope: str
    rationale: str
    fix: str
    restart: bool
    references: List[str] = field(default_factory=list)
    check: Optional[Callable] = None        # (VMRecord, config) -> Result
    check_fleet: Optional[Callable] = None  # (vms, cluster, config) -> (List[Finding], counts dict)
    # 0.13.0: a finding of this rule can block or stall an upgrade (a node drain): listed in the Upgrade tab
    upgrade_blocker: bool = False


def all_rules() -> List[Rule]:
    from harvester_reports.rules.vm_rules import VM_RULES
    from harvester_reports.rules.fleet_rules import FLEET_RULES
    from harvester_reports.metrics import METRIC_RULES
    from harvester_reports.rules.availability_rules import AVAILABILITY_RULES
    from harvester_reports.rules.windows_rules import WINDOWS_RULES
    from harvester_reports.rules.storage_rules import STORAGE_RULES
    from harvester_reports.rules.cluster_rules import CLUSTER_RULES
    from harvester_reports.rules.host_rules import HOST_CLUSTER_RULES, HOST_RULES
    from harvester_reports.rules.events_rules import EVENTS_RULES
    from harvester_reports.rules.longhorn_rules import LONGHORN_RULES
    from harvester_reports.rules.upgrade_rules import UPGRADE_RULES
    from harvester_reports.rules.node_vm_rules import NODE_VM_RULES
    from harvester_reports.rules.uefi_rules import UEFI_RULES
    return (VM_RULES + FLEET_RULES + AVAILABILITY_RULES + WINDOWS_RULES + STORAGE_RULES + CLUSTER_RULES
            + METRIC_RULES + HOST_RULES + HOST_CLUSTER_RULES + EVENTS_RULES + LONGHORN_RULES + UPGRADE_RULES
            + NODE_VM_RULES + UEFI_RULES)


def run_rules(vms, cluster, config, rules: Optional[List[Rule]] = None) -> Tuple[List[Finding], Dict[str, Dict[str, int]]]:
    rules = rules if rules is not None else all_rules()
    findings: List[Finding] = []
    counts: Dict[str, Dict[str, int]] = {}
    for rule in rules:
        c = counts.setdefault(rule.id, {"pass": 0, "finding": 0, "na": 0})
        if rule.check_fleet:
            fs, fc = rule.check_fleet(vms, cluster, config)
            findings.extend(fs)
            for k in c:
                c[k] += fc.get(k, 0)
            continue
        for vm in vms:
            res = rule.check(vm, config)
            c[res.status] += 1
            if res.status == "finding":
                findings.append(Finding(rule.id, rule.severity, "%s/%s" % vm.key, res.detail))
    if getattr(cluster, "bundle_incomplete", False):
        # 0.14.0: a bundle without Kubernetes objects; a rule that evaluated nothing (no VM, no cluster
        # object) is not evaluable, never silently absent
        for c in counts.values():
            if not any(c.values()):
                c["na"] = 1
    return findings, counts
