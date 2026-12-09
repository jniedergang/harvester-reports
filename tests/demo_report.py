"""Synthetic demo reports for the tests and the README screenshots (no customer data): the fixture
bundle (with the synthetic host files of three nodes, tests/hostdata.py) with the guest drivers of
tests/fixtures/guest-drivers.csv (whql, attestation and vendor:SUSE LLC signatures), the guest NIC
settings of tests/fixtures/guest-nics.csv, and fake
node-exporter answers, and a variant read "live" where the account lacks rights (Forbidden
on two kinds and on exec), so the Collection tab shows the RBAC hints."""
import os

from harvester_reports import AuditResult, ClusterAudit, __version__
from harvester_reports.api import rules_catalog
from harvester_reports.config import merge_config
from harvester_reports.drivers import apply_drivers, load_driver_csv
from harvester_reports.errors import make_error
from harvester_reports.guest_network import apply_guest_nics, load_guest_nics_csv
from harvester_reports.metrics import collect_host_metrics
from harvester_reports.model import build_model
from harvester_reports.rules.base import run_rules
from harvester_reports.sources.bundle import load_bundle
from hostdata import demo_node_exporter

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
BUNDLE = os.path.join(FIXTURES, "bundle")
DRIVERS = os.path.join(FIXTURES, "guest-drivers.csv")
NICS = os.path.join(FIXTURES, "guest-nics.csv")
SA = "system:serviceaccount:default:harvester-reports"
FORBIDDEN = (("Setting", "settings", "harvesterhci.io"), ("LonghornVolume", "volumes", "longhorn.io"))


def demo_result(forbidden: bool = False, cluster_name: str = "demo") -> AuditResult:
    snap = load_bundle(BUNDLE)
    if forbidden:
        snap.source = "live"
        for kind, resource, group in FORBIDDEN:
            snap.objects.pop(kind, None)
            snap.collected.discard(kind)
            snap.errors.append(make_error(
                "read_failed", '%s: Error from server (Forbidden): %s.%s is forbidden: User "%s" cannot list resource '
                '"%s" in API group "%s" at the cluster scope' % (kind, resource, group, SA, resource, group), kind=kind))
        snap.drivers_collection = True
        snap.errors.append(make_error(
            "exec_forbidden", "guest drivers: exec forbidden (pods/exec not granted) (no further attempt in namespace "
            "demo)", kind="VirtualMachineInstance", target="demo/win-dc01"))
    cfg = merge_config({})
    vms, facts = build_model(snap, cfg)
    apply_drivers(vms, load_driver_csv(DRIVERS))
    apply_guest_nics(vms, load_guest_nics_csv(NICS))
    answers = demo_node_exporter()

    def fetch(url, params):
        return {"data": {"result": next((v for k, v in answers.items() if params["query"].startswith(k)), [])}}
    facts.errors.extend(collect_host_metrics(facts.hosts, "http://prometheus.demo", None, "24h", fetch=fetch,
                                             captured_at=snap.collected_at))
    findings, counts = run_rules(vms, facts, cfg)
    cluster = ClusterAudit(name=cluster_name, source=snap.source, harvester_version=facts.version, vms=vms,
                           cluster=facts, findings=findings, counts=counts, errors=list(facts.errors))
    return AuditResult(tool_version=__version__, generated_at=snap.collected_at or "", rules=rules_catalog(),
                       clusters=[cluster])
