"""Library API: audit one cluster, serialise, merge several results.

This module is the stable surface (semver from 0.2.0): audit, merge, AuditResult, ClusterAudit,
and the renderers re-exported from harvester_reports.report.
"""
import copy
import dataclasses
import datetime
import math
import os
import typing
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional

from harvester_reports import __version__
from harvester_reports.errors import ConfigError, SourceError, make_error, read_error_reason
from harvester_reports.model import ClusterFacts
from harvester_reports.report import render_csv, render_html, render_json  # noqa: F401 (public API)

RULE_SEVERITIES = ("critical", "warning", "info")

SCHEMA_VERSION = 1
Progress = Optional[Callable[[str, str], None]]


@dataclass
class ClusterAudit:
    name: str
    source: str  # "live" | "bundle"
    harvester_version: Optional[str]
    vms: list = field(default_factory=list)       # List[VMRecord]
    cluster: ClusterFacts = field(default_factory=ClusterFacts)
    findings: list = field(default_factory=list)  # List[Finding]
    counts: dict = field(default_factory=dict)    # rule id -> {"pass", "finding", "na"}
    errors: List[dict] = field(default_factory=list)  # structured errors, see errors.py

    @property
    def hosts(self) -> list:
        """The HostRecords of the cluster (0.8.0; empty for a report written before)."""
        return self.cluster.hosts


@dataclass
class AuditResult:
    tool_version: str
    generated_at: str  # ISO UTC "YYYY-MM-DDTHH:MM:SSZ"
    rules: List[dict] = field(default_factory=list)
    clusters: List[ClusterAudit] = field(default_factory=list)

    def to_dict(self) -> dict:
        return _json_safe({
            "schema_version": SCHEMA_VERSION,
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "rules": self.rules,
            "clusters": [{
                "name": c.name, "source": c.source, "harvester_version": c.harvester_version,
                "vms": [dataclasses.asdict(v) for v in c.vms],
                "cluster": dataclasses.asdict(c.cluster),
                "findings": [dataclasses.asdict(f) for f in c.findings],
                "counts": c.counts, "errors": c.errors,
            } for c in self.clusters],
        })

    @classmethod
    def from_dict(cls, d: dict) -> "AuditResult":
        if not isinstance(d, dict):
            raise ConfigError("not a harvester-reports report: expected a JSON object")
        if "schema_version" not in d:
            if "meta" in d and "vms" in d:
                return _from_legacy(d)
            raise ConfigError("not a harvester-reports report: no schema_version")
        version = d["schema_version"]
        if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
            raise ConfigError("unsupported report schema_version %r (this version reads %d)" % (version, SCHEMA_VERSION))
        try:
            return cls(tool_version=d.get("tool_version", ""), generated_at=d.get("generated_at", ""),
                       rules=[_validate_rule(r) for r in d.get("rules") or []],
                       clusters=[_cluster_from_dict(c) for c in d.get("clusters") or []])
        except (TypeError, AttributeError, KeyError, ValueError) as exc:
            raise ConfigError("malformed report: %s" % exc)


def _json_safe(obj):
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (set, frozenset)):
        return sorted(_json_safe(v) for v in obj)
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    return obj


def _build(cls, data: dict):
    """Rebuild a dataclass, ignoring unknown keys and turning lists back into sets where typed so."""
    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name not in data:
            continue
        value = data[f.name]
        if typing.get_origin(f.type) is set and value is not None:
            value = set(value)
        kwargs[f.name] = value
    return cls(**kwargs)


def _validate_rule(r: dict) -> dict:
    if not isinstance(r, dict):
        raise ValueError("a rule must be a mapping, got %s" % type(r).__name__)
    missing = [k for k in ("id", "severity", "title") if k not in r]
    if missing:
        raise ValueError("rule missing required key(s): %s" % ", ".join(missing))
    if r["severity"] not in RULE_SEVERITIES:
        raise ValueError("rule %r has an invalid severity: %r" % (r.get("id"), r["severity"]))
    return dict(r)


def _normalise_error(err) -> dict:
    if isinstance(err, dict) and "code" in err and "message" in err:
        return dict(err)
    text = str(err.get("message", err) if isinstance(err, dict) else err)
    if text.startswith("VM "):
        code = "vm_parse_failed"
    elif text.startswith("prometheus "):
        code = "metrics_timeout" if "timed out" in text else "metrics_failed"
    elif text.startswith("guest "):
        code = "guest_info_failed"
    elif text.startswith("no yamls"):
        code = "bundle_no_yamls"
    elif text.startswith("cannot read "):
        code = "bundle_file_unreadable"
    else:
        code = "read_failed"
    return make_error(code, text)


def _facts_from_dict(data: dict):
    from harvester_reports.model import HostRecord
    facts = _build(ClusterFacts, data or {})
    facts.errors = [_normalise_error(e) for e in facts.errors]
    facts.hosts = [h if isinstance(h, HostRecord) else _build(HostRecord, h) for h in facts.hosts or []]
    return facts


def _vm_from_dict(data: dict):
    from harvester_reports.drivers import normalise_driver
    from harvester_reports.model import VMRecord
    vm = _build(VMRecord, data)
    vm.drivers = [normalise_driver(d) for d in vm.drivers or []]
    return vm


def _cluster_parts(vms, facts, findings):
    from harvester_reports.rules.base import Finding
    return ([_vm_from_dict(v) for v in vms or []], _facts_from_dict(facts),
            [_build(Finding, f) for f in findings or []])


def _cluster_from_dict(c: dict) -> ClusterAudit:
    vms, facts, findings = _cluster_parts(c.get("vms"), c.get("cluster"), c.get("findings"))
    return ClusterAudit(name=c["name"], source=c.get("source", ""), harvester_version=c.get("harvester_version"),
                        vms=vms, cluster=facts, findings=findings, counts=dict(c.get("counts") or {}),
                        errors=[_normalise_error(e) for e in c.get("errors") or []])


def _from_legacy(d: dict) -> AuditResult:
    """Convert a 0.1.0 report.json (meta, cluster, vms, findings, counts) to a one-cluster result."""
    try:
        meta = d.get("meta") or {}
        vms, facts, findings = _cluster_parts(d.get("vms"), d.get("cluster"), d.get("findings"))
        cluster = ClusterAudit(name=meta.get("cluster") or "cluster", source=meta.get("source", ""),
                               harvester_version=facts.version, vms=vms, cluster=facts, findings=findings,
                               counts=dict(d.get("counts") or {}), errors=copy.deepcopy(facts.errors))
    except (TypeError, AttributeError, KeyError, ValueError) as exc:
        raise ConfigError("malformed 0.1.0 report: %s" % type(exc).__name__)
    return AuditResult(tool_version=meta.get("version", ""), generated_at=meta.get("generated", ""),
                       rules=rules_catalog(), clusters=[cluster])


def rules_catalog(rules=None) -> List[dict]:
    """The rules of the running version (or the given Rule list), as plain dicts (the report needs
    rationale and fix too). Without a list: the built-in rules and the built-in known issues."""
    if rules is None:
        from harvester_reports.known_issues import builtin_rules
        from harvester_reports.rules.base import all_rules
        rules = all_rules() + builtin_rules()
    return [{"id": r.id, "severity": r.severity, "title": r.title, "scope": r.scope, "restart": r.restart,
             "references": list(r.references), "rationale": r.rationale, "fix": r.fix,
             "upgrade_blocker": bool(getattr(r, "upgrade_blocker", False))} for r in rules]


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _resolve_config(config) -> dict:
    from harvester_reports.config import load_config, merge_config
    if config is None:
        return merge_config({})
    if isinstance(config, dict):
        return merge_config(config)
    if isinstance(config, (str, os.PathLike)):
        try:
            return load_config(os.fspath(config))
        except ImportError as exc:
            raise ConfigError(str(exc))
    raise ConfigError("config must be None, a dict or a path, got %s" % type(config).__name__)


def _load_drivers(path, cluster_name=None):
    import csv
    from harvester_reports.drivers import load_driver_csv
    try:
        return load_driver_csv(path, cluster_name=cluster_name)
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise ConfigError("cannot read drivers CSV %s: %s" % (path, read_error_reason(exc)))
    except ValueError as exc:  # missing columns: the message names the columns, not the content
        raise ConfigError(str(exc))


def _load_guest_nics(path, cluster_name=None):
    import csv
    from harvester_reports.guest_network import load_guest_nics_csv
    try:
        return load_guest_nics_csv(path, cluster_name=cluster_name)
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise ConfigError("cannot read guest NIC CSV %s: %s" % (path, read_error_reason(exc)))
    except ValueError as exc:  # missing columns: the message names the columns, not the content
        raise ConfigError(str(exc))


def audit(kubeconfig=None, bundle=None, cluster_name=None, config=None, context=None, guest=True,
          drivers_csv=None, prometheus_url=None, prometheus_token=None, window="24h",
          progress: Progress = None, timeout: float = 60, collect_guest_drivers: bool = False,
          guest_nics_csv=None, known_issues=None) -> AuditResult:
    """Audit one cluster, live (kubeconfig path, read-only kubectl) or from a support bundle, or
    both: with a kubeconfig and a bundle, the current state comes from the API (and Prometheus) and
    the host files (supportconfig, OEM files, kernel log) from the bundle.
    collect_guest_drivers (live only) asks the guest agent of each running VM for its PCI device
    drivers, through one exec in the virt-launcher pod (needs create on pods/exec).
    guest_nics_csv (0.10.0): the network adapter settings written in the guests by
    scripts/collect-guest-drivers.ps1 -NicOutFile (live or bundle).
    known_issues (0.13.0): a YAML file that replaces the built-in known issues table; an invalid entry
    is reported (error code known_issues_invalid) and skipped."""
    from harvester_reports.drivers import apply_drivers
    from harvester_reports.guest_network import apply_guest_nics
    from harvester_reports.metrics import collect_host_metrics, collect_metrics
    from harvester_reports.model import build_model
    from harvester_reports.rules.base import run_rules
    from harvester_reports.sources.bundle import attach_host_files, bundle_time, load_bundle
    from harvester_reports.sources.live import load_live

    if kubeconfig is None and bundle is None:
        raise ConfigError("give a kubeconfig, a bundle, or both (live audit with the host files of a bundle)")
    if collect_guest_drivers and kubeconfig is None:
        raise ConfigError("guest driver collection needs a live cluster (kubeconfig): a support bundle has no "
                          "guest agent connection; use a drivers CSV instead")
    notify = progress or (lambda step, message: None)
    cfg = _resolve_config(config)
    table = _known_issues_table(known_issues)
    name = cluster_name or "cluster"

    if bundle is not None and not os.path.exists(os.fspath(bundle)):
        raise SourceError("bundle not found: %s" % os.fspath(bundle), code="bundle_no_yamls")
    if kubeconfig is None:
        notify("read", "reading support bundle")
        try:
            snap = load_bundle(os.fspath(bundle))
        except ImportError as exc:
            raise SourceError(str(exc))
    else:
        kubeconfig = os.fspath(kubeconfig)
        if not os.path.isfile(kubeconfig):
            raise ConfigError("kubeconfig not found: %s" % kubeconfig)
        notify("read", "reading the cluster through kubectl")
        snap = load_live(kubeconfig, context, guest=guest, timeout=timeout, collect_drivers=collect_guest_drivers,
                         progress=lambda done, total: notify("drivers", "guest drivers: %d/%d" % (done, total)))
        if bundle is not None:  # combined mode: current state from the API, host files from the bundle
            notify("read", "reading the host files of the support bundle")
            attach_host_files(snap, os.fspath(bundle), bundle_time(os.fspath(bundle)))

    notify("model", "normalising %d VM objects" % len(snap.objects.get("VirtualMachine", [])))
    vms, facts = build_model(snap, cfg)
    if drivers_csv:
        # cluster_name (not the display name, which defaults to "cluster") so an unnamed audit
        # never filters out every row of an explicitly-named drivers.csv by accident.
        apply_drivers(vms, _load_drivers(drivers_csv, cluster_name))
    apply_guest_nics(vms, _load_guest_nics(guest_nics_csv, cluster_name) if guest_nics_csv else None)
    if snap.host_files and facts.hosts and not any(
            (h.sources.get("bundle") or {}).get("status") in ("ok", "partial") and (h.sources.get("api") or {}).get(
                "status") == "ok" for h in facts.hosts) and facts.nodes:
        facts.errors.append(make_error("host_files_no_match", "no node of the cluster matches a host of the support "
                                       "bundle: is it the bundle of this cluster?", kind="HostFiles"))
    if prometheus_url:
        notify("metrics", "querying Prometheus")
        facts.errors.extend(collect_metrics(vms, prometheus_url, prometheus_token, window, timeout=timeout))
        facts.errors.extend(collect_host_metrics(facts.hosts, prometheus_url, prometheus_token, window,
                                                 timeout=timeout))
    from harvester_reports.rules.base import all_rules
    rules = all_rules()
    if table is not None:
        facts.known_issues = table.info()
        facts.errors.extend(copy.deepcopy(table.errors))
        rules = rules + table.rules()
    else:
        facts.errors.append(make_error("known_issues_invalid", "known issues table not loaded: PyYAML is not "
                                       "installed (pip install pyyaml)", kind="KnownIssues"))
    notify("rules", "running the rules on %d VMs" % len(vms))
    findings, counts = run_rules(vms, facts, cfg, rules)
    cluster = ClusterAudit(name=name, source=snap.source, harvester_version=facts.version, vms=vms,
                           cluster=facts, findings=findings, counts=counts, errors=copy.deepcopy(facts.errors))
    result = AuditResult(tool_version=__version__, generated_at=_now(), rules=rules_catalog(rules), clusters=[cluster])
    notify("done", "%d VMs, %d findings" % (len(vms), len(findings)))
    return result


def _known_issues_table(path):
    """The known issues table of an audit: the built-in one, or the file that replaces it (ConfigError
    when that file cannot be read); None when PyYAML is missing for the built-in table."""
    from harvester_reports.known_issues import load_table
    try:
        return load_table(os.fspath(path) if path is not None else None)
    except ConfigError:
        if path is not None:
            raise
        return None


def merge(results: Iterable[AuditResult]) -> AuditResult:
    """One result with the clusters of all inputs; cluster names must be unique."""
    results = list(results)
    clusters, stamps, seen = [], [], set()
    for r in results:
        stamps.append(r.generated_at)
        for c in r.clusters:
            if c.name in seen:
                raise ConfigError("duplicate cluster name in merge: %s" % c.name)
            seen.add(c.name)
            clusters.append(copy.deepcopy(c))
    if not stamps:
        raise ConfigError("nothing to merge")
    # the rules of this version, plus the known issues of the inputs (each may have used another table)
    rules = rules_catalog()
    ids = {r["id"] for r in rules}
    for r in results:
        for rule in r.rules:
            if rule.get("scope") == "known issue" and rule["id"] not in ids:
                ids.add(rule["id"])
                rules.append(dict(rule))
    return AuditResult(tool_version=__version__, generated_at=max(stamps), rules=rules, clusters=clusters)
