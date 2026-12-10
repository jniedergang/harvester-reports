import json
import os
import re
import subprocess

import pytest

import harvester_reports
from harvester_reports import AuditResult, ClusterAudit, ConfigError, SourceError, audit, merge
from harvester_reports.known_issues import builtin_rules
from harvester_reports.model import ClusterFacts
from harvester_reports.rules.base import all_rules

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def test_audit_on_the_fixture_bundle():
    result = audit(bundle=FIXTURE, cluster_name="demo")
    assert isinstance(result, AuditResult)
    assert result.tool_version == harvester_reports.__version__
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", result.generated_at)
    assert [r["id"] for r in result.rules] == [r.id for r in all_rules() + builtin_rules()]
    assert {"id", "severity", "title", "scope", "restart", "references"} <= set(result.rules[0])
    (c,) = result.clusters
    assert isinstance(c, ClusterAudit)
    assert c.name == "demo" and c.source == "bundle"
    assert {v.name for v in c.vms} == {"win-dc01", "win-legacy", "linux-app", "win-modern", "win-sql"}
    assert isinstance(c.cluster, ClusterFacts)
    assert c.harvester_version == c.cluster.version
    assert "HW-EMULATED-NIC" in {f.rule_id for f in c.findings}
    assert c.counts["HW-EMULATED-NIC"]["finding"] >= 1
    assert c.errors == c.cluster.errors


def test_default_cluster_name():
    assert audit(bundle=FIXTURE).clusters[0].name == "cluster"


def test_exactly_one_source_is_required():
    with pytest.raises(ConfigError):
        audit()
    with pytest.raises(ConfigError):
        audit(kubeconfig="kc", bundle=FIXTURE)


def test_missing_bundle_is_a_source_error(tmp_path):
    with pytest.raises(SourceError):
        audit(bundle=str(tmp_path / "missing"))


def _dc_sizing_findings(result):
    return [f for f in result.clusters[0].findings if f.rule_id == "DC-SIZING"]


def test_config_as_dict_overrides_defaults():
    assert _dc_sizing_findings(audit(bundle=FIXTURE))
    assert not _dc_sizing_findings(audit(bundle=FIXTURE, config={"dc_min_vcpu": 1, "dc_min_memory_gib": 0}))


def test_config_as_path(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("dc_min_vcpu: 1\ndc_min_memory_gib: 0\n", encoding="utf-8")
    assert not _dc_sizing_findings(audit(bundle=FIXTURE, config=str(f)))


@pytest.mark.parametrize("bad", [["a list"], {"dc_min_vcpu": "four"}, {"dc_min_vcpu": True},
                                 {"dc_name_patterns": ["(unclosed"]}, {"vmdp_latest": []}])
def test_bad_config_is_a_config_error(bad):
    with pytest.raises(ConfigError):
        audit(bundle=FIXTURE, config=bad)


def test_unreadable_config_file_is_a_config_error_without_content(tmp_path):
    with pytest.raises(ConfigError):
        audit(bundle=FIXTURE, config=str(tmp_path / "missing.yaml"))
    f = tmp_path / "bad.yaml"
    f.write_text("dc_min_vcpu: [hidden-content\n", encoding="utf-8")
    with pytest.raises(ConfigError) as info:
        audit(bundle=FIXTURE, config=str(f))
    assert "hidden-content" not in str(info.value)


def test_bad_drivers_csv_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError):
        audit(bundle=FIXTURE, drivers_csv=str(tmp_path / "missing.csv"))


def test_drivers_csv_cluster_column_is_filtered_by_the_audit_cluster_name(tmp_path):
    # A drivers.csv from a merged, multi-cluster report fed back to a single named audit must not
    # apply another cluster's row to a same-named VM.
    f = tmp_path / "drivers.csv"
    f.write_text("cluster,namespace,vm,driver_name,driver_version\n"
                 "demo,demo,win-sql,SUSE Block Driver for Windows,2.6.0.20\n"
                 "other,demo,win-sql,SUSE Block Driver for Windows,9.9.9.9\n")
    result = audit(bundle=FIXTURE, cluster_name="demo", drivers_csv=str(f))
    vm = next(v for v in result.clusters[0].vms if v.name == "win-sql")
    assert [d["version"] for d in vm.drivers] == ["2.6.0.20"]


def test_drivers_csv_cluster_column_is_not_filtered_without_an_explicit_cluster_name(tmp_path):
    f = tmp_path / "drivers.csv"
    f.write_text("cluster,namespace,vm,driver_name,driver_version\n"
                 "demo,demo,win-sql,SUSE Block Driver for Windows,2.6.0.20\n"
                 "other,demo,win-sql,SUSE Block Driver for Windows,9.9.9.9\n")
    result = audit(bundle=FIXTURE, drivers_csv=str(f))  # no --cluster-name: default display name
    vm = next(v for v in result.clusters[0].vms if v.name == "win-sql")
    assert {d["version"] for d in vm.drivers} == {"2.6.0.20", "9.9.9.9"}


def test_progress_callback_steps(monkeypatch):
    import harvester_reports.metrics as metrics
    monkeypatch.setattr(metrics, "http_fetch", lambda url, params, token=None, timeout=60: {"data": {"result": []}})
    steps = []
    audit(bundle=FIXTURE, progress=lambda step, message: steps.append((step, message)))
    assert [s for s, _ in steps] == ["read", "model", "rules", "done"]
    assert all(isinstance(m, str) and m for _, m in steps)
    steps.clear()
    audit(bundle=FIXTURE, prometheus_url="http://prom", progress=lambda step, message: steps.append(step))
    assert steps == ["read", "model", "metrics", "rules", "done"]


def test_progress_callback_exceptions_propagate():
    class Stop(Exception):
        pass

    def cb(step, message):
        raise Stop(step)
    with pytest.raises(Stop):
        audit(bundle=FIXTURE, progress=cb)


def test_live_timeout_is_a_partial_error_not_a_crash(monkeypatch, tmp_path):
    kubeconfig = tmp_path / "kc"
    kubeconfig.write_text("", encoding="utf-8")
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(kwargs["timeout"])
        if "virtualmachineinstances.kubevirt.io" in cmd:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        return subprocess.CompletedProcess(cmd, 0, stdout='{"items": []}', stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = audit(kubeconfig=str(kubeconfig), timeout=5, guest=False)
    assert set(seen) == {5}
    codes = [(e["code"], e.get("kind")) for e in result.clusters[0].errors]
    assert ("read_timeout", "VirtualMachineInstance") in codes
    assert result.clusters[0].source == "live"


def test_live_audit_never_uses_the_kubeconfig_env(monkeypatch):
    monkeypatch.setenv("KUBECONFIG", "/somewhere")
    with pytest.raises(ConfigError):
        audit(bundle=None)


def test_live_audit_requires_an_existing_kubeconfig_file(tmp_path):
    missing = tmp_path / "missing"
    with pytest.raises(ConfigError, match="kubeconfig not found"):
        audit(kubeconfig=str(missing))


def test_round_trip_is_exact():
    result = audit(bundle=FIXTURE, cluster_name="demo")
    d = result.to_dict()
    assert d["schema_version"] == 1
    text = json.dumps(d, allow_nan=False)
    again = AuditResult.from_dict(json.loads(text))
    assert again == result
    assert isinstance(again.clusters[0].vms[0].hyperv, set)
    assert again.to_dict() == d


def test_to_dict_writes_none_instead_of_nan():
    result = audit(bundle=FIXTURE)
    result.clusters[0].vms[0].metrics["cpu_throttle_ratio"] = float("nan")
    result.clusters[0].vms[0].memory_gib = float("inf")
    d = result.to_dict()
    text = json.dumps(d, allow_nan=False)
    assert "NaN" not in text and "Infinity" not in text
    vm = d["clusters"][0]["vms"][0]
    assert vm["metrics"]["cpu_throttle_ratio"] is None and vm["memory_gib"] is None


def test_from_dict_refuses_a_future_major_schema():
    d = audit(bundle=FIXTURE).to_dict()
    d["schema_version"] = 2
    with pytest.raises(ConfigError):
        AuditResult.from_dict(d)
    with pytest.raises(ConfigError):
        AuditResult.from_dict({"something": "else"})


def _legacy_report():
    """The 0.1.0 report.json layout: meta, cluster, vms, findings, counts; errors as strings."""
    result = audit(bundle=FIXTURE, cluster_name="old")
    d = result.to_dict()["clusters"][0]
    d["cluster"]["errors"] = ["VM ns/x: boom", "Node: Forbidden", "prometheus rx_drops: HTTP Error 500"]
    return {"meta": {"cluster": "old", "source": "bundle", "version": "0.1.0", "generated": "2026-01-01T00:00:00Z"},
            "cluster": d["cluster"], "vms": d["vms"], "findings": d["findings"], "counts": d["counts"]}, result


def test_from_dict_reads_a_0_1_0_report():
    legacy, fresh = _legacy_report()
    old = AuditResult.from_dict(legacy)
    assert old.tool_version == "0.1.0" and old.generated_at == "2026-01-01T00:00:00Z"
    assert [r["id"] for r in old.rules] == [r.id for r in all_rules() + builtin_rules()]
    (c,) = old.clusters
    assert c.name == "old" and c.source == "bundle"
    assert c.vms == fresh.clusters[0].vms
    assert c.findings == fresh.clusters[0].findings
    assert c.counts == fresh.clusters[0].counts
    assert c.harvester_version == fresh.clusters[0].harvester_version
    assert [e["code"] for e in c.errors] == ["vm_parse_failed", "read_failed", "metrics_failed"]
    assert all(set(e) >= {"code", "message"} for e in c.cluster.errors)
    json.dumps(old.to_dict(), allow_nan=False)


def test_from_dict_reads_a_real_0_1_0_report_fixture():
    """This fixture was built by actually running the v0.1.0 tag on the shared bundle fixture
    (git worktree add v0.1.0, harvester_reports.cli audit --bundle tests/fixtures/bundle), not
    hand-written, so it exercises the real 0.1.0 report.json layout byte for byte."""
    path = os.path.join(os.path.dirname(__file__), "fixtures", "report-0.1.0.json")
    with open(path, encoding="utf-8") as fh:
        legacy = json.load(fh)
    old = AuditResult.from_dict(legacy)
    assert old.tool_version == "0.1.0"
    (c,) = old.clusters
    assert c.name == "legacy" and c.source == "bundle"
    assert {v.name for v in c.vms} == {"win-dc01", "win-legacy", "linux-app"}
    assert c.harvester_version == "v1.8.2"
    assert [r["id"] for r in old.rules] == [r.id for r in all_rules() + builtin_rules()]
    json.dumps(old.to_dict(), allow_nan=False)
    merged = merge([old, audit(bundle=FIXTURE, cluster_name="current")])
    assert [c.name for c in merged.clusters] == ["legacy", "current"]


def test_merge_two_results():
    a = audit(bundle=FIXTURE, cluster_name="a")
    b = audit(bundle=FIXTURE, cluster_name="b")
    a.generated_at, b.generated_at = "2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"
    a.tool_version = "0.0.9"
    m = merge([a, b])
    assert [c.name for c in m.clusters] == ["a", "b"]
    assert m.generated_at == "2026-02-01T00:00:00Z"
    assert m.tool_version == harvester_reports.__version__
    assert [r["id"] for r in m.rules] == [r.id for r in all_rules() + builtin_rules()]
    assert merge(iter([a])).clusters[0].name == "a"


def test_merge_refuses_duplicate_cluster_names():
    a = audit(bundle=FIXTURE, cluster_name="same")
    with pytest.raises(ConfigError, match="same"):
        merge([a, audit(bundle=FIXTURE, cluster_name="same")])


def test_merge_of_nothing_is_a_config_error():
    with pytest.raises(ConfigError):
        merge([])


def test_from_dict_rejects_a_malformed_rule_entry():
    d = audit(bundle=FIXTURE).to_dict()
    d["rules"][0] = {"id": "ONLY-ID"}  # missing severity and title
    with pytest.raises(ConfigError):
        AuditResult.from_dict(d)
    d2 = audit(bundle=FIXTURE).to_dict()
    d2["rules"][0] = {"id": "X", "severity": "nope", "title": "t"}  # invalid severity
    with pytest.raises(ConfigError):
        AuditResult.from_dict(d2)


def test_cluster_audit_cluster_defaults_to_fresh_facts_so_to_dict_never_crashes():
    c = ClusterAudit(name="x", source="bundle", harvester_version=None)
    assert isinstance(c.cluster, ClusterFacts)
    result = AuditResult(tool_version="t", generated_at="2026-01-01T00:00:00Z", rules=[], clusters=[c])
    result.to_dict()  # must not raise


def test_cluster_errors_are_independent_of_cluster_facts_errors(monkeypatch, tmp_path):
    kubeconfig = tmp_path / "kc"
    kubeconfig.write_text("", encoding="utf-8")

    def fake_run(cmd, **kwargs):
        if "nodes" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Forbidden")
        return subprocess.CompletedProcess(cmd, 0, stdout='{"items": []}', stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = audit(kubeconfig=str(kubeconfig), guest=False)
    cluster = result.clusters[0]
    assert cluster.errors, "sanity: there should be a partial error to mutate"
    cluster.cluster.errors[0]["message"] = "mutated"
    assert cluster.errors[0]["message"] != "mutated"
    cluster.cluster.errors.append({"code": "x", "message": "extra"})
    assert len(cluster.errors) != len(cluster.cluster.errors)


def test_unknown_config_key_is_a_warning_not_a_print(capsys):
    with pytest.warns(UserWarning, match="unknown_key"):
        audit(bundle=FIXTURE, config={"unknown_key": 1})
    assert capsys.readouterr().err == ""


NEW_VM_FIELDS = ("os_version_id", "os_kernel_release", "cpu_features", "termination_grace_seconds",
                 "reserved_memory_gib", "panic_devices")
NEW_FACT_FIELDS = ("default_cpu_model", "default_grace_seconds", "migration_network",
                   "additional_guest_memory_overhead_ratio")


def test_a_0_2_0_report_without_the_0_3_0_fields_reads_with_defaults():
    d = audit(bundle=FIXTURE).to_dict()
    c = d["clusters"][0]
    for v in c["vms"]:
        for k in NEW_VM_FIELDS:
            v.pop(k)
        for disk in v["disks"]:
            disk.pop("cache"), disk.pop("error_policy")
    for k in NEW_FACT_FIELDS:
        c["cluster"].pop(k)
    old = AuditResult.from_dict(d)
    vm = old.clusters[0].vms[0]
    assert vm.cpu_features == [] and vm.panic_devices == [] and vm.os_kernel_release == ""
    assert vm.termination_grace_seconds is None and vm.reserved_memory_gib is None
    facts = old.clusters[0].cluster
    assert facts.default_cpu_model is None and facts.default_grace_seconds is None and facts.migration_network is None
    assert facts.additional_guest_memory_overhead_ratio is None
    json.dumps(old.to_dict(), allow_nan=False)


def test_fixture_exercises_every_0_3_0_rule():
    # win-dc01: Server 2022, no grace period in its spec (setting 120 s), DC
    # win-legacy: Windows, version unknown; linux-app: 64 GiB with a CPU limit
    # win-modern: Server 2025 on host-model, 120 s, 100 MiB reserved, hyperv panic device, invtsc,
    #             writeback disk with errorPolicy report
    # win-sql (0.4.0): stopped Windows VM, version unknown, 8 GiB, 3600 s, no CPU limit
    c = audit(bundle=FIXTURE).clusters[0]
    targets = {}
    for f in c.findings:
        targets.setdefault(f.rule_id, []).append(f.target)
    assert c.counts["WIN-VBS-NESTED"] == {"pass": 2, "finding": 1, "na": 2}
    assert targets["WIN-VBS-NESTED"] == ["demo/win-modern"]
    assert c.counts["DC-RESTORE-ROLLBACK"] == {"pass": 4, "finding": 1, "na": 0}
    assert targets["DC-RESTORE-ROLLBACK"] == ["demo/win-dc01"]
    assert c.counts["WIN-SHUTDOWN-GRACE"] == {"pass": 2, "finding": 3, "na": 0}
    assert c.counts["MIGRATION-SINGLE-STREAM"] == {"pass": 3, "finding": 2, "na": 0}
    assert sorted(targets["MIGRATION-SINGLE-STREAM"]) == ["demo/linux-app", "demo/win-modern"]
    assert c.counts["MIGRATION-NETWORK"] == {"pass": 0, "finding": 1, "na": 0}
    for rule_id in ("WIN-RESERVED-MEMORY", "PANIC-DEVICE", "DISK-CACHE-POLICY", "INVTSC-WINDOWS"):
        assert targets[rule_id] == ["demo/win-modern"], rule_id
    assert c.counts["WIN-RESERVED-MEMORY"] == {"pass": 4, "finding": 1, "na": 0}
