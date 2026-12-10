"""0.13.0 known issues as data: table loading and validation, the condition vocabulary, evaluation,
the built-in seed entries, --known-issues, the report and the packaged data file."""
import json
import os
import shutil
import subprocess
import sys
import zipfile

import pytest

from bundle_ext import extended_bundle, obj
from harvester_reports import audit, merge, render_html, render_json
from harvester_reports.api import rules_catalog
from harvester_reports.cli import main
from harvester_reports.errors import ConfigError
from harvester_reports.known_issues import (ERROR_CODE, check_entry, evaluate, in_range, load_table, parse_range,
                                            parse_version, validate_condition, validate_entry)
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord
from harvester_reports.snapshot import slim_items

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def facts(version="v1.7.1", settings=None, longhorn=None, nodes=None, hosts=None, **kinds):
    f = ClusterFacts(version=version, nodes=nodes if nodes is not None else [
        {"name": "n1", "labels": {"kubernetes.io/arch": "amd64"}, "kubelet": "v1.33.5+rke2r1",
         "kernel": "6.4.0-150600.23.53-default"}], hosts=hosts or [])
    if settings is not None:
        f.set_settings("harvester", settings)
    if longhorn is not None:
        f.set_settings("longhorn", longhorn)
    for kind, items in kinds.items():
        f.set_kind(kind, slim_items(kind, items))
    return f


def entry(**kw):
    base = {"id": "KI-TEST", "severity": "warning", "title": "t", "refs": ["https://example.test/1"]}
    base.update(kw)
    return validate_entry(base)


def state(e, f, vms=()):
    findings, counts = check_entry(e, list(vms), f)
    return next(k for k in ("finding", "pass", "na") if counts.get(k)), findings


# --- versions ------------------------------------------------------------------------------------

def test_versions_and_ranges():
    assert parse_version("v1.7.2") == (1, 7, 2, 1) and parse_version("1.5.0-rc1") == (1, 5, 0, 0)
    assert parse_version("v1.8-head") is None and parse_version("master-abc") is None and parse_version("") is None
    assert parse_version("6.4.0-150600.23.53-default", "kernel")[:6] == (6, 4, 0, 150600, 23, 53)
    r = parse_range(">=1.7.0 <1.8.0", "harvester")
    assert in_range(parse_version("v1.7.2"), r) and not in_range(parse_version("v1.8.0"), r)
    assert in_range(parse_version("v1.8.0-rc2"), parse_range("<1.8.0", "harvester"))  # a pre-release is before
    assert in_range(parse_version("1.6.1"), parse_range("1.6.1", "harvester"))
    assert in_range(parse_version("1.6.1"), parse_range("<1.7", "harvester"))
    k = parse_range("<6.4.0-150600.23.60", "kernel")
    assert in_range(parse_version("6.4.0-150600.23.53-default", "kernel"), k)
    for bad in ("", "~1.7", ">=1.7.0 and <1.8.0", "latest"):
        with pytest.raises(ValueError):
            parse_range(bad, "harvester")


def test_version_range_evaluation():
    e = entry(versions={"harvester": [">=1.7.0 <1.8.0"]})
    assert state(e, facts("v1.7.1"))[0] == "finding"
    assert state(e, facts("v1.8.2"))[0] == "pass"
    assert state(e, facts(None))[0] == "na"
    assert state(e, facts("v1.8-head"))[0] == "na"  # a dev build is not comparable: never a pass
    multi = entry(versions={"harvester": [">=1.7.0 <1.8.0"], "rke2": ["<1.33.0"]})
    assert state(multi, facts("v1.7.1"))[0] == "pass"  # rke2 1.33.5 known and outside
    kernel = entry(versions={"kernel": ["<6.4.0-150600.23.60"]})
    assert state(kernel, facts())[0] == "finding"
    lh = entry(versions={"longhorn": ["<1.9.0"]})
    assert state(lh, facts(longhorn={"current-longhorn-version": "v1.8.2"}))[0] == "finding"
    assert state(lh, facts())[0] == "na"


# --- conditions ----------------------------------------------------------------------------------

def test_setting_condition_and_sensitive_settings():
    f = facts(settings={"http-proxy": json.dumps({"httpProxy": "http://u:pw@proxy:3128", "noProxy": "x"}),
                        "upgrade-config": '{"imagePreloadOption":{"strategy":{"type":"sequential"}}}',
                        "auto-disk-provision-paths": ""})
    assert f.setting("harvester", "http-proxy") == "<set>"
    assert evaluate(f, [], {"setting": {"name": "http-proxy", "non_empty": True}})[0] is True
    assert "pw" not in evaluate(f, [], {"setting": {"name": "http-proxy", "non_empty": True}})[1]
    assert evaluate(f, [], {"setting": {"name": "auto-disk-provision-paths", "non_empty": True}})[0] is False
    assert evaluate(f, [], {"setting": {"name": "absent-setting", "equals": ""}})[0] is True
    assert evaluate(f, [], {"setting": {"name": "vm-force-reset-policy", "in": ["a", "b"]}})[0] is False
    noproxy = facts(settings={"http-proxy": json.dumps({"httpProxy": "", "httpsProxy": "", "noProxy": "a,b"})})
    assert evaluate(noproxy, [], {"setting": {"name": "http-proxy", "non_empty": True}})[0] is False
    assert evaluate(facts(), [], {"setting": {"name": "http-proxy", "non_empty": True}})[0] is None  # not read
    lh = facts(longhorn={"default-replica-count": "3"})
    assert evaluate(lh, [], {"setting": {"name": "default-replica-count", "source": "longhorn", "equals": 3}})[0]
    with pytest.raises(ValueError, match="non_empty only"):
        validate_condition({"setting": {"name": "http-proxy", "equals": "x"}})


def test_addon_kind_and_field_conditions():
    f = facts(Addon=[obj("Addon", spec={"enabled": True}), obj("Addon")], IngressClass=[])
    f.kind_items("Addon")[1]["metadata"]["name"] = "vm-import-controller"
    assert evaluate(f, [], {"addon_enabled": "rancher-monitoring"})[0] is True
    assert evaluate(f, [], {"addon_enabled": {"name": "vm-import-controller"}})[0] is False
    assert evaluate(facts(), [], {"addon_enabled": "x"})[0] is None
    assert evaluate(f, [], {"kind_present": {"kind": "IngressClass", "name": "nginx"}})[0] is False
    assert evaluate(f, [], {"kind_present": {"kind": "HelmChart"}})[0] is None
    assert evaluate(f, [], {"field_equals": {"kind": "Addon", "field": "spec.enabled", "equals": True}})[0] is True
    assert evaluate(f, [], {"field_equals": {"kind": "Addon", "field": "status.status", "in": ["AddonDeployFailed"],
                                             "namespace": "kube-system"}})[0] is False
    with pytest.raises(ValueError, match="kind must be one of"):
        validate_condition({"kind_present": {"kind": "Secret"}})


def test_host_module_param_condition():
    def host(name, modules, params=None):
        return HostRecord(name=name, kernel_modules=modules, module_params=params or {})
    cond = {"host_module_param": {"module": ["kvm_intel", "kvm_amd"], "param": "nested", "equals": "Y", "default": "Y"}}
    assert evaluate(facts(hosts=[host("a", ["kvm", "kvm_intel"])]), [], cond)[0] is True  # module default
    off = host("a", ["kvm_intel"], {"kvm_intel": {"nested": "N"}})
    assert evaluate(facts(hosts=[off]), [], cond)[0] is False
    assert evaluate(facts(hosts=[host("a", ["kvm"])]), [], cond)[0] is False  # not loaded
    assert evaluate(facts(hosts=[HostRecord(name="a")]), [], cond)[0] is None  # no supportconfig
    assert evaluate(facts(hosts=[]), [], cond)[0] is None
    no_default = {"host_module_param": {"module": "kvm_intel", "param": "nested", "equals": "Y"}}
    assert evaluate(facts(hosts=[host("a", ["kvm_intel"])]), [], no_default)[0] is None


def test_node_arch_count_and_combinators():
    arm = facts(nodes=[{"name": "n", "labels": {"kubernetes.io/arch": "arm64"}}])
    assert evaluate(arm, [], {"node_arch": "arm64"})[0] is True
    assert evaluate(facts(), [], {"node_arch": {"in": ["arm64"]}})[0] is False
    assert evaluate(facts(nodes=[]), [], {"node_arch": "arm64"})[0] is None
    vms = [VMRecord(namespace="ns", name="v%d" % i) for i in range(3)]
    assert evaluate(facts(), vms, {"count_above": {"what": "vms", "value": 2}})[0] is True
    f = facts(LonghornBackingImage=[obj("LonghornBackingImage")])
    assert evaluate(f, [], {"count_above": {"what": "images", "value": 1}})[0] is False
    assert evaluate(facts(), [], {"count_above": {"what": "volumes", "value": 1}})[0] is None
    assert evaluate(facts("v1.4.2"), [], {"harvester_version_in": ["<1.5.0"]})[0] is True
    t, fa, na = {"node_arch": "amd64"}, {"node_arch": "arm64"}, {"addon_enabled": "x"}
    assert evaluate(facts(), [], {"all": [t, na]})[0] is None and evaluate(facts(), [], {"all": [fa, na]})[0] is False
    assert evaluate(facts(), [], {"any": [fa, na]})[0] is None and evaluate(facts(), [], {"any": [t, na]})[0] is True
    assert evaluate(facts(), [], {"not": fa})[0] is True and evaluate(facts(), [], {"not": na})[0] is None


def test_validation_names_the_problem():
    for bad, message in (({"id": "nope"}, "missing severity"), ({"id": "bad id", "severity": "warning", "title": "t"},
                                                                 "id must look like"),
                         ({"id": "KI-X", "severity": "fatal", "title": "t"}, "severity"),
                         ({"id": "KI-X", "severity": "info", "title": "t"}, "needs versions, a condition"),
                         ({"id": "KI-X", "severity": "info", "title": "t", "versions": {"vmware": ["<1"]}}, "component"),
                         ({"id": "KI-X", "severity": "info", "title": "t", "condition": {"exec": "rm"}},
                          "unknown condition"),
                         ({"id": "KI-X", "severity": "info", "title": "t", "condition": {"node_arch": "x"},
                           "refs": ["javascript:alert(1)"]}, "refs"),
                         ({"id": "KI-X", "severity": "info", "title": "t", "condition": {"node_arch": "x"}, "x": 1},
                          "unknown key")):
        with pytest.raises(ValueError, match=message):
            validate_entry(bad)


# --- the table -----------------------------------------------------------------------------------

def test_builtin_table_seeds():
    table = load_table()
    assert table.source == "built-in" and table.version and not table.errors
    assert [e["id"] for e in table.entries][:3] == ["KI-CVE-2025-1974-INGRESS-NGINX", "KI-LH-PROXY-BACKING-IMAGE",
                                                     "KI-KVM-NESTED-ENABLED"]
    rules = {r.id: r for r in table.rules()}
    assert rules["KI-CVE-2025-1974-INGRESS-NGINX"].scope == "known issue"
    assert rules["KI-LH-PROXY-BACKING-IMAGE"].upgrade_blocker is False
    ingress, proxy, nested = table.entries[:3]
    assert state(ingress, facts("v1.4.2", HelmChart=[obj("HelmChart")]))[0] == "na"  # IngressClass not read
    assert state(ingress, facts("v1.4.2", HelmChart=[obj("HelmChart")], IngressClass=[]))[0] == "pass"
    hc = obj("HelmChart")
    hc["metadata"]["name"] = "rke2-ingress-nginx"
    assert state(ingress, facts("v1.4.2", HelmChart=[hc], IngressClass=[]))[0] == "finding"
    assert state(ingress, facts("v1.5.0", HelmChart=[hc]))[0] == "pass"
    proxied = {"http-proxy": json.dumps({"httpsProxy": "http://proxy:3128"})}
    st, found = state(proxy, facts("v1.7.2", settings=proxied))
    assert st == "finding" and "Fixed in v1.8.0" in found[0].detail and found[0].severity == "critical"
    assert state(proxy, facts("v1.7.2", settings={}))[0] == "pass"
    # 0.13.0 lot C: the kernel default is never in a bundle, so a parameter not set explicitly is unknown
    assert state(nested, facts(hosts=[HostRecord(name="a", kernel_modules=["kvm_amd"])]))[0] == "na"
    on = HostRecord(name="a", kernel_modules=["kvm_amd"], module_params={"kvm_amd": {"nested": "Y"}})
    assert state(nested, facts(hosts=[on]))[0] == "finding"
    off = HostRecord(name="a", kernel_modules=["kvm_intel"], module_params={"kvm_intel": {"nested": "N"}})
    assert state(nested, facts(hosts=[off]))[0] == "pass"


def test_a_file_replaces_the_table_and_invalid_entries_are_skipped(tmp_path):
    path = tmp_path / "ki.yaml"
    path.write_text("schema: 1\nversion: site-7\nentries:\n"
                    "- {id: KI-SITE-ARM, severity: warning, title: ARM nodes, condition: {node_arch: arm64}}\n"
                    "- {id: KI-SITE-BAD, severity: warning, title: bad, condition: {shell: 'rm -rf /'}}\n"
                    "- {id: KI-SITE-ARM, severity: info, title: dup, condition: {node_arch: amd64}}\n"
                    "- just a string\n")
    table = load_table(str(path))
    assert table.source == "file" and table.path == "ki.yaml" and table.version == "site-7"
    assert [e["id"] for e in table.entries] == ["KI-SITE-ARM"]
    assert [x["code"] for x in table.errors] == [ERROR_CODE] * 3
    assert "KI-SITE-BAD" in table.errors[0]["message"] and "duplicate" in table.errors[1]["message"]
    for text in ("entries: []", "schema: 2\nentries: []", ": : :"):
        path.write_text(text)
        with pytest.raises(ConfigError):
            load_table(str(path))
    with pytest.raises(ConfigError):
        load_table(str(tmp_path / "missing.yaml"))


def test_audit_with_a_replaced_table_reports_it(tmp_path):
    path = tmp_path / "site.yaml"
    path.write_text("schema: 1\nversion: '42'\nentries:\n"
                    "- {id: KI-SITE-AMD, severity: info, title: AMD64 nodes, condition: {node_arch: amd64},"
                    " upgrade_blocker: true}\n"
                    "- {id: KI-SITE-BAD, severity: info, title: <b>bad</b>, condition: {nope: 1}}\n")
    result = audit(bundle=extended_bundle(tmp_path), cluster_name="demo", known_issues=str(path))
    c = result.clusters[0]
    ids = {r["id"] for r in result.rules}
    assert "KI-SITE-AMD" in ids and "KI-KVM-NESTED-ENABLED" not in ids  # replaced, not added
    rule = next(r for r in result.rules if r["id"] == "KI-SITE-AMD")
    assert rule["upgrade_blocker"] is True and rule["scope"] == "known issue"
    assert c.cluster.known_issues == {"source": "file", "file": "site.yaml", "version": "42", "schema": 1,
                                      "entries": 1, "skipped": 1}
    assert any(x["code"] == ERROR_CODE and "KI-SITE-BAD" in x["message"] for x in c.errors)
    data = json.loads(render_json(result))["clusters"][0]["cluster"]["known_issues"]
    assert data["source"] == "file" and data["version"] == "42"
    html = render_html(result)
    assert "file <code>site.yaml</code>, version <code>42</code>: 1 entry, 1 invalid entry skipped" in html
    assert "<b>bad</b>" not in html


def test_builtin_known_issues_run_on_the_fixture_and_appear_like_rules(tmp_path):
    result = audit(bundle=extended_bundle(tmp_path), cluster_name="demo")
    c = result.clusters[0]
    for rid in ("KI-CVE-2025-1974-INGRESS-NGINX", "KI-LH-PROXY-BACKING-IMAGE", "KI-KVM-NESTED-ENABLED"):
        assert rid in c.counts and sum(c.counts[rid].values()) == 1
    assert c.cluster.known_issues["source"] == "built-in"
    html = render_html(result)
    assert "id='rule-KI-KVM-NESTED-ENABLED'" in html and "Known issues table: built-in, version" in html
    assert {r["id"] for r in rules_catalog()} >= {"KI-KVM-NESTED-ENABLED"}


def test_merge_keeps_the_known_issues_of_each_input(tmp_path):
    path = tmp_path / "site.yaml"
    path.write_text("schema: 1\nentries:\n- {id: KI-SITE-AMD, severity: info, title: t, condition: {node_arch: amd64}}\n")
    a = audit(bundle=extended_bundle(tmp_path / "a"), cluster_name="a", known_issues=str(path))
    b = audit(bundle=extended_bundle(tmp_path / "b"), cluster_name="b")
    ids = [r["id"] for r in merge(iter([a, b])).rules]
    assert "KI-SITE-AMD" in ids and "KI-KVM-NESTED-ENABLED" in ids and len(ids) == len(set(ids))


def test_cli_option(tmp_path, capsys):
    path = tmp_path / "site.yaml"
    path.write_text("schema: 1\nentries: []\n")
    out = tmp_path / "out"
    main(["audit", "--bundle", extended_bundle(tmp_path), "--known-issues", str(path), "--out", str(out)])
    data = json.loads((out / "report.json").read_text())
    assert data["clusters"][0]["cluster"]["known_issues"]["entries"] == 0
    assert main(["audit", "--bundle", extended_bundle(tmp_path / "x"), "--known-issues", str(tmp_path / "nope.yaml"),
                 "--out", str(out)]) != 0


# --- packaging -----------------------------------------------------------------------------------

def test_the_zipapp_ships_the_builtin_table(tmp_path):
    stage = tmp_path / "stage"
    shutil.copytree(os.path.join(REPO, "harvester_reports"), str(stage / "harvester_reports"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    pyz = tmp_path / "hr.pyz"
    import zipapp
    zipapp.create_archive(str(stage), str(pyz), main="harvester_reports.cli:main")
    assert "harvester_reports/data/known_issues.yaml" in zipfile.ZipFile(str(pyz)).namelist()
    code = ("import sys; sys.path.insert(0, %r); from harvester_reports.known_issues import load_table; "
            "t = load_table(); print(len(t.entries), t.version)" % str(pyz))
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, cwd=str(tmp_path))
    assert out.returncode == 0, out.stderr
    assert out.stdout.split()[0] == str(len(load_table().entries))


def test_the_package_data_is_declared_for_the_wheel():
    with open(os.path.join(REPO, "pyproject.toml"), encoding="utf-8") as fh:
        text = fh.read()
    assert '[tool.setuptools.package-data]\nharvester_reports = ["data/*.yaml"]' in text
