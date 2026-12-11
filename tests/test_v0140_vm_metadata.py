"""0.14.0: chosen VM annotations and labels (--vm-annotation, --vm-label, audit(vm_annotations=, vm_labels=)):
validation, only the chosen keys kept, columns in the VMs, Problems and affected-targets tables, CSV columns
appended, report.json fields, and the merge of reports with different keys."""
import csv
import io
import json
import re

import pytest

from harvester_reports import AuditResult, ClusterAudit, audit, merge, render_csv, render_html, render_json
from harvester_reports.api import vm_metadata_keys
from harvester_reports.cli import main
from harvester_reports.errors import ConfigError
from harvester_reports.model import ClusterFacts, HostRecord, VMRecord
from harvester_reports.report.tabular import FINDING_COLUMNS, VM_COLUMNS
from harvester_reports.rules.base import Finding
from demo_report import BUNDLE

ANN = "harvesterhci.io/reservedMemory"  # set on demo/win-modern in the fixture bundle
LAB = "harvesterhci.io/os"  # set on every VM of the fixture bundle


def _rows(text):
    return list(csv.reader(io.StringIO(text)))


# --- validation -------------------------------------------------------------------------------

@pytest.mark.parametrize("key", ["owner", "example.com/owner", "a.b-c.d/Team_Name.x-1", "x" * 63,
                                 "%s/%s" % (("a" * 63 + ".") * 3 + "a" * 61, "b")])
def test_valid_keys(key):
    assert vm_metadata_keys([key], []) == ["annotation:" + key]
    assert vm_metadata_keys([], [key]) == ["label:" + key]


@pytest.mark.parametrize("key", ["", "-owner", "owner-", "a/b/c", "/owner", "owner/", "x" * 64, "Example.com/owner",
                                 "exa_mple.com/owner", "%s/b" % ("a" * 254), "own er", "owner\n", "ow*ner"])
def test_invalid_keys_are_a_configuration_error(key):
    with pytest.raises(ConfigError) as exc:
        vm_metadata_keys([key], [])
    assert "qualified name" in str(exc.value)


def test_at_most_three_keys_in_total():
    assert vm_metadata_keys(["a", "b"], ["c"]) == ["annotation:a", "annotation:b", "label:c"]
    with pytest.raises(ConfigError) as exc:
        vm_metadata_keys(["a", "b"], ["c", "d"])
    assert "3" in str(exc.value)


def test_a_repeated_key_counts_once_and_a_label_and_annotation_may_share_a_name():
    assert vm_metadata_keys(["a", "a"], ["a"]) == ["annotation:a", "label:a"]
    assert vm_metadata_keys(None, None) == []
    assert vm_metadata_keys("owner", ()) == ["annotation:owner"]  # a single string is one key


def test_audit_rejects_an_invalid_key_before_reading():
    with pytest.raises(ConfigError):
        audit(bundle="/nonexistent-bundle", vm_labels=["bad key"])


# --- audit, report.json -------------------------------------------------------------------------

@pytest.fixture(scope="module")
def chosen():
    return audit(bundle=BUNDLE, cluster_name="demo", vm_annotations=[ANN], vm_labels=[LAB])


def test_only_the_chosen_keys_are_kept(chosen):
    c = chosen.clusters[0]
    assert c.cluster.vm_metadata_keys == ["annotation:" + ANN, "label:" + LAB]
    values = {vm.name: vm.metadata_values for vm in c.vms}
    assert values["win-modern"] == {"annotation:" + ANN: "100Mi", "label:" + LAB: "windows"}
    assert values["linux-app"] == {"label:" + LAB: "linux"}  # no annotation: the key is absent, not empty
    doc = json.loads(render_json(chosen))
    vm = next(v for v in doc["clusters"][0]["vms"] if v["name"] == "win-modern")
    assert vm["metadata_values"] == {"annotation:" + ANN: "100Mi", "label:" + LAB: "windows"}
    assert doc["clusters"][0]["cluster"]["vm_metadata_keys"] == ["annotation:" + ANN, "label:" + LAB]
    assert "harvesterhci.io/vmName" not in render_json(chosen)  # other labels stay out


def test_without_keys_nothing_is_kept_and_no_column_is_added():
    plain = audit(bundle=BUNDLE, cluster_name="demo")
    c = plain.clusters[0]
    assert c.cluster.vm_metadata_keys == [] and all(vm.metadata_values == {} for vm in c.vms)
    out = render_csv(plain)
    assert _rows(out["vms.csv"])[0] == ["cluster"] + VM_COLUMNS
    assert _rows(out["findings.csv"])[0] == FINDING_COLUMNS
    assert "annotation: " not in render_html(plain)


def test_report_json_round_trips_and_an_older_report_reads(chosen):
    doc = json.loads(render_json(chosen))
    assert AuditResult.from_dict(doc) == chosen
    for vm in doc["clusters"][0]["vms"]:
        del vm["metadata_values"]
    del doc["clusters"][0]["cluster"]["vm_metadata_keys"]
    old = AuditResult.from_dict(doc)
    assert old.clusters[0].cluster.vm_metadata_keys == [] and old.clusters[0].vms[0].metadata_values == {}
    assert "annotation: " not in render_html(old)


# --- CSV ----------------------------------------------------------------------------------------

def test_csv_columns_are_appended(chosen):
    out = render_csv(chosen)
    vms = _rows(out["vms.csv"])
    assert vms[0] == ["cluster"] + VM_COLUMNS + ["annotation:" + ANN, "label:" + LAB]
    by_name = {r[2]: r[-2:] for r in vms[1:]}
    assert by_name["win-modern"] == ["100Mi", "windows"] and by_name["linux-app"] == ["", "linux"]
    findings = _rows(out["findings.csv"])
    assert findings[0] == FINDING_COLUMNS + ["annotation:" + ANN, "label:" + LAB]
    names = {"demo/" + vm.name for vm in chosen.clusters[0].vms}
    vm_rows = [r for r in findings[1:] if r[3] in names]
    other = [r for r in findings[1:] if r[3] not in names]
    assert vm_rows and all(r[-1] in ("windows", "linux") for r in vm_rows)
    assert all(r[-2:] == ["", ""] for r in other)


def test_csv_values_are_formula_safe():
    vm = VMRecord(namespace="ns", name="a", metadata_values={"label:owner": "=cmd"})
    c = ClusterAudit(name="c", source="bundle", harvester_version=None, vms=[vm],
                     cluster=ClusterFacts(vm_metadata_keys=["label:owner"]),
                     findings=[Finding("R", "warning", "ns/a", "d")], counts={}, errors=[])
    out = render_csv(AuditResult("0.14.0", "2026-12-11T00:00:00Z", [], [c]))
    assert _rows(out["vms.csv"])[1][-1] == "'=cmd" and _rows(out["findings.csv"])[1][-1] == "'=cmd"


# --- HTML ---------------------------------------------------------------------------------------

def _section(html, tab):
    start = html.index("<section class='panel' id='p-%s'" % tab)
    return html[start:html.index("<!--/p-%s-->" % tab, start)]


def _headers(fragment):
    return [re.sub("<[^>]+>", "", h) for h in re.findall(r"<th\b[^>]*>(.*?)</th>", fragment)]


def test_html_columns_in_vms_problems_and_targets(chosen):
    page = render_html(chosen)
    a, b = "annotation: " + ANN, "label: " + LAB
    vms = _section(page, "vms")
    heads = _headers(vms[:vms.index("</thead>")])
    assert heads[heads.index("DC") + 1:heads.index("DC") + 3] == [a, b] and heads[-3:] == ["crit", "warn", "info"]
    problems = _section(page, "problems")
    heads = _headers(problems[:problems.index("</thead>")])
    assert heads[heads.index("VM state") + 1:heads.index("VM state") + 4] == [a, b, "Detail"]
    targets = re.search(r"<table class='targets'>(.*?)</thead>", _section(page, "findings"), re.S).group(1)
    assert _headers(targets) == ["Target", "VM state", a, b, "Detail"]
    for label in (a, b):  # every header has its help
        assert re.search(r"<th[^>]*data-tip='%s\n[^']+'[^>]*>%s</th>" % (re.escape(label), re.escape(label)), problems)
    assert ">100Mi<" in vms and ">windows<" in problems


def _one_vm(name, keys, values, cluster="c"):
    vm = VMRecord(namespace="ns", name=name, printable_status="Running", metadata_values=values)
    return ClusterAudit(name=cluster, source="bundle", harvester_version=None, vms=[vm],
                        cluster=ClusterFacts(vm_metadata_keys=keys, hosts=[HostRecord(name="node-1")]),
                        findings=[Finding("R", "warning", "ns/" + name, "d")], counts={}, errors=[])


def test_html_values_and_keys_are_escaped():
    key = "label:x/<b>"  # never produced by the validation, but a report.json can say anything
    c = _one_vm("a", [key], {key: "<img src=x onerror=alert(1)>"})
    page = render_html(AuditResult("0.14.0", "2026-12-11T00:00:00Z", [], [c]))
    assert "&lt;img src=x onerror=alert(1)&gt;" in page and "label: x/&lt;b&gt;" in page
    assert "<img src=x" not in page and "x/<b>" not in page


def test_merge_takes_the_union_of_the_keys_in_first_seen_order():
    r1 = AuditResult("0.14.0", "2026-12-11T00:00:00Z", [], [_one_vm("a", ["label:owner", "annotation:team"],
                                                                     {"label:owner": "alice"}, "alpha")])
    r2 = AuditResult("0.14.0", "2026-12-11T00:00:00Z", [], [_one_vm("b", ["label:cost", "label:owner"],
                                                                     {"label:cost": "42", "label:owner": "bob"},
                                                                     "beta")])
    both = merge([r1, r2])
    out = render_csv(both)
    vms = _rows(out["vms.csv"])
    assert vms[0][-3:] == ["label:owner", "annotation:team", "label:cost"]
    assert [r[-3:] for r in vms[1:]] == [["alice", "", ""], ["bob", "", "42"]]
    assert _rows(out["findings.csv"])[0][-3:] == ["label:owner", "annotation:team", "label:cost"]
    heads = _headers(_section(render_html(both), "vms"))
    assert heads[-6:-3] == ["label: owner", "annotation: team", "label: cost"]
    # the merged report.json keeps the keys per cluster
    doc = json.loads(render_json(both))
    assert [c["cluster"]["vm_metadata_keys"] for c in doc["clusters"]] == [["label:owner", "annotation:team"],
                                                                           ["label:cost", "label:owner"]]


# --- CLI ----------------------------------------------------------------------------------------

def test_cli_options_write_the_columns(tmp_path):
    rc = main(["audit", "--bundle", BUNDLE, "--cluster-name", "demo", "--vm-label", LAB, "--vm-annotation", ANN,
               "--out", str(tmp_path)])
    assert rc == 0
    header = _rows((tmp_path / "vms.csv").read_text(encoding="utf-8"))[0]
    assert header[-2:] == ["annotation:" + ANN, "label:" + LAB]
    doc = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert doc["clusters"][0]["cluster"]["vm_metadata_keys"] == ["annotation:" + ANN, "label:" + LAB]


def test_cli_rejects_an_invalid_key_and_a_fourth_key(tmp_path, capsys):
    assert main(["audit", "--bundle", BUNDLE, "--vm-label", "bad key", "--out", str(tmp_path / "a")]) == 1
    assert "qualified name" in capsys.readouterr().err
    args = ["audit", "--bundle", BUNDLE, "--out", str(tmp_path / "b")]
    for k in ("a", "b", "c", "d"):
        args += ["--vm-label", k]
    assert main(args) == 1
    assert "at most 3" in capsys.readouterr().err
    assert not (tmp_path / "a").exists() and not (tmp_path / "b").exists()


def test_cli_merge_of_reports_with_different_keys(tmp_path):
    a, b, out = tmp_path / "a", tmp_path / "b", tmp_path / "out"
    assert main(["audit", "--bundle", BUNDLE, "--cluster-name", "a", "--vm-label", LAB, "--out", str(a)]) == 0
    assert main(["audit", "--bundle", BUNDLE, "--cluster-name", "b", "--vm-annotation", ANN, "--out", str(b)]) == 0
    assert main(["merge", str(a / "report.json"), str(b / "report.json"), "--out", str(out)]) == 0
    vms = _rows((out / "vms.csv").read_text(encoding="utf-8"))
    assert vms[0][-2:] == ["label:" + LAB, "annotation:" + ANN]
    modern = {r[0]: r[-2:] for r in vms[1:] if r[2] == "win-modern"}
    assert modern == {"a": ["windows", ""], "b": ["", "100Mi"]}


# --- fix round: bounded values, refused keys, malformed merge input --------------------------------

def test_a_long_value_is_cut_at_read_time():
    from harvester_reports.config import VM_METADATA_VALUE_MAX
    from harvester_reports.model import attach_vm_metadata
    from harvester_reports.snapshot import Snapshot
    snap = Snapshot(source="test")
    snap.objects["VirtualMachine"] = [{"metadata": {"namespace": "demo", "name": "vm1",
                                                    "annotations": {"example.com/notes": "x" * 100000},
                                                    "labels": {"owner": "team-a"}}}]
    vm, facts = VMRecord(namespace="demo", name="vm1"), ClusterFacts()
    attach_vm_metadata([vm], facts, snap, ["annotation:example.com/notes", "label:owner"])
    value = vm.metadata_values["annotation:example.com/notes"]
    assert VM_METADATA_VALUE_MAX == 256 and value == "x" * 256 + "…"
    assert vm.metadata_values["label:owner"] == "team-a"
    # the whole report stays small: the value is cut once, not repeated in full on every CSV row
    result = AuditResult(tool_version="t", generated_at="2026-12-11T00:00:00Z", clusters=[ClusterAudit(name="c", source="test", harvester_version=None, vms=[vm],
                                                cluster=facts, findings=[], counts={}, errors=[])])
    assert len(render_json(result)) < 5000 and all(len(t) < 5000 for t in render_csv(result).values())


@pytest.mark.parametrize("key", ["kubectl.kubernetes.io/last-applied-configuration",
                                 "example.com/last-applied-configuration", "harvesterhci.io/volumeClaimTemplates",
                                 "harvesterhci.io/cloud-init-userdata", "example.com/user-data", "cloudInit"])
def test_keys_known_to_hold_whole_objects_or_user_data_are_refused(key):
    with pytest.raises(ConfigError) as exc:
        vm_metadata_keys([key], [])
    assert "not allowed" in str(exc.value) and key in str(exc.value)


def test_a_dns_label_of_the_prefix_is_at_most_63_characters():
    with pytest.raises(ConfigError):
        vm_metadata_keys(["%s.com/x" % ("a" * 64)], [])
    assert vm_metadata_keys(["%s.com/x" % ("a" * 63)], [])


def test_malformed_metadata_values_in_a_merged_report_do_not_crash(chosen):
    doc = json.loads(render_json(chosen))
    doc["clusters"][0]["vms"][0]["metadata_values"] = ["not", "a", "mapping"]
    doc["clusters"][0]["vms"][1]["metadata_values"] = {"label:" + LAB: 12, "annotation:x": "y" * 1000}
    doc["clusters"][0]["cluster"]["bundle_generation_errors"] = ["boom"]
    doc["clusters"][0]["cluster"]["bundle_generation_errors_total"] = "12"
    result = AuditResult.from_dict(doc)
    vms = result.clusters[0].vms
    assert vms[0].metadata_values == {} and vms[1].metadata_values["label:" + LAB] == "12"
    assert len(vms[1].metadata_values["annotation:x"]) == 257
    assert result.clusters[0].cluster.bundle_generation_errors_total is None
    render_html(result)
    render_csv(result)
