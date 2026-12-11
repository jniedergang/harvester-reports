"""0.14.0 lot S: a support bundle without yamls/ (the collector skipped every resource, for instance when
API discovery failed right after a cold boot) is audited in a degraded mode: host data only, every rule
that needs cluster resources na, a banner, a Collection entry and a report.json field."""
import json
import os
import shutil
import zipfile

import pytest

from harvester_reports import audit
from harvester_reports.api import AuditResult
from harvester_reports.cli import main
from harvester_reports.errors import SourceError
from harvester_reports.report import render_html
from harvester_reports.rules.base import all_rules
from harvester_reports.sources.bundle import GENERATION_ERRORS_MAX, load_bundle

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
NAME = "supportbundle_demo_2026-11-30T09-15-00Z"
STALE = ("Unable to fetch namespaced resources: unable to retrieve the complete list of server APIs: "
         "demo.example.io/v1: stale GroupVersion discovery: demo.example.io/v1")
CLUSTER_STALE = STALE.replace("namespaced", "cluster")


def incomplete_bundle(tmp_path, lines=None, log=True):
    """A bundle tree with only nodes/<host>/..., logs/ and bundleGenerationError.log (no yamls/)."""
    root = os.path.join(str(tmp_path), NAME)
    shutil.copytree(os.path.join(FIXTURE, "nodes"), os.path.join(root, "nodes"))
    os.makedirs(os.path.join(root, "logs", "demo-system", "demo-pod"))
    with open(os.path.join(root, "logs", "demo-system", "demo-pod", "demo.log"), "w") as fh:
        fh.write("started\n")
    if log:
        with open(os.path.join(root, "bundleGenerationError.log"), "w") as fh:
            fh.write("\n".join(lines if lines is not None else [STALE, CLUSTER_STALE] + [STALE] * 5) + "\n")
    return root


def zipped(root, tmp_path):
    out = os.path.join(str(tmp_path), "bundle.zip")
    with zipfile.ZipFile(out, "w") as zf:
        for d, _, files in os.walk(root):
            for f in files:
                full = os.path.join(d, f)
                zf.write(full, os.path.relpath(full, os.path.dirname(root)))
    return out


def test_bundle_without_yamls_loads_in_degraded_mode(tmp_path):
    snap = load_bundle(incomplete_bundle(tmp_path))
    assert snap.bundle_incomplete is True
    assert snap.objects == {} and not snap.collected
    assert snap.generation_errors == [STALE, CLUSTER_STALE]  # distinct lines, in file order
    assert snap.generation_errors_total == 2
    assert snap.collected_at == "2026-11-30T09:15:00Z"
    assert set(snap.host_files) == {"node-a", "node-b", "node-c"}


def test_a_directory_that_is_no_bundle_still_fails(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(SourceError) as exc:
        load_bundle(str(tmp_path / "empty"))
    assert exc.value.code == "bundle_no_yamls"


def test_degraded_audit_runs_host_rules_and_leaves_cluster_rules_na(tmp_path):
    result = audit(bundle=incomplete_bundle(tmp_path))
    c = result.clusters[0]
    assert c.vms == [] and c.cluster.bundle_incomplete is True
    host_rules = [r.id for r in all_rules() if r.scope == "host"]
    assert any(c.counts[rid]["pass"] or c.counts[rid]["finding"] for rid in host_rules)
    # every rule was either evaluated on the host data or is na, none left without a count
    for rid, cnt in c.counts.items():
        assert sum(cnt.values()) > 0, rid
    for rid in ("SYSTEM-PODS-UNHEALTHY", "UPGRADE-STALLED", "LONGHORN-REBUILD-STALLED", "PDB-BLOCKS-DRAIN",
                "CPU-MODEL-PORTABILITY"):
        if rid in c.counts:
            assert c.counts[rid] == {"pass": 0, "finding": 0, "na": 1}, rid
    # findings only from the host data (host rules, and the cluster rules that compare hosts)
    assert c.findings and all(f.rule_id.startswith(("HOST-", "CLUSTER-")) for f in c.findings)


def test_degraded_audit_from_a_zip(tmp_path):
    result = audit(bundle=zipped(incomplete_bundle(tmp_path), tmp_path))
    c = result.clusters[0]
    assert c.cluster.bundle_incomplete is True
    assert c.cluster.bundle_generation_errors == [STALE, CLUSTER_STALE]
    assert len(c.cluster.hosts) == 3


def test_generation_errors_are_bounded_and_truncated(tmp_path):
    lines = ["error %d: %s" % (i, "x" * 1000) for i in range(GENERATION_ERRORS_MAX + 15)]
    snap = load_bundle(incomplete_bundle(tmp_path, lines=lines), host_files=False)
    assert len(snap.generation_errors) == GENERATION_ERRORS_MAX
    assert snap.generation_errors_total == GENERATION_ERRORS_MAX + 15
    assert all(len(x) <= 300 for x in snap.generation_errors)


def test_degraded_without_generation_log(tmp_path):
    root = incomplete_bundle(tmp_path, log=False)
    with open(os.path.join(root, "metadata.yaml"), "w") as fh:  # a real bundle always has it
        fh.write('bundlecreatedat: "2026-11-30T09:15:00Z"\n')
    snap = load_bundle(root, host_files=False)
    assert snap.bundle_incomplete is True and snap.generation_errors == []


def test_nodes_alone_is_not_a_bundle(tmp_path):
    """Review nit N3: a tree or zip with nodes/ but neither metadata.yaml nor bundleGenerationError.log (a wrong
    archive) still fails instead of giving an empty degraded report."""
    root = incomplete_bundle(tmp_path, log=False)
    for path in (root, zipped(root, tmp_path)):
        with pytest.raises(SourceError) as exc:
            load_bundle(path, host_files=False)
        assert exc.value.code == "bundle_no_yamls"


def test_report_json_carries_the_degraded_fields_and_reads_back(tmp_path):
    result = audit(bundle=incomplete_bundle(tmp_path))
    doc = result.to_dict()
    cl = doc["clusters"][0]["cluster"]
    assert cl["bundle_incomplete"] is True
    assert cl["bundle_generation_errors"] == [STALE, CLUSTER_STALE]
    assert cl["bundle_generation_errors_total"] == 2
    back = AuditResult.from_dict(json.loads(json.dumps(doc)))
    assert back.clusters[0].cluster.bundle_incomplete is True


def test_complete_bundle_keeps_normal_mode_and_lists_generation_errors(tmp_path):
    root = os.path.join(str(tmp_path), NAME)
    shutil.copytree(FIXTURE, root)
    review = "Failed to get /apis/authorization.k8s.io/v1/selfsubjectreviews: the server does not allow this method"
    with open(os.path.join(root, "bundleGenerationError.log"), "w") as fh:
        fh.write("%s\n%s\n" % (review, review))
    result = audit(bundle=root)
    c = result.clusters[0]
    assert c.cluster.bundle_incomplete is False and c.vms
    assert c.cluster.bundle_generation_errors == [review]
    html = render_html(result)
    assert "Bundle generation errors" in html and "holds no cluster resources" not in html


def test_html_banner_and_collection_entry(tmp_path):
    lines = [STALE, "<script>alert(1)</script>"]
    result = audit(bundle=incomplete_bundle(tmp_path, lines=lines))
    html = render_html(result)
    main_start = html.index("<main>")
    banner = html.index("holds no cluster resources")
    assert banner < main_start  # above the tabs, visible on every tab
    assert "generate a new support bundle" in html.lower()
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    collection = html[html.index("id='p-collection'"):]
    assert "holds no cluster resources" in collection and "Bundle generation errors" in collection


def test_cli_summary_names_the_degraded_mode(tmp_path, capsys):
    rc = main(["audit", "--bundle", incomplete_bundle(tmp_path), "--out", str(tmp_path / "out")])
    out = capsys.readouterr().out
    assert "degraded mode" in out and "no cluster resources" in out
    assert rc == 1  # as any audit that read no VM
    assert os.path.exists(tmp_path / "out" / "report.html")


def test_merge_keeps_the_degraded_cluster(tmp_path):
    from harvester_reports import merge
    a = audit(bundle=incomplete_bundle(tmp_path / "a"), cluster_name="a")
    b = audit(bundle=FIXTURE, cluster_name="b")
    m = merge([a, b])
    assert [c.cluster.bundle_incomplete for c in m.clusters] == [True, False]
    assert "holds no cluster resources" in render_html(m)
