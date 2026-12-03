"""Capture time of a support bundle: the time stamp in its name, else bundlecreatedat in the
metadata.yaml written by the support bundle kit (a renamed bundle keeps it)."""
import os
import shutil
import zipfile

from harvester_reports import audit, render_html
from harvester_reports.sources.bundle import load_bundle

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
META = 'bundlename: supportbundle_demo\nbundleversion: 0.1.0\nbundlecreatedat: "2026-11-30T09:15:00Z"\n'


def _copy(tmp_path, name, metadata=META):
    target = tmp_path / name
    shutil.copytree(os.path.join(FIXTURE, "yamls"), target / "yamls")
    if metadata is not None:
        (target / "metadata.yaml").write_text(metadata)
    return target


def test_directory_bundle_reads_the_metadata_time(tmp_path):
    assert load_bundle(str(_copy(tmp_path, "case-files"))).collected_at == "2026-11-30T09:15:00Z"


def test_camel_case_key_and_fraction_are_accepted(tmp_path):
    root = _copy(tmp_path, "b", "bundleCreatedAt: 2026-11-30T09:15:00.123Z\n")
    assert load_bundle(str(root)).collected_at == "2026-11-30T09:15:00Z"


def test_name_stamp_wins_and_garbage_is_ignored(tmp_path):
    named = _copy(tmp_path, "supportbundle_x_2026-11-20T10-11-12Z")
    assert load_bundle(str(named)).collected_at == "2026-11-20T10:11:12Z"
    assert load_bundle(str(_copy(tmp_path, "bad", "bundlecreatedat: soon\n"))).collected_at is None
    assert load_bundle(str(_copy(tmp_path, "none", None))).collected_at is None


def test_renamed_zip_bundle_reads_the_metadata_time(tmp_path):
    root = _copy(tmp_path, "src")
    archive = tmp_path / "case-123.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for d, _, files in os.walk(root):
            for f in files:
                full = os.path.join(d, f)
                zf.write(full, os.path.join("bundle", os.path.relpath(full, root)))
    assert load_bundle(str(archive)).collected_at == "2026-11-30T09:15:00Z"


def test_summary_shows_the_capture_time_of_the_fixture():
    html = render_html(audit(bundle=FIXTURE, cluster_name="demo"))
    assert "captured unknown" not in html
    assert "captured 2026-11-30T09:15:00Z" in html
