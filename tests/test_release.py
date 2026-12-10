import os
import shutil
import subprocess
import sys
import zipfile

import pytest

from harvester_reports import __version__

if os.environ.get("HR_RELEASE_RUNNING"):
    pytest.skip("release.sh is already running pytest, skip to avoid recursion", allow_module_level=True)

if shutil.which("git") is None:
    pytest.skip("git not available", allow_module_level=True)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if not os.path.isdir(os.path.join(REPO_ROOT, ".git")):
    pytest.skip("not a git checkout, release.sh needs a repository to clone", allow_module_level=True)


def _clone(tmp_path):
    clone_dir = tmp_path / "clone"
    subprocess.run(["git", "clone", "--quiet", REPO_ROOT, str(clone_dir)], check=True)
    # test the release script of the working tree, not only the last committed one
    for script in ("release.sh", "build-bundle.sh"):
        shutil.copy(os.path.join(REPO_ROOT, "scripts", script), str(clone_dir / "scripts" / script))
    subprocess.run(["git", "-C", str(clone_dir), "add", "scripts"], check=True)
    if subprocess.run(["git", "-C", str(clone_dir), "diff", "--cached", "--quiet"]).returncode != 0:
        _commit(clone_dir, "Use the working tree release script")
    return clone_dir


def _next_patch(version):
    major, minor, patch = (int(x) for x in version.split("."))
    return "%d.%d.%d" % (major, minor, patch + 1)


def _commit(clone_dir, message):
    subprocess.run(["git", "-C", str(clone_dir), "commit", "-qam", message], check=True, capture_output=True, text=True)


def _clone_with_pending_patch(tmp_path):
    """Clone with a committed '- unreleased' CHANGELOG entry for the next patch version,
    so the tests do not depend on whether the current version is already released."""
    clone_dir = _clone(tmp_path)
    next_version = _next_patch(__version__)
    changelog = clone_dir / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    first = text.index("\n## [") + 1  # before the first version heading, whatever its name
    changelog.write_text(text[:first] + "## [%s] - unreleased\n\n" % next_version + text[first:], encoding="utf-8")
    _commit(clone_dir, "Add changelog entry for the next patch")
    return clone_dir, next_version


def _dry_run(clone_dir, *args):
    return subprocess.run(["bash", "scripts/release.sh", "--dry-run"] + list(args),
                          cwd=str(clone_dir), capture_output=True, text=True)


def test_dry_run_refuses_an_already_released_version(tmp_path):
    clone_dir = _clone(tmp_path)
    changelog = clone_dir / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    pending = "## [%s] - unreleased" % __version__
    if pending in text:
        changelog.write_text(text.replace(pending, "## [%s] - 2000-01-01" % __version__), encoding="utf-8")
        _commit(clone_dir, "Mark the current version as released")
    result = _dry_run(clone_dir, __version__)
    assert result.returncode != 0
    assert "already the current version" in result.stdout + result.stderr


def test_dry_run_rejects_invalid_version(tmp_path):
    clone_dir = _clone(tmp_path)
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", "not-a-version"],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0


def test_dry_run_rejects_a_second_positional_argument(tmp_path):
    # The next patch version is pending, so a single argument would be accepted: the failure
    # can only come from the extra argument.
    clone_dir, next_version = _clone_with_pending_patch(tmp_path)
    result = _dry_run(clone_dir, next_version, next_version)
    assert result.returncode != 0
    output = (result.stdout + result.stderr).lower()
    assert "unexpected" in output or "extra" in output


def test_dry_run_rejects_a_tag_that_already_exists(tmp_path):
    clone_dir = _clone(tmp_path)
    next_version = _next_patch(__version__)
    subprocess.run(["git", "-C", str(clone_dir), "tag", "v" + next_version], check=True, capture_output=True, text=True)
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", next_version],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "already exists" in result.stdout + result.stderr


def test_dry_run_releases_the_next_patch_version(tmp_path):
    clone_dir, next_version = _clone_with_pending_patch(tmp_path)
    result = _dry_run(clone_dir, next_version)
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("v" + next_version) in result.stdout + result.stderr


def test_dry_run_announces_the_wheel_build(tmp_path):
    clone_dir, next_version = _clone_with_pending_patch(tmp_path)
    result = _dry_run(clone_dir, next_version)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "pip wheel . --no-deps --no-build-isolation -w dist/" in result.stdout


def _can_build_wheels():
    try:
        import setuptools  # noqa: F401
    except ImportError:
        return False
    return subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _can_build_wheels(), reason="pip or setuptools missing")
def test_wheel_contains_only_the_package(tmp_path):
    clone_dir = _clone(tmp_path)
    out = tmp_path / "wheel"
    subprocess.run([sys.executable, "-m", "pip", "wheel", ".", "--no-deps", "--no-build-isolation", "-q",
                    "-w", str(out)], cwd=str(clone_dir), check=True, capture_output=True, text=True)
    (wheel,) = out.glob("harvester_reports-*.whl")
    names = zipfile.ZipFile(wheel).namelist()
    top = {n.split("/")[0] for n in names}
    assert "harvester_reports" in top
    assert all(t == "harvester_reports" or t.endswith(".dist-info") for t in top), top
    assert "harvester_reports/api.py" in names and "harvester_reports/report/html.py" in names
    assert "harvester_reports/data/known_issues.yaml" in names  # the built-in known issues table


@pytest.mark.skipif(not _can_build_wheels(), reason="pip or setuptools missing")
def test_release_removes_build_artifacts_after_the_wheel_build(tmp_path):
    """pip wheel --no-build-isolation leaves build/ and *.egg-info in the source tree;
    release.sh must clean them up so a later build cannot ship a stale module."""
    clone_dir, next_version = _clone_with_pending_patch(tmp_path)
    result = subprocess.run(["bash", "scripts/release.sh", next_version], cwd=str(clone_dir),
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (clone_dir / "build").exists()
    assert not (clone_dir / "harvester_reports.egg-info").exists()
    assert (clone_dir / "dist" / ("harvester_reports-%s-py3-none-any.whl" % next_version)).exists()
    assert (clone_dir / "dist" / ("harvester-reports-%s.zip" % next_version)).exists()
