import hashlib
import os
import subprocess
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO_ROOT, "scripts", "build-bundle.sh")

EXPECTED = [
    "harvester-reports.pyz",
    "QUICKSTART.md",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "examples/rbac-readonly.yaml",
    "examples/rbac-guest-drivers.yaml",
    "examples/config.yaml",
    "examples/drivers.csv",
    "examples/guest-nics.csv",
    "examples/guest-software.csv",
    "scripts/collect-guest-drivers.ps1",
    "SHA256SUMS",
]


def _build(tmp_path, version="9.9.9"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    pyz = tmp_path / "harvester-reports.pyz"
    pyz.write_bytes(b"fake pyz")
    out = tmp_path / "out"
    subprocess.run(["bash", SCRIPT, version, str(pyz), str(out)], check=True, capture_output=True, text=True)
    return out / ("harvester-reports-%s.zip" % version)


def test_bundle_holds_everything_an_operator_needs_under_one_folder(tmp_path):
    z = _build(tmp_path)
    with zipfile.ZipFile(z) as zf:
        names = zf.namelist()
        assert sorted(names) == sorted("harvester-reports-9.9.9/" + n for n in EXPECTED)
        assert zf.read("harvester-reports-9.9.9/harvester-reports.pyz") == b"fake pyz"


def test_bundle_sha256sums_match_the_files(tmp_path):
    z = _build(tmp_path)
    with zipfile.ZipFile(z) as zf:
        lines = zf.read("harvester-reports-9.9.9/SHA256SUMS").decode().splitlines()
        sums = dict(reversed(line.split("  ", 1)) for line in lines)
        assert set(sums) == set(EXPECTED) - {"SHA256SUMS"}
        for name, digest in sums.items():
            assert hashlib.sha256(zf.read("harvester-reports-9.9.9/" + name)).hexdigest() == digest


def test_bundle_is_reproducible(tmp_path):
    a = _build(tmp_path / "a")
    b = _build(tmp_path / "b")
    assert a.read_bytes() == b.read_bytes()
