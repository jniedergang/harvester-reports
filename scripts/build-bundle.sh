#!/usr/bin/env bash
# Build the single download of a release: dist/harvester-reports-X.Y.Z.zip with, under one
# folder, the tool (pyz), the docs, the RBAC and config examples, the guest driver collector and
# a SHA256SUMS file. The archive is reproducible (fixed timestamps, sorted entries).
#
# Usage: scripts/build-bundle.sh X.Y.Z [path/to/harvester-reports.pyz] [output dir]
set -euo pipefail
version=${1:?usage: $0 X.Y.Z [pyz] [outdir]}
root=$(cd "$(dirname "$0")/.." && pwd)
pyz=${2:-$root/dist/harvester-reports.pyz}
out=${3:-$root/dist}
[ -f "$pyz" ] || { echo "error: $pyz not found (run scripts/build-pyz.sh first)" >&2; exit 1; }
mkdir -p "$out"
python3 - "$version" "$pyz" "$out" "$root" <<'PY'
import hashlib, os, sys, zipfile
version, pyz, out, root = sys.argv[1:5]
prefix = "harvester-reports-%s/" % version
files = [
    ("harvester-reports.pyz", pyz),
    ("QUICKSTART.md", os.path.join(root, "QUICKSTART.md")),
    ("README.md", os.path.join(root, "README.md")),
    ("CHANGELOG.md", os.path.join(root, "CHANGELOG.md")),
    ("LICENSE", os.path.join(root, "LICENSE")),
    ("examples/rbac-readonly.yaml", os.path.join(root, "examples", "rbac-readonly.yaml")),
    ("examples/rbac-guest-drivers.yaml", os.path.join(root, "examples", "rbac-guest-drivers.yaml")),
    ("examples/config.yaml", os.path.join(root, "examples", "config.yaml")),
    ("examples/drivers.csv", os.path.join(root, "examples", "drivers.csv")),
    ("examples/guest-nics.csv", os.path.join(root, "examples", "guest-nics.csv")),
    ("examples/guest-software.csv", os.path.join(root, "examples", "guest-software.csv")),
    ("scripts/collect-guest-drivers.ps1", os.path.join(root, "scripts", "collect-guest-drivers.ps1")),
]
data = {name: open(path, "rb").read() for name, path in files}
data["SHA256SUMS"] = "".join("%s  %s\n" % (hashlib.sha256(data[n]).hexdigest(), n) for n, _ in files).encode()
target = os.path.join(out, "harvester-reports-%s.zip" % version)
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
    for name in sorted(data):
        info = zipfile.ZipInfo(prefix + name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = (0o755 if name.endswith(".pyz") else 0o644) << 16
        zf.writestr(info, data[name])
print("built %s" % target)
PY
