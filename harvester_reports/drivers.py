"""Guest driver inventory: collected through the guest agent (guest-get-devices) or supplied by the
operator as a CSV.

A driver entry is a dict {"name", "version", "date" ("YYYY-MM-DD" or ""), "vendor_id", "device_id"
(PCI ids as int, or None), "source" ("agent" or "csv"), "signature" (0.7.0: "whql", "attestation",
"vendor:<signer>", "unsigned", or "" when unknown; only the guest-side collector can tell)}.
"""
import csv
import datetime
import json
import re
from typing import Dict, List, Optional, Tuple

REQUIRED_COLUMNS = ("namespace", "vm", "driver_name", "driver_version")
SOURCES = ("agent", "csv")
# PCI vendor of virtio devices. 0x1b36 (QEMU platform devices: PCI bridges, xHCI) is left out on
# purpose: Windows drives those with Microsoft inbox drivers, not with VMDP or virtio-win.
VIRTIO_VENDORS = (0x1af4,)
# SUSE VMDP drivers are named "SUSE <kind> Driver for Windows" (e.g. "SUSE Block Driver for Windows")
VMDP_PREFIX = "SUSE "
_LEADING_DIGITS = re.compile(r"\d+")
_INSTANCE_SUFFIX = re.compile(r"\s*#\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ENTRY_KEYS = ("name", "version", "date", "vendor_id", "device_id", "source", "signature")
SIGNATURES = ("whql", "attestation", "unsigned")
VENDOR_PREFIX = "vendor:"
# render_csv (report/tabular.py) prefixes a cell a spreadsheet would read as a formula with this
# quote; load_driver_csv undoes it so a drivers.csv fed back with --drivers-csv (round-tripped
# through a spreadsheet or not) recovers the original value.
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _pci_id(value) -> Optional[int]:
    """An int, or a decimal or 0x-prefixed hex string; anything else is unknown (None)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip().lower()
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


def format_pci_id(value) -> str:
    return "" if value is None else "0x%04x" % value


def _date(value) -> str:
    text = str(value or "").strip()[:10]
    return text if _DATE.match(text) else ""


def normalise_signature(value) -> str:
    """One of SIGNATURES, "vendor:<signer>", or "" (unknown, or a value this version does not know)."""
    text = str(value or "").strip()
    if text.lower() in SIGNATURES:
        return text.lower()
    if text[:len(VENDOR_PREFIX)].lower() == VENDOR_PREFIX and text[len(VENDOR_PREFIX):].strip():
        return VENDOR_PREFIX + text[len(VENDOR_PREFIX):].strip()
    return ""


def normalise_driver(entry: dict, default_source: str = "csv") -> dict:
    """Fill the keys added in 0.6.0 and 0.7.0 (entries written before only had name and version, from
    a CSV; signature is new in 0.7.0)."""
    source = entry.get("source")
    return {"name": str(entry.get("name") or ""), "version": str(entry.get("version") or ""),
            "date": _date(entry.get("date")), "vendor_id": _pci_id(entry.get("vendor_id")),
            "device_id": _pci_id(entry.get("device_id")),
            "source": source if source in SOURCES else default_source,
            "signature": normalise_signature(entry.get("signature"))}


def dedupe_drivers(entries: List[dict]) -> List[dict]:
    """Drop exact duplicates (one entry per device: two disks give two identical block drivers)."""
    seen, out = set(), []
    for d in entries:
        key = tuple(d.get(k) for k in ENTRY_KEYS)
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def _ns_to_date(value) -> str:
    if isinstance(value, bool) or not isinstance(value, int):
        return ""
    try:
        return datetime.datetime.fromtimestamp(value // 10 ** 9, datetime.timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


def parse_guest_devices(text: str) -> List[dict]:
    """Parse a qemu-ga guest-get-devices reply (Windows only): keep every PCI device with a driver
    name. driver-date is in nanoseconds since the epoch. Raises ValueError on a malformed reply."""
    doc = json.loads(text)
    devices = doc.get("return") if isinstance(doc, dict) else None
    if not isinstance(devices, list):
        raise ValueError("no device list in the guest agent reply")
    out = []
    for dev in devices:
        if not isinstance(dev, dict):
            raise ValueError("unexpected device entry in the guest agent reply")
        ident = dev.get("id") or {}
        name = str(dev.get("driver-name") or "").strip()
        if not name or not isinstance(ident, dict) or ident.get("type") != "pci":
            continue
        out.append({"name": name, "version": str(dev.get("driver-version") or "").strip(),
                    "date": _ns_to_date(dev.get("driver-date")), "vendor_id": _pci_id(ident.get("vendor-id")),
                    "device_id": _pci_id(ident.get("device-id")), "source": "agent", "signature": ""})
    return dedupe_drivers(out)


def _unescape_csv_safe(value) -> str:
    """Undo render_csv's leading quote on a cell that would otherwise look like a formula."""
    text = str(value or "")
    return text[1:] if len(text) >= 2 and text[0] == "'" and text[1] in _FORMULA_PREFIXES else text


def load_driver_csv(path: str, cluster_name: Optional[str] = None) -> Dict[Tuple[str, str], List[dict]]:
    """Columns namespace,vm,driver_name,driver_version; optional driver_date, vendor_id, device_id,
    signature, and (as written by render_csv's drivers.csv) a leading cluster column. When the file has a
    cluster column and cluster_name is given, only its rows are kept, so feeding a multi-cluster
    drivers.csv back to an audit of one named cluster does not apply a VM's drivers to a
    same-named VM in another cluster; without cluster_name (the default), every row is used,
    keyed by (namespace, vm) only, whatever its cluster column says (see the README note on
    --drivers-csv)."""
    out: Dict[Tuple[str, str], List[dict]] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames or []
        missing = [c for c in REQUIRED_COLUMNS if c not in fields]
        if missing:
            raise ValueError("%s: missing column(s): %s" % (path, ", ".join(missing)))
        has_cluster = "cluster" in fields
        for row in reader:
            if has_cluster and cluster_name and _unescape_csv_safe(row.get("cluster")).strip() != cluster_name:
                continue
            key = (_unescape_csv_safe(row["namespace"]).strip(), _unescape_csv_safe(row["vm"]).strip())
            out.setdefault(key, []).append(normalise_driver({
                "name": _unescape_csv_safe(row["driver_name"]).strip(),
                "version": _unescape_csv_safe(row["driver_version"]).strip(),
                "date": _unescape_csv_safe(row.get("driver_date")), "vendor_id": row.get("vendor_id"),
                "device_id": row.get("device_id"), "source": "csv",
                "signature": _unescape_csv_safe(row.get("signature"))}))
    return {k: dedupe_drivers(v) for k, v in out.items()}


def apply_drivers(vms, drivers) -> None:
    """The CSV is explicit operator input: it replaces whatever the agent reported for its VMs."""
    for vm in vms:
        if vm.key in drivers:
            vm.drivers = drivers[vm.key]
            vm.drivers_reason = ""


def driver_family(name: str) -> str:
    """Windows numbers further instances of a device ("... #2"): one family for all of them."""
    return _INSTANCE_SUFFIX.sub("", str(name))


def is_virtio(entry: dict) -> bool:
    return entry.get("vendor_id") in VIRTIO_VENDORS


def is_vmdp(entry: dict) -> bool:
    return str(entry.get("name", "")).startswith(VMDP_PREFIX)


def version_tuple(v: str):
    """Compare versions by the leading digit run of each dot-separated part (e.g. "51rc1" -> 51)."""
    parts = []
    for p in str(v).split("."):
        m = _LEADING_DIGITS.match(p)
        parts.append(int(m.group()) if m else 0)
    return tuple(parts)
