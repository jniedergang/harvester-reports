"""Network adapter advanced settings of the guests (0.10.0), from the guest-side collector
(scripts/collect-guest-drivers.ps1 -NicOutFile), given with --guest-nics-csv.

Neither Harvester nor the guest agent exposes them; reading them live would need guest-exec,
which runs code in the guest, so the CSV written in the guest is the only source.

An adapter is a dict {"adapter", "mac", "model", "driver_name", "driver_version", "properties":
{keyword: {"display_name", "value", "default", "min", "max"}}}; value, default, min and max are
ints when the cell is an integer, the text otherwise, None when empty.
"""
import csv
import re
from typing import Dict, List, Optional, Tuple

from harvester_reports.drivers import _unescape_csv_safe

REQUIRED_COLUMNS = ("namespace", "vm", "adapter", "keyword", "value")
ADAPTER_FIELDS = ("mac", "model", "driver_name", "driver_version")
NUMERIC_FIELDS = ("value", "default", "min", "max")
# The only keyword table of the tool: which advanced property holds the receive buffers, first match
# wins. NumRcb: SUSE VMDP pvvxnet; *ReceiveBuffers: Intel e1000 family (also some netkvm versions);
# MaxRxBuffers and Init.MaxRxBuffers: Red Hat netkvm. Matched without regard to case, like Windows
# does. Any other keyword is shown raw.
RECEIVE_BUFFER_KEYWORDS = ("NumRcb", "*ReceiveBuffers", "MaxRxBuffers", "Init.MaxRxBuffers")
TRANSMIT_BUFFER_KEYWORDS = ("*TransmitBuffers",)
GUEST_NICS_NOT_GIVEN = "guest network settings come from the guest collector (--guest-nics-csv)"
GUEST_NICS_NO_ROW = "no row for this VM in the guest NIC CSV"
_INTEGER = re.compile(r"^-?\d+$")
_MAC = re.compile(r"^[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}$")


def _cell(row, name) -> str:
    return _unescape_csv_safe(row.get(name)).strip()


def _number(text: str):
    if not text:
        return None
    return int(text) if _INTEGER.match(text) else text


def _mac(text: str) -> str:
    """Windows writes 52-54-00-12-34-56; KubeVirt and the report use 52:54:00:12:34:56."""
    return text.replace("-", ":").lower() if _MAC.match(text) else text


def load_guest_nics_csv(path: str, cluster_name: Optional[str] = None) -> Dict[Tuple[str, str], List[dict]]:
    """Rows of the guest NIC CSV grouped per VM (namespace, vm) and adapter, in file order. A cluster
    column, when present, filters the rows like --drivers-csv does (only with cluster_name). The
    first row of an adapter property wins. Raises ValueError naming the missing columns."""
    out: Dict[Tuple[str, str], Dict[str, dict]] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames or []
        missing = [c for c in REQUIRED_COLUMNS if c not in fields]
        if missing:
            raise ValueError("%s: missing column(s): %s" % (path, ", ".join(missing)))
        has_cluster = "cluster" in fields
        for row in reader:
            if has_cluster and cluster_name and _cell(row, "cluster") != cluster_name:
                continue
            key = (_cell(row, "namespace"), _cell(row, "vm"))
            name, keyword = _cell(row, "adapter"), _cell(row, "keyword")
            adapters = out.setdefault(key, {})
            if name not in adapters:
                adapters[name] = {"adapter": name, "mac": _mac(_cell(row, "mac")), "model": _cell(row, "model").lower(),
                                  "driver_name": _cell(row, "driver_name"),
                                  "driver_version": _cell(row, "driver_version"), "properties": {}}
            props = adapters[name]["properties"]
            if keyword and keyword not in props:
                prop = {"display_name": _cell(row, "display_name")}
                prop.update((f, _number(_cell(row, f))) for f in NUMERIC_FIELDS)
                props[keyword] = prop
    return {k: list(v.values()) for k, v in out.items()}


def apply_guest_nics(vms, nics: Optional[Dict[Tuple[str, str], List[dict]]]) -> None:
    """nics None: no CSV given. Otherwise the CSV is the data of its VMs, the others get a reason."""
    for vm in vms:
        if nics is not None and vm.key in nics:
            vm.guest_nics, vm.guest_nics_reason = nics[vm.key], ""
        else:
            vm.guest_nics, vm.guest_nics_reason = None, GUEST_NICS_NOT_GIVEN if nics is None else GUEST_NICS_NO_ROW


def _first(adapter: dict, keywords) -> Tuple[Optional[str], Optional[dict]]:
    props = (adapter or {}).get("properties") or {}
    by_lower = {}
    for kw in props:  # Windows registry keywords are case-insensitive; the first spelling wins
        by_lower.setdefault(kw.lower(), kw)
    for kw in keywords:
        found = by_lower.get(kw.lower())
        if found is not None:
            return found, props[found]
    return None, None


def receive_buffers(adapter: dict) -> Tuple[Optional[str], Optional[dict]]:
    """(keyword, property) of the receive buffers of an adapter, (None, None) when not reported."""
    return _first(adapter, RECEIVE_BUFFER_KEYWORDS)


def transmit_buffers(adapter: dict) -> Tuple[Optional[str], Optional[dict]]:
    return _first(adapter, TRANSMIT_BUFFER_KEYWORDS)
