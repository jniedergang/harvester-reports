"""Software left in Windows guests after a migration from VMware (0.15.0), from the guest-side collector
(scripts/collect-guest-drivers.ps1 -SoftwareOutFile), given with --guest-software-csv.

The guest agent does not report installed programs, services or non-present devices, and reading them
live would need guest-exec, which runs code in the guest, so the CSV written in the guest is the only
source.

An entry is a dict {"kind", "name", "version", "state", "detail"}, one per CSV row:
    program        Uninstall registry entry: name = DisplayName, version = DisplayVersion
    service        name = service name, state = status (Running, Stopped), detail = start type
    config         name = metadata_services (cloudbase-init.conf), state = set, not set or no file,
                   detail = the value
    ghost_device   non-present PnP device of PCI vendor 15AD (VMware): name = friendly name,
                   state = device class (Net, SCSIAdapter...), detail = instance id
    unavailable    a source the collector could not read: name = program, service, config or
                   ghost_device, state = the service or option, detail = the reason; the rules
                   that need that source say na unless another source already gives a finding
The collector writes one row with an empty kind first: the VM was collected, so a VM with nothing
found has an empty list (rules pass), while a VM missing from the file has None (rules say na).
"""
import csv
from typing import Dict, List, Optional, Tuple

from harvester_reports.drivers import _unescape_csv_safe

REQUIRED_COLUMNS = ("namespace", "vm", "kind", "name")
ENTRY_FIELDS = ("name", "version", "state", "detail")
GUEST_SOFTWARE_NOT_GIVEN = "guest software comes from the guest collector (--guest-software-csv)"
GUEST_SOFTWARE_NO_ROW = "no row for this VM in the guest software CSV"


def _cell(row, name) -> str:
    return _unescape_csv_safe(row.get(name)).strip()


def load_guest_software_csv(path: str, cluster_name: Optional[str] = None) -> Dict[Tuple[str, str], List[dict]]:
    """Entries of the guest software CSV grouped per VM (namespace, vm), in file order, identical rows
    kept once. A cluster column, when present, filters the rows like --drivers-csv does (only with
    cluster_name). Raises ValueError naming the missing columns."""
    out: Dict[Tuple[str, str], List[dict]] = {}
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
            entries = out.setdefault((_cell(row, "namespace"), _cell(row, "vm")), [])
            kind = _cell(row, "kind").lower()
            if not kind:  # the collector's first row: the VM was collected
                continue
            item = {"kind": kind}
            item.update((f, _cell(row, f)) for f in ENTRY_FIELDS)
            if item not in entries:
                entries.append(item)
    return out


def apply_guest_software(vms, software: Optional[Dict[Tuple[str, str], List[dict]]]) -> None:
    """software None: no CSV given. Otherwise the CSV is the data of its VMs, the others get a reason."""
    for vm in vms:
        if software is not None and vm.key in software:
            vm.guest_software, vm.guest_software_reason = software[vm.key], ""
        else:
            vm.guest_software, vm.guest_software_reason = None, (GUEST_SOFTWARE_NOT_GIVEN if software is None
                                                                 else GUEST_SOFTWARE_NO_ROW)


def entries(vm, kind) -> List[dict]:
    return [x for x in vm.guest_software or [] if x.get("kind") == kind]
