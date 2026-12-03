"""CSV and JSON renderers: they return strings, the caller writes the files."""
import csv
import io
import json

from harvester_reports.drivers import format_pci_id

VM_COLUMNS = ["namespace", "name", "os_family", "os_name", "running", "node", "vcpu", "memory_gib", "cpu_model",
              "dedicated_cpu", "hyperv_count", "timers", "nic_models", "multiqueue", "disk_buses", "cpu_limit",
              "cpu_request", "qos_class", "machine_type", "firmware", "agent_connected", "drivers",
              "vmware_origin", "is_dc"]


def vm_row(vm) -> dict:
    return {
        "namespace": vm.namespace, "name": vm.name, "os_family": vm.os_family, "os_name": vm.os_name,
        "running": vm.running, "node": vm.node, "vcpu": vm.vcpu, "memory_gib": round(vm.memory_gib, 2),
        "cpu_model": vm.cpu_model, "dedicated_cpu": vm.dedicated_cpu, "hyperv_count": len(vm.hyperv),
        "timers": " ".join(sorted(vm.timers)), "nic_models": " ".join(n["model"] for n in vm.nics),
        "multiqueue": vm.multiqueue,
        "disk_buses": " ".join(d["bus"] for d in vm.disks if d["kind"] != "cdrom"),
        "cpu_limit": "" if vm.cpu_limit is None else vm.cpu_limit,
        "cpu_request": "" if vm.cpu_request is None else vm.cpu_request,
        "qos_class": vm.qos_class, "machine_type": vm.machine_type, "firmware": vm.firmware,
        "agent_connected": "" if vm.agent_connected is None else vm.agent_connected,
        "drivers": "; ".join("%s %s" % (d["name"], d["version"]) for d in vm.drivers),
        "vmware_origin": vm.vmware_origin, "is_dc": vm.is_dc,
    }


FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_safe(value):
    """Prefix a cell that a spreadsheet would interpret as a formula with a quote."""
    text = str(value)
    return "'" + text if text[:1] in FORMULA_PREFIXES else value


def _csv_text(header, rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


DRIVER_COLUMNS = ["cluster", "namespace", "vm", "driver_name", "driver_version", "driver_date", "vendor_id",
                  "device_id", "source", "signature"]


def driver_rows(result):
    """(cluster, vm, driver entry) for every driver of every VM, in report order."""
    for c in result.clusters:
        for vm in c.vms:
            for d in vm.drivers:
                yield c, vm, d


def render_csv(result) -> dict:
    """{"vms.csv": str, "findings.csv": str, "drivers.csv": str}; the first column is the cluster name.
    drivers.csv has the columns of a drivers CSV, so it can be given back to --drivers-csv."""
    vm_rows, finding_rows, drv_rows = [], [], []
    for c in result.clusters:
        for vm in c.vms:
            row = vm_row(vm)
            vm_rows.append([_csv_safe(c.name)] + [_csv_safe(row[k]) for k in VM_COLUMNS])
        for f in c.findings:
            finding_rows.append([_csv_safe(c.name), f.rule_id, f.severity, _csv_safe(f.target), _csv_safe(f.detail)])
    for c, vm, d in driver_rows(result):
        drv_rows.append([_csv_safe(x) for x in (c.name, vm.namespace, vm.name, d.get("name", ""), d.get("version", ""),
                                                d.get("date", ""))]
                        + [format_pci_id(d.get("vendor_id")), format_pci_id(d.get("device_id")), d.get("source", ""),
                           _csv_safe(d.get("signature", ""))])
    return {"vms.csv": _csv_text(["cluster"] + VM_COLUMNS, vm_rows),
            "findings.csv": _csv_text(["cluster", "rule_id", "severity", "target", "detail"], finding_rows),
            "drivers.csv": _csv_text(DRIVER_COLUMNS, drv_rows)}


def render_json(result) -> str:
    return json.dumps(result.to_dict(), indent=2)
