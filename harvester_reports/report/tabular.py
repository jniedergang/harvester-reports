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


# findings.csv columns; 0.14.0 appends vm_state (the target VM's printableStatus, "" when not a VM)
FINDING_COLUMNS = ["cluster", "rule_id", "severity", "target", "detail", "vm_state"]


def vm_state(vm) -> str:
    """The state of a finding's target VM (printableStatus: Running, Stopped, Paused...); "" when the target is
    not a VM or its state is unknown (a report written before 0.4.0)."""
    return "" if vm is None else str(vm.printable_status or "")


def vms_by_target(cluster) -> dict:
    """"namespace/name" -> VMRecord of one cluster: the target of a VM finding."""
    return {"%s/%s" % (vm.namespace, vm.name): vm for vm in cluster.vms}


def metadata_columns(result) -> list:
    """0.14.0: the chosen VM metadata columns of a report ("annotation:KEY" / "label:KEY"): the union of the
    keys of its clusters, in first-seen order (a merged report may join audits run with other keys)."""
    out = []
    for c in result.clusters:
        for column in c.cluster.vm_metadata_keys or []:
            if column not in out:
                out.append(column)
    return out


def metadata_label(column) -> str:
    """The table header of a metadata column: "annotation: KEY" or "label: KEY"."""
    kind, _, key = str(column).partition(":")
    return "%s: %s" % (kind, key)


def metadata_value(vm, column) -> str:
    """The value of a metadata column for a finding's target VM; "" without the key or for a target that is not
    a VM."""
    return "" if vm is None else str((vm.metadata_values or {}).get(column, ""))


HOST_COLUMNS = ["name", "roles", "cpu_model", "sockets", "threads", "numa_nodes", "memory_gib", "alloc_memory_gib",
                "reserved_memory_gib", "vms_running", "vcpu_running", "vcpu_ratio", "memory_running_gib",
                "memory_ratio", "kernel", "os_image", "kubelet_version", "harvester_version", "clocksource", "thp",
                "swap_total_gib", "mtu", "iscsi_initiator", "iscsi_sessions", "sources",
                # 0.11.0, appended so earlier columns keep their position
                "load_1", "load_5", "load_15", "load_per_thread", "kernel_tainted", "taint_flags", "image_build_date",
                "ucode_intel", "ucode_amd",
                # 0.12.0
                "ksm", "ksm_saved_mib"]


def _blank(v):
    return "" if v is None else v


def mtu_summary(h) -> str:
    """MTU of the bridges and bonds (node-exporter), e.g. "mgmt-br 1500, vms-br 9000"."""
    return ", ".join("%s %s" % (n["name"], n["mtu"]) for n in h.nics or []
                     if n.get("mtu") is not None and n["name"].split(".", 1)[0].endswith(("-br", "-bo")))


def iscsi_summary(h) -> str:
    if h.iscsi_sessions is not None:
        total = sum(h.iscsi_sessions.values())
        return "%d (%d target%s)" % (total, len(h.iscsi_sessions), "" if len(h.iscsi_sessions) == 1 else "s") \
            if total else "0"
    if h.iscsi_session_count is not None:
        return str(h.iscsi_session_count)
    return ""


def load_per_thread(h):
    """15-minute load average per host thread, "" when unknown."""
    return round(h.load_avg[2] / float(h.threads), 2) if h.load_avg and h.threads else ""


KSM_PAGE_KIB = 4  # ksmd counts pages of the base page size, 4 KiB on x86_64


def ksm_state(h) -> str:
    """"run (Running)": spec.run of the node's Ksmtuned and the ksmd phase; "" when not read."""
    if h.ksm_run is None:
        return ""
    return "%s (%s)" % (h.ksm_run or "unset", h.ksm_phase) if h.ksm_phase else (h.ksm_run or "unset")


def ksm_saved_mib(h):
    """Memory KSM saves (pages_sharing x 4 KiB) in MiB, None when not read."""
    return None if h.ksm_sharing is None else int(round(h.ksm_sharing * KSM_PAGE_KIB / 1024.0))


def host_row(h) -> dict:
    vr = round(h.vcpu_running / float(h.threads), 2) if h.vcpu_running is not None and h.threads else ""
    load = h.load_avg or ["", "", ""]
    versions = (h.os_packages or {}).get("versions") or {}
    mr = round(h.memory_running_gib / h.alloc_memory_gib, 2) \
        if h.memory_running_gib is not None and h.alloc_memory_gib else ""
    return {
        "name": h.name, "roles": " ".join(h.roles), "cpu_model": h.cpu_model or h.kubevirt_host_model,
        "sockets": _blank(h.sockets), "threads": _blank(h.threads), "numa_nodes": _blank(h.numa_nodes),
        "memory_gib": _blank(h.memory_gib), "alloc_memory_gib": _blank(h.alloc_memory_gib),
        "reserved_memory_gib": _blank(h.reserved_memory_gib), "vms_running": _blank(h.vms_running),
        "vcpu_running": _blank(h.vcpu_running), "vcpu_ratio": vr, "memory_running_gib": _blank(h.memory_running_gib),
        "memory_ratio": mr, "kernel": h.kernel, "os_image": h.os_image, "kubelet_version": h.kubelet_version,
        "harvester_version": h.harvester_version, "clocksource": h.clocksource, "thp": h.thp,
        "swap_total_gib": _blank(h.swap_total_gib), "mtu": mtu_summary(h), "iscsi_initiator": _blank(h.iscsi_initiator),
        "iscsi_sessions": iscsi_summary(h),
        "sources": " ".join("%s:%s" % (k, (h.sources.get(k) or {}).get("status", "missing"))
                            for k in ("api", "bundle", "prometheus")),
        "load_1": load[0], "load_5": load[1], "load_15": load[2], "load_per_thread": load_per_thread(h),
        "kernel_tainted": _blank(h.kernel_tainted), "taint_flags": " ".join(h.kernel_taint_flags or []),
        "image_build_date": h.image_build_date, "ucode_intel": versions.get("ucode-intel", ""),
        "ucode_amd": versions.get("ucode-amd", ""), "ksm": ksm_state(h), "ksm_saved_mib": _blank(ksm_saved_mib(h)),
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


GUEST_NIC_COLUMNS = ["cluster", "namespace", "vm", "adapter", "mac", "model", "driver_name", "driver_version",
                     "keyword", "display_name", "value", "default", "min", "max"]


def guest_nic_rows(result):
    """(cluster, vm, adapter) for every guest network adapter of every VM, in report order."""
    for c in result.clusters:
        for vm in c.vms:
            for a in vm.guest_nics or []:
                yield c, vm, a


def render_csv(result) -> dict:
    """{"vms.csv", "findings.csv", "drivers.csv", "hosts.csv", "guest-nics.csv"}: str each; the first column
    is the cluster name. drivers.csv and guest-nics.csv (one row per adapter property) have the columns of
    the guest collector's CSVs, so they can be given back to --drivers-csv and --guest-nics-csv."""
    vm_rows, finding_rows, drv_rows = [], [], []
    meta = metadata_columns(result)
    for c in result.clusters:
        for vm in c.vms:
            row = vm_row(vm)
            vm_rows.append([_csv_safe(c.name)] + [_csv_safe(row[k]) for k in VM_COLUMNS]
                           + [_csv_safe(metadata_value(vm, k)) for k in meta])
        # same order as the Problems tab of the HTML report: severity, rule id, target
        targets = vms_by_target(c)
        for f in sorted(c.findings, key=lambda f: ({"critical": 0, "warning": 1, "info": 2}.get(f.severity, 9),
                                                    f.rule_id, f.target)):
            vm = targets.get(f.target)
            finding_rows.append([_csv_safe(c.name), f.rule_id, f.severity, _csv_safe(f.target), _csv_safe(f.detail),
                                 _csv_safe(vm_state(vm))] + [_csv_safe(metadata_value(vm, k)) for k in meta])
    host_rows = [[_csv_safe(c.name)] + [_csv_safe(host_row(h)[k]) for k in HOST_COLUMNS]
                 for c in result.clusters for h in c.cluster.hosts]
    for c, vm, d in driver_rows(result):
        drv_rows.append([_csv_safe(x) for x in (c.name, vm.namespace, vm.name, d.get("name", ""), d.get("version", ""),
                                                d.get("date", ""))]
                        + [format_pci_id(d.get("vendor_id")), format_pci_id(d.get("device_id")), d.get("source", ""),
                           _csv_safe(d.get("signature", ""))])
    nic_rows = []
    for c, vm, a in guest_nic_rows(result):
        head = [c.name, vm.namespace, vm.name] + [a.get(k, "") for k in ("adapter", "mac", "model", "driver_name",
                                                                         "driver_version")]
        props = a.get("properties") or {}
        if not props:  # the adapter alone, as the collector writes it (empty keyword)
            nic_rows.append([_csv_safe(x) for x in head + [""] * 6])
        for kw, p in props.items():
            cells = head + [kw, p.get("display_name", "")] + [_blank(p.get(k)) for k in ("value", "default", "min", "max")]
            nic_rows.append([_csv_safe(x) for x in cells])
    return {"vms.csv": _csv_text(["cluster"] + VM_COLUMNS + meta, vm_rows),
            "guest-nics.csv": _csv_text(GUEST_NIC_COLUMNS, nic_rows),
            "findings.csv": _csv_text(FINDING_COLUMNS + meta, finding_rows),
            "drivers.csv": _csv_text(DRIVER_COLUMNS, drv_rows),
            "hosts.csv": _csv_text(["cluster"] + HOST_COLUMNS, host_rows)}


def render_json(result) -> str:
    return json.dumps(result.to_dict())  # compact: about a third smaller (decision 55 C)
