"""Optional enrichment from the Prometheus of Rancher Monitoring."""
import json
import math
import re
import socket
import urllib.parse
import urllib.request
from typing import Callable, List, Optional

from harvester_reports.errors import make_error
from harvester_reports.rules.base import Result, Rule

QUERIES = {
    "cpu_throttle_ratio": ('sum by (namespace, pod) (rate(container_cpu_cfs_throttled_periods_total{container="compute"}[%(w)s]))'
                           ' / sum by (namespace, pod) (rate(container_cpu_cfs_periods_total{container="compute"}[%(w)s]))'),
    "vcpu_delay": "sum by (namespace, name) (rate(kubevirt_vmi_vcpu_delay_seconds_total[%(w)s]))",
    "rx_drops": "sum by (namespace, name) (increase(kubevirt_vmi_network_receive_packets_dropped_total[%(w)s]))",
}
LAUNCHER = re.compile(r"^virt-launcher-(?P<vm>.+)-[a-z0-9]{5}$")


def http_fetch(url: str, params: dict, token: Optional[str] = None, timeout: float = 60) -> dict:
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode(params))
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def _is_timeout(exc: Exception) -> bool:
    timeouts = (socket.timeout, TimeoutError)
    return isinstance(exc, timeouts) or isinstance(getattr(exc, "reason", None), timeouts)


def collect_metrics(vms, url: str, token: Optional[str], window: str,
                    fetch: Optional[Callable[[str, dict], dict]] = None, timeout: float = 60) -> List[dict]:
    """Fill vm.metrics; return structured errors (the token never appears in them)."""
    fetch = fetch or (lambda u, p: http_fetch(u, p, token, timeout))
    index = {vm.key: vm for vm in vms}
    errors = []
    for key, query in QUERIES.items():
        try:
            doc = fetch(url, {"query": query % {"w": window}})
        except Exception as exc:  # network or HTTP error: report and continue
            code = "metrics_timeout" if _is_timeout(exc) else "metrics_failed"
            errors.append(make_error(code, "prometheus %s: %s" % (key, exc)))
            continue
        for item in (doc.get("data") or {}).get("result") or []:
            m = item.get("metric") or {}
            name = m.get("name")
            if not name and m.get("pod"):
                match = LAUNCHER.match(m["pod"])
                name = match.group("vm") if match else None
            vm = index.get((m.get("namespace"), name))
            if vm is not None:
                vm.metrics[key] = float(item["value"][1])
    return errors


# node-exporter (0.8.0): interfaces of containers and overlays are left out in the query itself
NIC_FILTER = 'device!~"lo|veth.*|cali.*|tap.*|tun.*|flannel.*|vxlan.*|genev.*|cni.*|kube.*|nodelocal.*|dummy.*|lxc.*|vnet.*|docker.*|virbr.*"'
HOST_QUERIES = {
    "uname": "node_uname_info",
    "mtu": "node_network_mtu_bytes{%s}" % NIC_FILTER,
    "speed": "node_network_speed_bytes{%s}" % NIC_FILTER,
    "carrier": "node_network_carrier{%s}" % NIC_FILTER,
    "rx_errors": "rate(node_network_receive_errs_total{%s}[%%(w)s])" % NIC_FILTER,
    "tx_errors": "rate(node_network_transmit_errs_total{%s}[%%(w)s])" % NIC_FILTER,
    "rx_drops": "rate(node_network_receive_drop_total{%s}[%%(w)s])" % NIC_FILTER,
    "tx_drops": "rate(node_network_transmit_drop_total{%s}[%%(w)s])" % NIC_FILTER,
    "bond_active": "node_bonding_active",
    "bond_slaves": "node_bonding_slaves",
    "timex_sync": "node_timex_sync_status",
    # the kernel's pending clock adjustment (adjtimex offset), not the offset from the NTP server:
    # what the time daemon is still slewing in; chronyc tracking gives the server offset
    "timex_offset": "node_timex_offset_seconds",
    "governor": "count by (instance, governor) (node_cpu_scaling_governor == 1)",
    "frequency": "avg by (instance) (node_cpu_scaling_frequency_hertz)",
    "swap": "node_memory_SwapTotal_bytes",
    "mem_available": "node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes",
    "disk_read_ms": ("max by (instance) (1000 * rate(node_disk_read_time_seconds_total[%(w)s])"
                     " / rate(node_disk_reads_completed_total[%(w)s]))"),
    "disk_write_ms": ("max by (instance) (1000 * rate(node_disk_write_time_seconds_total[%(w)s])"
                      " / rate(node_disk_writes_completed_total[%(w)s]))"),
}
NIC_FIELDS = {"mtu": "mtu", "speed": "speed_mbps", "carrier": "carrier", "rx_errors": "rx_errors",
              "tx_errors": "tx_errors", "rx_drops": "rx_drops", "tx_drops": "tx_drops"}


def _finite(value) -> Optional[float]:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _instance_host(instance: str) -> str:
    """The host part of an instance label: 10.0.0.1:9100 -> 10.0.0.1, [fd00::1]:9100 -> fd00::1."""
    if instance.startswith("["):
        return instance[1:].split("]", 1)[0]
    return instance.rsplit(":", 1)[0] if instance.count(":") == 1 else instance


def collect_host_metrics(hosts, url: str, token: Optional[str], window: str,
                         fetch: Optional[Callable[[str, dict], dict]] = None, timeout: float = 60,
                         captured_at: Optional[str] = None) -> List[dict]:
    """Fill the HostRecords from node-exporter (NICs, bonds, time sync, governor, swap, latency).
    A series is matched to a node by its nodename (node_uname_info), node label or instance IP."""
    from harvester_reports.hosts import source_status
    fetch = fetch or (lambda u, p: http_fetch(u, p, token, timeout))
    errors, results = [], {}
    for key, query in HOST_QUERIES.items():
        try:
            doc = fetch(url, {"query": query % {"w": window}})
        except Exception as exc:  # network or HTTP error: report and continue
            code = "metrics_timeout" if _is_timeout(exc) else "metrics_failed"
            errors.append(make_error(code, "prometheus host %s: %s" % (key, exc)))
            continue
        results[key] = (doc.get("data") or {}).get("result") or []
    by_name = {h.name: h for h in hosts}
    by_short = {}
    for h in hosts:
        by_short.setdefault(h.name.split(".", 1)[0], []).append(h)
    by_ip = {ip: h for h in hosts for ip in h.addresses}
    instance_node = {}
    for item in results.get("uname", []):
        m = item.get("metric") or {}
        if m.get("instance") and m.get("nodename"):
            instance_node[m["instance"]] = m["nodename"]

    def host_of(m):
        for name in (m.get("node"), m.get("nodename"), instance_node.get(m.get("instance", "")),
                     m.get("kubernetes_node")):
            if not name:
                continue
            if name in by_name:
                return by_name[name]
            short = by_short.get(name.split(".", 1)[0]) or []
            if len(short) == 1:
                return short[0]
        return by_ip.get(_instance_host(m.get("instance", "")))

    at = captured_at or _now_iso()
    seen = set()
    nics, bonds = {}, {}
    for key, items in results.items():
        for item in items:
            m = item.get("metric") or {}
            h = host_of(m)
            value = _finite((item.get("value") or [None, None])[1])
            if h is None or key == "uname":
                if h is not None:
                    seen.add(h.name)
                continue
            seen.add(h.name)
            if key in NIC_FIELDS and m.get("device"):
                nic = nics.setdefault(h.name, {}).setdefault(m["device"], {"name": m["device"]})
                if key == "speed" and value is not None:
                    value = round(value * 8 / 1e6)
                elif key in ("mtu", "carrier") and value is not None:
                    value = int(value)
                nic[NIC_FIELDS[key]] = value
            elif key in ("bond_active", "bond_slaves") and m.get("master") and value is not None:
                bonds.setdefault(h.name, {}).setdefault(m["master"], {"name": m["master"]})[
                    "active" if key == "bond_active" else "slaves"] = int(value)
            elif value is None:
                continue
            elif key == "timex_sync":
                _put(h, "ntp_synchronized", value == 1, at)
            elif key == "timex_offset":
                _put(h, "ntp_offset_seconds", value, at)
            elif key == "governor" and m.get("governor"):
                if not h.governor or m["governor"] == "powersave":
                    _put(h, "governor", m["governor"], at)
            elif key == "frequency":
                _put(h, "cpu_frequency_mhz", round(value / 1e6), at)
            elif key == "swap":
                _put(h, "swap_total_gib", round(value / 1024 ** 3, 2), at)
            elif key == "mem_available":
                _put(h, "memory_available_ratio", round(value, 3), at)
            elif key in ("disk_read_ms", "disk_write_ms"):
                h.disk_latency_ms[key[5:-3]] = round(value, 2)
                h.data_sources["disk_latency_ms"] = ["prometheus", at]
    for name, devices in nics.items():
        _put(by_name[name], "nics", [devices[d] for d in sorted(devices)], at)
    for name, masters in bonds.items():
        _put(by_name[name], "bonds", [masters[b] for b in sorted(masters)], at)
    window_note = "window %s" % window
    for h in hosts:
        if h.name in seen:
            h.sources["prometheus"] = source_status("ok", "node-exporter, " + window_note, at)
        elif errors and not results:
            h.sources["prometheus"] = source_status("missing", "every Prometheus query failed")
        else:
            h.sources["prometheus"] = source_status("missing", "no node-exporter series for this node")
    return errors


def _put(h, name, value, at):
    setattr(h, name, value)
    h.data_sources[name] = ["prometheus", at]


def _now_iso() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metric_value(vm, key) -> Optional[float]:
    """The measured value of a VM metric (collect_metrics), None when absent or not a finite number."""
    value = vm.metrics.get(key)
    if value is None or math.isnan(value) or math.isinf(value):
        return None
    return value


def _metric_rule(key, threshold_key, fmt):
    def check(vm, cfg):
        value = metric_value(vm, key)
        if value is None:
            return Result("na", "no metric")
        threshold = cfg.get(threshold_key)
        if threshold is not None and value > threshold:
            return Result("finding", fmt % value)
        return Result("pass", fmt % value)
    return check


METRIC_RULES = [
    Rule("MET-CPU-THROTTLE", "Compute container CPU throttling (measured)", "warning", "running VMs",
         "Throttling of the compute container slows the guest and QEMU's own threads.",
         "Add vCPU headroom or review CPU limits and overcommit.",
         False, [], check=_metric_rule("cpu_throttle_ratio", "metrics_throttle_warn", "throttled %.1f%% of periods")),
    Rule("MET-VCPU-DELAY", "vCPU waiting for host CPU (measured)", "warning", "running VMs",
         "vCPU delay is time the guest wanted to run but the host did not schedule it.",
         "Rebalance VMs across hosts or reduce CPU overcommit on the host.",
         False, [], check=_metric_rule("vcpu_delay", "metrics_vcpu_delay_warn", "%.3f s of delay per second")),
    Rule("MET-RX-DROPS", "Packets dropped towards the guest (measured)", "info", "running VMs",
         "Drops on the host side mean the guest receive queue was full.",
         "Enable multiqueue, check the guest driver and its receive buffers; for Windows guests see "
         "WIN-NIC-RX-BUFFERS.",
         False, [], check=_metric_rule("rx_drops", "metrics_rx_drops_warn", "%.0f packets dropped in the window")),
]

METRICS_BY_ID = {r.id: r for r in METRIC_RULES}
