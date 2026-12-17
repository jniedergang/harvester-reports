"""Read a live cluster through kubectl, read-only."""
import datetime
import json
import os
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, List, Optional

from harvester_reports.drivers import parse_guest_devices
from harvester_reports.errors import ConfigError, SourceError, make_error
from harvester_reports.snapshot import (SLIM_KINDS, Snapshot, attach_owner_states, is_system_namespace,
                                       launcher_owner_states, slim_event, slim_items, slim_launcher_pod, slim_pdb)

# kind -> kubectl resource name
RESOURCES = {
    "VirtualMachine": "virtualmachines.kubevirt.io",
    "VirtualMachineInstance": "virtualmachineinstances.kubevirt.io",
    "KubeVirt": "kubevirts.kubevirt.io",
    "Node": "nodes",
    "NetworkAttachmentDefinition": "network-attachment-definitions.k8s.cni.cncf.io",
    "Setting": "settings.harvesterhci.io",
    # 0.4.0
    "VirtualMachineInstanceMigration": "virtualmachineinstancemigrations.kubevirt.io",
    "PersistentVolumeClaim": "persistentvolumeclaims",
    "StorageClass": "storageclasses.storage.k8s.io",
    "VirtualMachineBackup": "virtualmachinebackups.harvesterhci.io",
    "LonghornVolume": "volumes.longhorn.io",
    "LonghornSetting": "settings.longhorn.io",
    "VlanConfig": "vlanconfigs.network.harvesterhci.io",
    "ClusterNetwork": "clusternetworks.network.harvesterhci.io",
    "LauncherPod": "pods",
    # 0.8.0: host analysis
    "LonghornNode": "nodes.longhorn.io",
    "VlanStatus": "vlanstatuses.network.harvesterhci.io",
    # 0.9.0: Warning events (only these are listed) and PodDisruptionBudgets
    "Event": "events",
    "PodDisruptionBudget": "poddisruptionbudgets.policy",
    # 0.12.0: KSM per node
    "Ksmtuned": "ksmtuneds.node.harvesterhci.io",
    # 0.13.0: upgrade, Rancher, Longhorn and Harvester objects for the upgrade and integrity rules;
    # every one is optional and trimmed at read time (snapshot.SLIMMERS)
    "HarvesterUpgrade": "upgrades.harvesterhci.io",
    "UpgradePlan": "plans.upgrade.cattle.io",
    "CapiMachine": "machines.cluster.x-k8s.io",
    "CapiCluster": "clusters.cluster.x-k8s.io",
    "FleetCluster": "clusters.fleet.cattle.io",
    "FleetBundle": "bundles.fleet.cattle.io",
    "CustomResourceDefinition": "customresourcedefinitions.apiextensions.k8s.io",
    "LonghornEngine": "engines.longhorn.io",
    "LonghornReplica": "replicas.longhorn.io",
    "LonghornVolumeAttachment": "volumeattachments.longhorn.io",
    "LonghornBackingImage": "backingimages.longhorn.io",
    "LonghornInstanceManager": "instancemanagers.longhorn.io",
    "LonghornOrphan": "orphans.longhorn.io",
    "LonghornBackupTarget": "backuptargets.longhorn.io",
    "NetworkFilesystem": "networkfilesystems.harvesterhci.io",
    "Addon": "addons.harvesterhci.io",
    "PciDeviceClaim": "pcideviceclaims.devices.harvesterhci.io",
    "BlockDevice": "blockdevices.harvesterhci.io",
    "ResourceQuota": "resourcequotas",
    "HelmChart": "helmcharts.helm.cattle.io",
    "IngressClass": "ingressclasses.networking.k8s.io",
    "SystemPod": "pods",
    # 0.14.0: KubeVirt hotplug attachment pods (label selector below)
    "HotplugPod": "pods",
    # 0.15.0: the Jobs of harvester-system (upgrade pre-drain and post-drain Jobs)
    "SystemJob": "jobs.batch",
}
# kind -> field selector: only Warning events are listed
FIELD_SELECTORS = {"Event": "type=Warning"}
# kind -> label selector: only virt-launcher pods are listed, and only their scheduling fields kept
# 0.13.0: system pods are every pod but the virt-launcher ones, kept for the system namespaces only
SELECTORS = {"LauncherPod": "kubevirt.io=virt-launcher", "SystemPod": "kubevirt.io!=virt-launcher",
             "HotplugPod": "kubevirt.io=hotplug-disk"}
# kind -> the one namespace listed (instead of all namespaces)
NAMESPACED = {"HelmChart": "kube-system", "SystemJob": "harvester-system"}
# kinds whose API may not exist on a cluster (Longhorn not installed, older Harvester): absence is not an error
OPTIONAL = ("LonghornVolume", "LonghornSetting", "LonghornNode", "VlanStatus", "Ksmtuned") + tuple(SLIM_KINDS)
# 0.14.0 (nit N1): resources listed besides the kinds: the namespace names, so that the system pods are
# listed per system namespace (with an older role, Forbidden: one list over all namespaces, as before)
EXTRA_LISTS = ("namespaces",)
# 0.14.0 (nit N1): the CRDs are read through kubectl's jsonpath, name and the two ownership keys only (the
# schemas weigh megabytes); one CRD per line, tab-separated
CRD_JSONPATH = ("jsonpath={range .items[*]}{.metadata.name}{\"\\t\"}"
                "{.metadata.labels.app\\.kubernetes\\.io/managed-by}{\"\\t\"}"
                "{.metadata.annotations.meta\\.helm\\.sh/release-name}{\"\\n\"}{end}")
NO_RESOURCE = "the server doesn't have a resource type"
GUEST_PATH = "/apis/subresources.kubevirt.io/v1/namespaces/%s/virtualmachineinstances/%s/%s"
KUBECTL_NOT_FOUND = "kubectl not found in PATH: install kubectl or use --bundle"
REDACTED = "[line redacted]"
# Guest driver collection (opt-in): the only command ever executed, in the compute container of a
# virt-launcher pod, is a read-only libvirt query to the guest agent; nothing runs in the guest.
GUEST_GET_DEVICES = '{"execute":"guest-get-devices"}'
EXEC_WORKERS = 8
# Libvirt's own timeout on the guest-get-devices call: a guest agent that never answers must not
# be able to hold the virsh process (and libvirt's agent lock on the domain) open forever.
AGENT_TIMEOUT_SECONDS = 10
# The exec subprocess timeout (kubectl exec itself, covering connection setup and streaming on top
# of the agent call above) defaults shorter than the read (`get`) timeout: a hung guest agent must
# not be able to block an exec call as long as a normal list/get call is allowed to take.
GUEST_EXEC_TIMEOUT_SECONDS = 30
_EXEC_PREFIX_LEN = 8  # exec -n <ns> <pod> -c compute -- virsh
_AGENT_ARGS_LEN = 13  # ... virsh qemu-agent-command --timeout <n> <domain> <json>
# A libvirt domain name used as a command argument: refuse anything that does not look like one.
_DOMAIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
REASON_FORBIDDEN = "exec forbidden (pods/exec not granted)"
_SENSITIVE = ("token", "authorization", "password", "bearer", "secret")


class KubectlError(Exception):
    """One kubectl call failed; recorded as a partial error, the audit goes on."""

    def __init__(self, message: str, code: str = "read_failed"):
        super().__init__(message)
        self.code = code


def redact(text: str) -> str:
    """Drop every stderr line that may carry a credential."""
    return "\n".join(REDACTED if any(s in line.lower() for s in _SENSITIVE) else line
                     for line in text.splitlines())


def check_exec_args(args: List[str]) -> None:
    """Allow exactly two commands in the compute container: `virsh list --name` and
    `virsh qemu-agent-command --timeout <AGENT_TIMEOUT_SECONDS> <domain>
    {"execute":"guest-get-devices"}`."""
    ok = (len(args) >= _EXEC_PREFIX_LEN and args[0] == "exec" and args[1] == "-n" and args[4:8] == ["-c", "compute", "--", "virsh"]
          and (args[8:] == ["list", "--name"]
               or (len(args) == _AGENT_ARGS_LEN
                   and args[8:11] == ["qemu-agent-command", "--timeout", str(AGENT_TIMEOUT_SECONDS)]
                   and args[12] == GUEST_GET_DEVICES)))
    if not ok:
        raise KubectlError("refusing exec other than the guest-get-devices agent query")


def make_runner(kubeconfig: str, context: Optional[str], cache_dir: str,
                timeout: float = 60, verbs=("get",)) -> Callable[[List[str]], str]:
    """kubectl with an explicit kubeconfig, a private cache and a minimal environment
    (no KUBECONFIG, no ~/.kube: HOME points at the private cache directory). verbs is ("get",)
    for reading; the driver collection uses a separate runner with ("exec",), restricted by
    check_exec_args."""
    base = ["kubectl", "--kubeconfig", kubeconfig]
    if context:
        base += ["--context", context]
    base += ["--cache-dir", cache_dir]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": cache_dir}

    def run(args: List[str]) -> str:
        if args[0] not in verbs:
            raise KubectlError("refusing verb: %s" % args[0])
        if args[0] == "exec":
            check_exec_args(args)
        try:
            proc = subprocess.run(base + args, capture_output=True, text=True, timeout=timeout, env=env)
        except FileNotFoundError:
            raise SourceError(KUBECTL_NOT_FOUND, code="kubectl_missing")
        except subprocess.TimeoutExpired:
            raise KubectlError("kubectl timed out after %ss" % timeout, code="read_timeout")
        if proc.returncode != 0:
            raise KubectlError(redact(proc.stderr.strip()) or "kubectl exit %d" % proc.returncode)
        return proc.stdout

    return run


def _agent_connected(vmi: dict) -> bool:
    for cond in (vmi.get("status") or {}).get("conditions") or []:
        if cond.get("type") == "AgentConnected" and cond.get("status") == "True":
            return True
    return False


def _get_json(runner, args):
    try:
        return json.loads(runner(args))
    except ValueError:
        raise KubectlError("kubectl returned invalid JSON")


def _crd_items(text: str) -> List[dict]:
    """The CRDs of the CRD_JSONPATH output as slim objects (an empty field is an absent key)."""
    items = []
    for line in str(text).splitlines():
        name, _, rest = line.partition("\t")
        managed, _, release = rest.partition("\t")
        if not name.strip():
            continue
        items.append({"metadata": {"name": name.strip(),
                                   "labels": {"app.kubernetes.io/managed-by": managed.strip()} if managed.strip() else {},
                                   "annotations": {"meta.helm.sh/release-name": release.strip()} if release.strip()
                                   else {}}})
    return slim_items("CustomResourceDefinition", items)


def _system_pod_items(runner) -> List[dict]:
    """The pods of the system namespaces (not virt-launcher), listed namespace by namespace from the
    namespace names; one list over all namespaces when the namespaces cannot be listed (an older role).
    KubectlError when a list fails."""
    selector = ["-l", SELECTORS["SystemPod"]]
    try:
        names = [str((n.get("metadata") or {}).get("name") or "")
                 for n in _get_json(runner, ["get", "namespaces", "-o", "json"]).get("items") or []]
    except KubectlError:
        return _get_json(runner, ["get", "pods"] + selector + ["-A", "-o", "json"]).get("items") or []
    items = []
    for ns in sorted(n for n in names if is_system_namespace(n)):
        items += [p for p in _get_json(runner, ["get", "pods", "-n", ns] + selector + ["-o", "json"]).get("items") or []
                  if (p.get("metadata") or {}).get("namespace") == ns]
    return items


def _read(runner: Callable[[List[str]], str], guest: bool) -> Snapshot:
    snap = Snapshot(source="live",
                    collected_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    owner_states = {}
    for kind, resource in RESOURCES.items():
        if kind in ("SystemPod", "CustomResourceDefinition"):
            try:
                items = _system_pod_items(runner) if kind == "SystemPod" else \
                    _crd_items(runner(["get", resource, "-o", CRD_JSONPATH]))
            except KubectlError as exc:
                if NO_RESOURCE not in str(exc):
                    snap.errors.append(make_error(exc.code, "%s: %s" % (kind, exc), kind=kind))
                continue
            snap.add(kind, slim_items(kind, items) if kind == "SystemPod" else items)
            continue
        args = ["get", resource, "-A", "-o", "json"]
        if kind in NAMESPACED:
            args[2:3] = ["-n", NAMESPACED[kind]]
        if kind in SELECTORS:
            args[2:2] = ["-l", SELECTORS[kind]]
        if kind in FIELD_SELECTORS:
            args[2:2] = ["--field-selector", FIELD_SELECTORS[kind]]
        try:
            items = _get_json(runner, args).get("items") or []
        except KubectlError as exc:
            if kind in OPTIONAL and NO_RESOURCE in str(exc):
                continue
            snap.errors.append(make_error(exc.code, "%s: %s" % (kind, exc), kind=kind))
            continue
        if kind == "LauncherPod":
            owner_states = launcher_owner_states(items)  # read before HotplugPod (RESOURCES order)
            items = [slim_launcher_pod(p) for p in items if (p.get("status") or {}).get("phase") == "Running"]
        elif kind == "HotplugPod":
            items = attach_owner_states(slim_items(kind, items), owner_states)
        elif kind == "Event":
            items = [slim_event(e) for e in items if e.get("type") == "Warning"]
        elif kind == "PodDisruptionBudget":
            items = [slim_pdb(p) for p in items]
        elif kind in SLIM_KINDS:
            items = slim_items(kind, items)
        snap.add(kind, items)
    if not snap.objects:
        first = snap.errors[0]
        raise SourceError(first["message"], code=first["code"])
    if not guest:
        return snap
    for vmi in snap.objects.get("VirtualMachineInstance", []):
        if not _agent_connected(vmi):
            continue
        ns, name = vmi["metadata"]["namespace"], vmi["metadata"]["name"]
        entry = {}
        for sub, key in (("guestosinfo", "osinfo"),):
            try:
                entry[key] = _get_json(runner, ["get", "--raw", GUEST_PATH % (ns, name, sub)])
            except KubectlError as exc:
                code = "read_timeout" if exc.code == "read_timeout" else "guest_info_failed"
                snap.errors.append(make_error(code, "guest %s/%s %s: %s" % (ns, name, sub, exc),
                                              kind="VirtualMachineInstance", target="%s/%s" % (ns, name)))
        snap.guest[(ns, name)] = entry
    return snap


def _short(message: str) -> str:
    lines = [line.strip() for line in str(message).splitlines() if line.strip()]
    return (lines[-1] if lines else "no message")[:200]


def _launcher_pod(vmi: dict, pods: List[dict]) -> Optional[str]:
    """The running virt-launcher pod of a VMI (by VMI uid, else VM name label); during a migration
    the pod on the VMI's current node."""
    meta = vmi.get("metadata") or {}
    uid, ns, name = meta.get("uid"), meta.get("namespace", ""), meta.get("name", "")

    def labels(p):
        return (p.get("metadata") or {}).get("labels") or {}

    same_ns = [p for p in pods if (p.get("metadata") or {}).get("namespace") == ns]
    candidates = [p for p in same_ns if uid and labels(p).get("kubevirt.io/created-by") == uid] \
        or [p for p in same_ns if labels(p).get("vm.kubevirt.io/name") == name]
    node = (vmi.get("status") or {}).get("nodeName")
    pod = next((p for p in candidates if (p.get("spec") or {}).get("nodeName") == node), None)
    pod = pod or (candidates[0] if len(candidates) == 1 else None)
    return pod["metadata"]["name"] if pod else None


def _query_devices(exec_runner, ns: str, pod: str, vm: str):
    """("ok", drivers) or ("forbidden" | "failed" | "timeout" | "invalid", message)."""
    base = ["exec", "-n", ns, pod, "-c", "compute", "--", "virsh"]

    def agent(domain):
        return exec_runner(base + ["qemu-agent-command", "--timeout", str(AGENT_TIMEOUT_SECONDS), domain,
                                   GUEST_GET_DEVICES])

    try:
        try:
            out = agent("%s_%s" % (ns, vm))
        except KubectlError as exc:
            low = str(exc).lower()
            if "forbidden" in low or exc.code == "read_timeout" or not ("failed to get domain" in low or "domain not found" in low):
                raise
            # not the KubeVirt <namespace>_<vm> name: the launcher runs a single domain
            domains = [d.strip() for d in exec_runner(base + ["list", "--name"]).splitlines() if d.strip()]
            if len(domains) != 1:
                raise KubectlError("%s; %d libvirt domains in the pod" % (_short(str(exc)), len(domains)))
            domain = domains[0]
            if not _DOMAIN_NAME_RE.match(domain):
                raise KubectlError("%s; unexpected libvirt domain name %r" % (_short(str(exc)), domain))
            out = agent(domain)
    except KubectlError as exc:
        if "forbidden" in str(exc).lower():
            return ("forbidden", _short(str(exc)))
        return ("timeout" if exc.code == "read_timeout" else "failed", _short(str(exc)))
    try:
        return ("ok", parse_guest_devices(out))
    except ValueError:
        return ("invalid", "invalid guest agent reply")


_OUTCOMES = {"failed": ("guest_drivers_failed", "guest agent command failed"),
             "timeout": ("read_timeout", "guest agent command timed out"),
             "invalid": ("guest_drivers_failed", "invalid guest agent reply")}


def collect_guest_drivers(snap: Snapshot, exec_runner: Callable[[List[str]], str], workers: int = EXEC_WORKERS,
                          progress: Optional[Callable[[int, int], None]] = None) -> None:
    """Ask the guest agent of each running Windows VM for its PCI device drivers (guest-get-devices),
    through `kubectl exec` in the compute container of its virt-launcher pod. Never fatal: a failure
    is a partial error and a reason for that VM; a Forbidden on the first call of a namespace stops
    only that namespace (another namespace, for instance with its own RoleBinding, is still tried).
    progress(done, total) is called each time VMs are done (a forbidden namespace counts all its VMs)."""
    snap.drivers_collection = True
    pods = snap.objects.get("LauncherPod", [])
    targets = []
    for vmi in snap.objects.get("VirtualMachineInstance", []):
        meta = vmi.get("metadata") or {}
        key = (meta.get("namespace", ""), meta.get("name", ""))
        status = vmi.get("status") or {}
        os_id = (((snap.guest.get(key) or {}).get("osinfo") or {}).get("os") or {}).get("id") \
            or (status.get("guestOSInfo") or {}).get("id")
        pod = _launcher_pod(vmi, pods) if status.get("phase") == "Running" else None
        if status.get("phase") != "Running":
            snap.drivers_reason[key] = "VM not running"
        elif not _agent_connected(vmi):
            snap.drivers_reason[key] = "guest agent not connected"
        elif os_id and os_id != "mswindows":
            snap.drivers_reason[key] = "not a Windows guest (guest-get-devices is Windows only)"
        elif pod is None:
            snap.drivers_reason[key] = ("virt-launcher pod not found" if "LauncherPod" in snap.collected
                                        else "virt-launcher pods not read")
        else:
            targets.append((key, pod))
    if not targets:
        return

    def run(target):
        (ns, vm), pod = target
        return _query_devices(exec_runner, ns, pod, vm)

    by_ns = {}
    for target in targets:
        by_ns.setdefault(target[0][0], []).append(target)

    done = [0]

    def tick(n=1):
        done[0] += n
        if progress:
            progress(done[0], len(targets))

    outcomes = {}
    order, remaining = [], []
    for ns, ns_targets in by_ns.items():
        first_target = ns_targets[0]
        first = run(first_target)
        if first[0] == "forbidden":
            (_, vm), _ = first_target
            snap.errors.append(make_error(
                "exec_forbidden", "guest drivers: %s (no further attempt in namespace %s)" % (first[1], ns),
                kind="VirtualMachineInstance", target="%s/%s" % (ns, vm)))
            for key, _ in ns_targets:
                snap.drivers_reason[key] = REASON_FORBIDDEN
            tick(len(ns_targets))
            continue
        outcomes[first_target[0]] = first
        order.append(first_target[0])
        tick()
        remaining.extend(ns_targets[1:])

    if remaining:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futures = {pool.submit(run, target): target[0] for target in remaining}
            for future in as_completed(futures):
                outcomes[futures[future]] = future.result()
                tick()
        order.extend(key for key, _ in remaining)

    for key in order:
        outcome = outcomes[key]
        if outcome[0] == "ok":
            snap.drivers[key] = outcome[1]
            continue
        code, reason = _OUTCOMES.get(outcome[0], ("exec_forbidden", REASON_FORBIDDEN))
        snap.errors.append(make_error(code, "guest drivers %s/%s: %s" % (key[0], key[1], outcome[1]),
                                      kind="VirtualMachineInstance", target="%s/%s" % key))
        snap.drivers_reason[key] = reason


def load_live(kubeconfig: Optional[str] = None, context: Optional[str] = None, guest: bool = True,
              runner: Optional[Callable[[List[str]], str]] = None, timeout: float = 60,
              collect_drivers: bool = False, exec_runner: Optional[Callable[[List[str]], str]] = None,
              workers: int = EXEC_WORKERS, progress: Optional[Callable[[int, int], None]] = None) -> Snapshot:
    if runner is not None:
        snap = _read(runner, guest)
        if collect_drivers:
            collect_guest_drivers(snap, exec_runner or runner, workers, progress)
        return snap
    if not kubeconfig:
        raise ConfigError("a kubeconfig path is required for a live audit")
    with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
        snap = _read(make_runner(kubeconfig, context, cache_dir, timeout), guest)
        if collect_drivers:
            exec_timeout = min(timeout, GUEST_EXEC_TIMEOUT_SECONDS)
            collect_guest_drivers(snap, make_runner(kubeconfig, context, cache_dir, exec_timeout, verbs=("exec",)),
                                  workers, progress)
        return snap
