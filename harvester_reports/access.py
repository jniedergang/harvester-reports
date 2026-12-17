"""Set up, check and remove the audit account (`harvester-reports access create | check | remove`).

This is the only part of the tool that writes to a cluster, and only with an administrator
kubeconfig given explicitly and after the plan was confirmed. `audit` and `merge` never import it.

The RBAC objects are the ones of examples/rbac-readonly.yaml and examples/rbac-guest-drivers.yaml
(a test keeps them identical). They are built as Python dicts and sent to `kubectl apply -f -` as
JSON, so PyYAML is not needed. The token created for the account never appears in a command line,
in the output or in an error message: it is read from `kubectl create token`'s standard output and
written into the kubeconfig by Python.
"""
import base64
import binascii
import datetime
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from harvester_reports.errors import ConfigError, SourceError
from harvester_reports.sources.live import EXTRA_LISTS, RESOURCES, KubectlError, redact

SA_NAME = "harvester-reports"
READONLY_ROLE = "harvester-reports-readonly"
GUEST_ROLE = "harvester-reports-guest-drivers"
RBAC_API = "rbac.authorization.k8s.io"
RBAC_V1 = RBAC_API + "/v1"
RANCHER_PROXY = "/k8s/clusters/"
DURATION_RE = re.compile(r"^(?=\d)(\d+h)?(\d+m)?(\d+s)?$")
GUEST_OS_INFO = ("get", "virtualmachineinstances.subresources.kubevirt.io", "guestosinfo")
# kubectl verbs the administrator runner accepts, and the objects it may create or delete
ADMIN_VERBS = ("config", "get", "apply", "create", "delete", "auth")
DELETABLE = {"rolebinding": GUEST_ROLE, "clusterrolebinding": READONLY_ROLE, "serviceaccount": SA_NAME}
DELETABLE_ROLES = (READONLY_ROLE, GUEST_ROLE)
# "create" is only ever used for a SelfSubjectAccessReview (SSAR_ARGS): never an object that persists
CHECK_VERBS = ("config", "get", "auth", "create")
SSAR_ARGS = ["create", "--validate=false", "-f", "-", "-o", "json"]
KUBECTL_MISSING = "kubectl not found in PATH: install kubectl"
VM_NAMESPACES_JSONPATH = "{range .items[*]}{.metadata.namespace}{\"\\n\"}{end}"
EXEC_BINDING_NAMESPACES = ["get", "rolebindings.rbac.authorization.k8s.io", "-A", "--field-selector",
                           "metadata.name=" + GUEST_ROLE, "-o", "jsonpath=" + VM_NAMESPACES_JSONPATH]

# runner(args, stdin) -> (returncode, stdout, stderr); kubectl with the kubeconfig already set
Runner = Callable[..., Tuple[int, str, str]]


# --- Manifests (identical to the files in examples/) -------------------------------------------

def readonly_manifests(namespace: str = "default") -> List[dict]:
    """ServiceAccount, read-only ClusterRole and its ClusterRoleBinding (examples/rbac-readonly.yaml)."""
    def rule(groups, resources, verbs=("get", "list")):
        return {"apiGroups": list(groups), "resources": list(resources), "verbs": list(verbs)}

    return [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": SA_NAME, "namespace": namespace}},
        {"apiVersion": RBAC_V1, "kind": "ClusterRole", "metadata": {"name": READONLY_ROLE}, "rules": [
            rule(["kubevirt.io"], ["virtualmachines", "virtualmachineinstances", "virtualmachineinstancemigrations",
                                   "kubevirts"]),
            rule(["subresources.kubevirt.io"], ["virtualmachineinstances/guestosinfo"], ["get"]),
            rule([""], ["nodes", "persistentvolumeclaims", "pods", "events"]),
            rule(["policy"], ["poddisruptionbudgets"]),
            rule(["storage.k8s.io"], ["storageclasses"]),
            rule(["k8s.cni.cncf.io"], ["network-attachment-definitions"]),
            rule(["harvesterhci.io"], ["settings", "virtualmachinebackups"]),
            rule(["network.harvesterhci.io"], ["vlanconfigs", "clusternetworks", "vlanstatuses"]),
            rule(["longhorn.io"], ["volumes", "settings", "nodes"]),
            rule(["node.harvesterhci.io"], ["ksmtuneds"]),
            # 0.13.0
            rule([""], ["resourcequotas"]),
            rule(["harvesterhci.io"], ["upgrades", "networkfilesystems", "addons", "blockdevices"]),
            rule(["upgrade.cattle.io"], ["plans"]),
            rule(["cluster.x-k8s.io"], ["machines", "clusters"]),
            rule(["fleet.cattle.io"], ["clusters", "bundles"]),
            rule(["apiextensions.k8s.io"], ["customresourcedefinitions"]),
            rule(["longhorn.io"], ["engines", "replicas", "volumeattachments", "backingimages", "instancemanagers",
                                   "orphans", "backuptargets"]),
            rule(["devices.harvesterhci.io"], ["pcideviceclaims"]),
            rule(["helm.cattle.io"], ["helmcharts"]),
            rule(["networking.k8s.io"], ["ingressclasses"]),
            # 0.14.0: namespace names, to list the system pods namespace by namespace
            rule([""], ["namespaces"]),
            # 0.15.0: the Jobs of harvester-system (upgrade pre-drain Jobs)
            rule(["batch"], ["jobs"]),
        ]},
        {"apiVersion": RBAC_V1, "kind": "ClusterRoleBinding", "metadata": {"name": READONLY_ROLE},
         "roleRef": {"apiGroup": RBAC_API, "kind": "ClusterRole", "name": READONLY_ROLE},
         "subjects": [{"kind": "ServiceAccount", "name": SA_NAME, "namespace": namespace}]},
    ]


def guest_drivers_role() -> dict:
    """The exec ClusterRole of examples/rbac-guest-drivers.yaml."""
    return {"apiVersion": RBAC_V1, "kind": "ClusterRole", "metadata": {"name": GUEST_ROLE},
            "rules": [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create", "get"]}]}


def exec_rolebinding(vm_namespace: str, namespace: str = "default") -> dict:
    """The RoleBinding of examples/rbac-guest-drivers.yaml, in one VM namespace."""
    return {"apiVersion": RBAC_V1, "kind": "RoleBinding", "metadata": {"name": GUEST_ROLE, "namespace": vm_namespace},
            "roleRef": {"apiGroup": RBAC_API, "kind": "ClusterRole", "name": GUEST_ROLE},
            "subjects": [{"kind": "ServiceAccount", "name": SA_NAME, "namespace": namespace}]}


# --- Results -----------------------------------------------------------------------------------

@dataclass
class AccessPlan:
    server: str  # API server written in the audit kubeconfig
    namespace: str  # namespace of the ServiceAccount
    actions: List[dict] = field(default_factory=list)  # {"action", "kind", "namespace", "name"}
    vm_namespaces: List[str] = field(default_factory=list)  # namespaces that get an exec RoleBinding
    stale_namespaces: List[str] = field(default_factory=list)  # existing exec RoleBindings to delete
    warnings: List[str] = field(default_factory=list)


@dataclass
class AccessCheck:
    items: List[dict] = field(default_factory=list)  # {"verb", "resource", "subresource", "namespace", "expected", "answer", "ok"}
    user: Optional[str] = None  # from `kubectl auth whoami`, when the server supports it
    expires_at: Optional[str] = None  # token expiry (JWT exp), ISO UTC
    errors: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.items) and all(i["ok"] for i in self.items) and not self.errors


@dataclass
class AccessResult:
    plan: AccessPlan
    done: bool = False  # False: the confirmation was refused, nothing was changed
    applied: List[dict] = field(default_factory=list)  # {"kind", "namespace", "name", "status"}
    kubeconfig: Optional[str] = None
    expires_at: Optional[str] = None
    check: Optional[AccessCheck] = None


# --- kubectl -----------------------------------------------------------------------------------

def check_admin_args(args: List[str]) -> None:
    """The administrator runner creates only a token for the audit ServiceAccount and deletes only
    the objects this module creates; anything else is refused before kubectl runs."""
    verb = args[0] if args else ""
    if verb not in ADMIN_VERBS:
        raise KubectlError("refusing verb: %s" % verb)
    if verb == "create" and not (len(args) == 7 and args[1:3] == ["token", SA_NAME] and args[3] == "-n"
                                 and args[5] == "--duration"):
        raise KubectlError("refusing create other than a token for %s" % SA_NAME)
    if verb == "delete":
        kind, name = (args[1:3] + ["", ""])[:2]
        allowed = name in DELETABLE_ROLES if kind == "clusterrole" else DELETABLE.get(kind) == name
        if not allowed:
            raise KubectlError("refusing to delete %s %s" % (kind, name))
    if verb == "auth" and args[1:2] not in (["can-i"], ["whoami"]):
        raise KubectlError("refusing auth %s" % " ".join(args[1:2]))


def make_kubectl(kubeconfig: str, context: Optional[str], cache_dir: str, timeout: float = 60,
                 verbs=CHECK_VERBS) -> Runner:
    """kubectl with an explicit kubeconfig, a private cache and a minimal environment, like the live
    source (no KUBECONFIG, no ~/.kube). verbs is CHECK_VERBS for `access check`; ADMIN_VERBS for the
    administrator kubeconfig, restricted further by check_admin_args."""
    base = ["kubectl", "--kubeconfig", kubeconfig]
    if context:
        base += ["--context", context]
    base += ["--cache-dir", cache_dir]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": cache_dir}

    def run(args: List[str], stdin: Optional[str] = None) -> Tuple[int, str, str]:
        if not args or args[0] not in verbs:
            raise KubectlError("refusing verb: %s" % (args[0] if args else ""))
        if verbs is ADMIN_VERBS:
            check_admin_args(args)
        try:
            proc = subprocess.run(base + args, input=stdin, capture_output=True, text=True, timeout=timeout,
                                  env=env)
        except FileNotFoundError:
            raise SourceError(KUBECTL_MISSING, code="kubectl_missing")
        except subprocess.TimeoutExpired:
            raise KubectlError("kubectl timed out after %ss" % timeout, code="read_timeout")
        return proc.returncode, proc.stdout, proc.stderr

    return run


def _ok(runner: Runner, args: List[str], stdin: Optional[str] = None) -> str:
    rc, out, err = runner(args, stdin)
    if rc != 0:
        message = redact(err.strip()) or "kubectl exit %d" % rc
        raise KubectlError("kubectl %s: %s" % (" ".join(args[:2]), message))
    return out


def _source_error(exc: KubectlError) -> SourceError:
    return SourceError(str(exc), code=exc.code)


# --- Helpers -----------------------------------------------------------------------------------

def is_rancher_proxy(server: str) -> bool:
    return RANCHER_PROXY in (server or "")


def token_expiry(token: str) -> Optional[str]:
    """The exp claim of a JWT as ISO UTC, without checking the signature; None if not decodable."""
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        exp = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")).get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return None
        return datetime.datetime.fromtimestamp(int(exp), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, UnicodeError, binascii.Error, AttributeError, OverflowError, OSError):
        return None


def _vm_namespaces(runner: Runner) -> List[str]:
    out = _ok(runner, ["get", "virtualmachines.kubevirt.io", "-A", "-o", "jsonpath=" + VM_NAMESPACES_JSONPATH])
    return sorted({line.strip() for line in out.splitlines() if line.strip()})


def _existing_exec_namespaces(runner: Runner) -> List[str]:
    """Namespaces that currently have a harvester-reports-guest-drivers RoleBinding, whether or not
    this run asks for --guest-drivers: used to plan the removal of stale ones."""
    out = _ok(runner, EXEC_BINDING_NAMESPACES)
    return sorted({line.strip() for line in out.splitlines() if line.strip()})


def _exists(runner: Runner, kind: str, name: str, namespace: Optional[str] = None) -> bool:
    args = ["get", kind, name, "-o", "name", "--ignore-not-found"]
    if namespace:
        args[3:3] = ["-n", namespace]
    return bool(_ok(runner, args).strip())


def _admin_cluster(runner: Runner) -> dict:
    """The cluster entry of the administrator kubeconfig's current (or given) context; the users
    part, which holds the administrator credentials, is dropped right away."""
    try:
        doc = json.loads(_ok(runner, ["config", "view", "--raw", "--minify", "--flatten", "-o", "json"]))
    except ValueError:
        raise SourceError("kubectl config view returned invalid JSON")
    clusters = doc.get("clusters") or []
    if not clusters:
        raise ConfigError("the administrator kubeconfig has no cluster for this context")
    return dict(clusters[0].get("cluster") or {})


def _validate(duration: str, namespace: str) -> None:
    if not DURATION_RE.match(duration or ""):
        raise ConfigError("invalid duration %r: use hours, minutes or seconds, e.g. 24h or 90m" % duration)
    if not re.match(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", namespace or ""):
        raise ConfigError("invalid namespace %r" % namespace)


def kubeconfig_text(server: str, token: str, ca_data: Optional[str] = None) -> str:
    """A kubeconfig with one cluster, one user (the token) and one context `audit`. JSON strings are
    valid YAML scalars, so values are quoted with json.dumps."""
    q = json.dumps
    lines = ["apiVersion: v1", "kind: Config", "clusters:", "- name: cluster", "  cluster:",
             "    server: %s" % q(server)]
    if ca_data:
        lines.append("    certificate-authority-data: %s" % q(ca_data))
    lines += ["users:", "- name: %s" % SA_NAME, "  user:", "    token: %s" % q(token), "contexts:", "- name: audit",
              "  context:", "    cluster: cluster", "    user: %s" % SA_NAME, "current-context: audit", ""]
    return "\n".join(lines)


def write_private(path: str, text: str) -> None:
    """Write atomically with mode 0600: a temporary file in the same directory (mkstemp creates it
    0600), flushed to disk, then renamed over the target."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".harvester-reports-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# --- create ------------------------------------------------------------------------------------

def _desired(namespace: str, vm_namespaces: List[str], guest_drivers: bool) -> List[dict]:
    objs = readonly_manifests(namespace)
    if guest_drivers:
        objs.append(guest_drivers_role())
        objs += [exec_rolebinding(ns, namespace) for ns in vm_namespaces]
    return objs


def plan_create(runner: Runner, namespace: str = "default", guest_drivers: bool = False, server: Optional[str] = None,
                certificate_authority: Optional[str] = None, out: str = "audit.yaml",
                duration: str = "24h") -> Tuple[AccessPlan, Optional[str]]:
    """(plan, CA data for the audit kubeconfig). Reads only."""
    _validate(duration, namespace)
    cluster = _admin_cluster(runner)
    admin_server = cluster.get("server") or ""
    if server:
        if not server.startswith("https://"):
            raise ConfigError("--server must be an https:// URL, e.g. https://<cluster VIP>:6443")
        if is_rancher_proxy(server):
            raise ConfigError("--server %s is a Rancher proxy URL: give the cluster API itself, "
                              "e.g. https://<cluster VIP>:6443" % server)
    elif is_rancher_proxy(admin_server):
        raise ConfigError(
            "the administrator kubeconfig goes through the Rancher proxy (%s), which may refuse a ServiceAccount "
            "token: give the cluster API with --server https://<cluster VIP>:6443, and --certificate-authority FILE "
            "if its CA is not the one of this kubeconfig (certificate-authority-data in /etc/rancher/rke2/rke2.yaml "
            "on a control-plane node)" % admin_server)
    target = server or admin_server
    if not target:
        raise ConfigError("the administrator kubeconfig has no API server URL")
    warnings = []
    if certificate_authority:
        try:
            with open(certificate_authority, "rb") as fh:
                ca_data = base64.b64encode(fh.read()).decode("ascii")
        except OSError as exc:
            raise ConfigError("cannot read %s: %s" % (certificate_authority, exc.strerror or type(exc).__name__))
    else:
        ca_data = cluster.get("certificate-authority-data")
        if server and server != admin_server and is_rancher_proxy(admin_server) and ca_data:
            warnings.append("the CA of the administrator kubeconfig (Rancher) is used for %s; if the check fails "
                            "with a certificate error, give --certificate-authority" % server)
        if cluster.get("insecure-skip-tls-verify") and not ca_data:
            warnings.append("the administrator kubeconfig skips TLS verification; the audit kubeconfig does not: "
                            "give --certificate-authority if the check fails with a certificate error")
    try:
        vm_namespaces = _vm_namespaces(runner) if guest_drivers else []
        existing_exec = _existing_exec_namespaces(runner)
        # without --guest-drivers, every existing exec RoleBinding is stale; with it, only the ones
        # in namespaces that no longer have a VM
        stale_namespaces = sorted(set(existing_exec) - set(vm_namespaces)) if guest_drivers else existing_exec
        actions = []
        for obj in _desired(namespace, vm_namespaces, guest_drivers):
            meta = obj["metadata"]
            found = _exists(runner, obj["kind"].lower(), meta["name"], meta.get("namespace"))
            actions.append({"action": "update" if found else "create", "kind": obj["kind"],
                            "namespace": meta.get("namespace", ""), "name": meta["name"]})
        for ns in stale_namespaces:
            actions.append({"action": "delete", "kind": "RoleBinding", "namespace": ns, "name": GUEST_ROLE})
    except KubectlError as exc:
        raise _source_error(exc)
    if guest_drivers and not vm_namespaces:
        warnings.append("no VM found: no exec RoleBinding to create")
    actions.append({"action": "replace" if os.path.exists(out) else "write", "kind": "kubeconfig", "namespace": "",
                    "name": out})
    return AccessPlan(server=target, namespace=namespace, actions=actions, vm_namespaces=vm_namespaces,
                      stale_namespaces=stale_namespaces, warnings=warnings), ca_data


APPLY_LINE = re.compile(r"^(\S+)/(\S+) (created|configured|unchanged|serverside-applied)$")


def _apply(runner: Runner, objs: List[dict]) -> List[dict]:
    """kubectl apply -f - with a v1 List; the output lines come in input order."""
    doc = {"apiVersion": "v1", "kind": "List", "items": objs}
    out = _ok(runner, ["apply", "-f", "-"], stdin=json.dumps(doc))
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    applied = []
    for i, obj in enumerate(objs):
        m = APPLY_LINE.match(lines[i]) if i < len(lines) else None
        status = m.group(3) if m and m.group(2) == obj["metadata"]["name"] else "applied"
        applied.append({"kind": obj["kind"], "namespace": obj["metadata"].get("namespace", ""),
                        "name": obj["metadata"]["name"], "status": status})
    return applied


def access_create(admin_kubeconfig: str, out: str = "audit.yaml", context: Optional[str] = None,
                  namespace: str = "default", duration: str = "24h", guest_drivers: bool = False,
                  server: Optional[str] = None, certificate_authority: Optional[str] = None,
                  confirm: Optional[Callable[[AccessPlan], bool]] = None, timeout: float = 60,
                  runner: Optional[Runner] = None, check_runner: Optional[Runner] = None,
                  changes: Optional[List[str]] = None) -> AccessResult:
    """Create (or update) the audit ServiceAccount and its roles, write a kubeconfig with a token for
    it (mode 0600) and check its rights. confirm(plan) is called before anything is changed; when it
    returns False nothing is written and the result has done=False.

    changes, when given, gets one human-readable entry appended right after each change actually
    takes effect (applying the roles, writing the kubeconfig) rather than after this function
    returns: a caller can read it to know what already happened even if this call is interrupted or
    fails on a later step (the final access_check, in particular)."""
    admin_kubeconfig = os.fspath(admin_kubeconfig)
    if runner is None and not os.path.isfile(admin_kubeconfig):
        raise ConfigError("administrator kubeconfig not found: %s" % admin_kubeconfig)
    with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
        run = runner or make_kubectl(admin_kubeconfig, context, cache_dir, timeout, verbs=ADMIN_VERBS)
        plan, ca_data = plan_create(run, namespace, guest_drivers, server, certificate_authority, out, duration)
        result = AccessResult(plan=plan)
        if confirm is not None and not confirm(plan):
            return result
        objs = _desired(namespace, plan.vm_namespaces, guest_drivers)
        try:
            result.applied = _apply(run, objs)
        except KubectlError as exc:
            raise _source_error(exc)
        if changes is not None:
            changes.append("roles and ServiceAccount applied (%s)" % ", ".join(
                "%s %s" % (a["status"], a["kind"]) for a in result.applied))
        try:
            for ns in plan.stale_namespaces:
                _ok(run, ["delete", "rolebinding", GUEST_ROLE, "-n", ns, "--ignore-not-found"])
                result.applied.append({"kind": "RoleBinding", "namespace": ns, "name": GUEST_ROLE,
                                       "status": "deleted"})
        except KubectlError as exc:
            raise _source_error(exc)
        finally:
            # recorded even on an interrupt partway through: the earlier deletions already happened
            deleted = [a for a in result.applied if a["status"] == "deleted"]
            if changes is not None and deleted:
                changes.append("removed the stale RoleBinding of %s" % ", ".join(a["namespace"] for a in deleted))
        try:
            token = _ok(run, ["create", "token", SA_NAME, "-n", namespace, "--duration", duration]).strip()
        except KubectlError as exc:
            raise _source_error(exc)
        if not token:
            raise SourceError("kubectl create token returned no token")
        write_private(out, kubeconfig_text(plan.server, token, ca_data))
        result.done, result.kubeconfig, result.expires_at = True, out, token_expiry(token)
        del token
        if changes is not None:
            changes.append("wrote %s" % out)
        result.check = access_check(out, guest_drivers=guest_drivers, timeout=timeout, runner=check_runner,
                                    namespaces=plan.vm_namespaces if guest_drivers else None)
        return result


# --- check -------------------------------------------------------------------------------------

def _ssar(verb: str, resource: str, subresource: str = "", namespace: str = "") -> dict:
    """A SelfSubjectAccessReview for one (verb, resource[.group][, subresource][, namespace]).

    Sent instead of `kubectl auth can-i`: that command resolves the resource through API discovery,
    and on Kubernetes 1.36 `can-i get virtualmachineinstances.subresources.kubevirt.io
    --subresource=guestosinfo` answers "no" with a "the server doesn't have a resource type
    'virtualmachineinstances' in group 'subresources.kubevirt.io'" warning even when the right is
    granted, because that group only lists the subresource form, not the bare resource. A
    SelfSubjectAccessReview names the group, resource and subresource explicitly and never goes
    through discovery; verified against a live Harvester 1.9.1 cluster."""
    name, _, group = resource.partition(".")
    attrs = {"group": group, "resource": name, "verb": verb}
    if subresource:
        attrs["subresource"] = subresource
    if namespace:
        attrs["namespace"] = namespace
    return {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
            "spec": {"resourceAttributes": attrs}}


def _can_i(runner: Runner, verb: str, resource: str, subresource: str = "", namespace: str = "") -> str:
    """"yes" or "no" from a SelfSubjectAccessReview's status.allowed; raises KubectlError when kubectl
    fails or the reply has no boolean status.allowed (connection, TLS, auth, or an unexpected
    server reply). `--validate=false` is required: without it kubectl first tries to list CRDs to
    validate the kind client-side, which the audit account may not have the right to do."""
    rc, out, err = runner(SSAR_ARGS, json.dumps(_ssar(verb, resource, subresource, namespace)))
    doc = {}
    if out.strip():
        try:
            doc = json.loads(out)
        except ValueError:
            doc = {}
    status = doc.get("status") if isinstance(doc, dict) else None
    allowed = status.get("allowed") if isinstance(status, dict) else None
    if rc == 0 and isinstance(allowed, bool):
        return "yes" if allowed else "no"
    reason = (status.get("reason") if isinstance(status, dict) else None) or (
        doc.get("message") if isinstance(doc, dict) else None)
    raise KubectlError(redact((err or reason or "").strip()) or "kubectl exit %d" % rc)


def check_items(guest_drivers: bool, namespaces: List[str]) -> List[Tuple[str, str, str, str, str]]:
    """(verb, resource, subresource, namespace, expected answer) for every right the audit needs. Without
    --guest-drivers, exec must be refused everywhere (a stale RoleBinding from an earlier run would
    show as TOO WIDE). kubectl exec negotiates either SPDY (a POST, the create verb) or the newer
    WebSocket protocol (a GET): the guest-drivers ClusterRole grants pods/exec both verbs, so both
    are checked per VM namespace."""
    items = [("list", r, "", "", "yes") for r in dict.fromkeys(tuple(RESOURCES.values()) + EXTRA_LISTS)]
    items.append(GUEST_OS_INFO + ("", "yes"))
    if guest_drivers:
        for ns in namespaces:
            items.append(("create", "pods", "exec", ns, "yes"))
            items.append(("get", "pods", "exec", ns, "yes"))
    else:
        items.append(("create", "pods", "exec", "", "no"))
    items.append(("get", "secrets", "", "", "no"))
    return items


def access_check(kubeconfig: str, context: Optional[str] = None, guest_drivers: bool = False, timeout: float = 60,
                 runner: Optional[Runner] = None, namespaces: Optional[List[str]] = None) -> AccessCheck:
    """Read-only: one SelfSubjectAccessReview per right the audit needs (list, every kind, all
    namespaces), the guest OS info subresource, exec per VM namespace with --guest-drivers, and
    `get secrets` (must be no); the token expiry and `kubectl auth whoami` when available."""
    kubeconfig = os.fspath(kubeconfig)
    if runner is None and not os.path.isfile(kubeconfig):
        raise ConfigError("kubeconfig not found: %s" % kubeconfig)
    with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
        run = runner or make_kubectl(kubeconfig, context, cache_dir, timeout)
        check = AccessCheck()
        rc, out, _ = run(["config", "view", "--raw", "--minify", "-o", "jsonpath={.users[0].user.token}"], None)
        if rc == 0 and out.strip():
            check.expires_at = token_expiry(out.strip())
        del out
        rc, out, _ = run(["auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"], None)
        if rc == 0 and out.strip():
            check.user = out.strip()
        if guest_drivers and namespaces is None:
            try:
                namespaces = _vm_namespaces(run)
            except KubectlError as exc:
                check.errors.append("cannot list the VM namespaces: %s" % exc)
                namespaces = []
        for verb, resource, sub, ns, expected in check_items(guest_drivers, namespaces or []):
            try:
                answer = _can_i(run, verb, resource, sub, ns)
            except KubectlError as exc:
                check.errors.append("access check %s %s: %s" % (verb, resource, exc))
                answer = "error"
            check.items.append({"verb": verb, "resource": resource, "subresource": sub, "namespace": ns,
                                "expected": expected, "answer": answer, "ok": answer == expected})
            if answer == "error" and len(check.errors) >= 2:
                break  # the server is unreachable or refuses the token: do not repeat the same error
        return check


# --- remove ------------------------------------------------------------------------------------

def plan_remove(runner: Runner, namespace: str = "default") -> List[dict]:
    """Every object this tool creates that exists now, deletion order (bindings first). Reads only."""
    _validate("1h", namespace)
    try:
        actions = [{"action": "delete", "kind": "RoleBinding", "namespace": ns, "name": GUEST_ROLE}
                   for ns in _existing_exec_namespaces(runner)]
        for kind, name, ns in (("ClusterRoleBinding", READONLY_ROLE, None), ("ClusterRole", GUEST_ROLE, None),
                               ("ClusterRole", READONLY_ROLE, None), ("ServiceAccount", SA_NAME, namespace)):
            if _exists(runner, kind.lower(), name, ns):
                actions.append({"action": "delete", "kind": kind, "namespace": ns or "", "name": name})
    except KubectlError as exc:
        raise _source_error(exc)
    return actions


def access_remove(admin_kubeconfig: str, context: Optional[str] = None, namespace: str = "default",
                  confirm: Optional[Callable[[List[dict]], bool]] = None, timeout: float = 60,
                  runner: Optional[Runner] = None) -> Tuple[List[dict], bool]:
    """Delete the exec RoleBindings, the two ClusterRoles, the ClusterRoleBinding and the
    ServiceAccount (which invalidates its tokens). Idempotent. Returns (actions, done)."""
    admin_kubeconfig = os.fspath(admin_kubeconfig)
    if runner is None and not os.path.isfile(admin_kubeconfig):
        raise ConfigError("administrator kubeconfig not found: %s" % admin_kubeconfig)
    with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
        run = runner or make_kubectl(admin_kubeconfig, context, cache_dir, timeout, verbs=ADMIN_VERBS)
        actions = plan_remove(run, namespace)
        if not actions:
            return actions, True
        if confirm is not None and not confirm(actions):
            return actions, False
        try:
            for a in actions:
                args = ["delete", a["kind"].lower(), a["name"], "--ignore-not-found"]
                if a["namespace"]:
                    args += ["-n", a["namespace"]]
                _ok(run, args)
        except KubectlError as exc:
            raise _source_error(exc)
        return actions, True
