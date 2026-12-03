"""Interactive first-run assistant (`harvester-reports setup`): prerequisites, cluster connection,
audit account, rights check and a first audit, in five steps.

Built on harvester_reports.access (create, check) and the audit API; it has no permission logic of
its own. Nothing is changed in the cluster without an explicit `y`, every question has a safe
default, no secret is printed, and Ctrl-C ends with a summary of what was already changed. Input
and output are injected (ask, write) so every step runs in tests without a terminal.
"""
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from typing import Callable, List, Optional

from harvester_reports import __version__
from harvester_reports.errors import HarvesterReportsError

STEPS = 5
DEFAULT_ADMIN = os.path.join("~", ".kube", "config")
CONNECTION_HINTS = (  # (pattern in kubectl's error, cause, fix)
    (r"x509|certificate", "the server certificate is not trusted with this CA",
     "give the CA of the cluster: certificate-authority-data in /etc/rancher/rke2/rke2.yaml on a control-plane node"),
    (r"timeout|timed out|deadline exceeded|i/o timeout", "no answer from the API server",
     "check the address and that port 6443 is open from this machine (firewall, VPN)"),
    (r"connection refused|no route to host|no such host|dial tcp", "the API server cannot be reached",
     "check the address (https://<cluster VIP>:6443) and the network path"),
    (r"unauthorized|401", "the credentials were refused (expired token or certificate)",
     "use a fresh administrator kubeconfig, or run access create again for a new audit token"),
    (r"forbidden|403", "the credentials are valid but lack rights",
     "use a kubeconfig of a cluster administrator"),
)


class Interrupted(Exception):
    pass


def explain(message: str):
    """(cause, fix) for a kubectl connection error, or None."""
    low = message.lower()
    for pattern, cause, fix in CONNECTION_HINTS:
        if re.search(pattern, low):
            return cause, fix
    return None


class Wizard:
    def __init__(self, ask: Callable[[str], str], write: Callable[[str], None], admin_kubeconfig: Optional[str] = None,
                 kubeconfig: Optional[str] = None, out: str = "audit.yaml", color: bool = False,
                 timeout: float = 30):
        self._ask, self._write = ask, write
        self.admin, self.kubeconfig, self.out = admin_kubeconfig, kubeconfig, out
        self.color, self.timeout = color, timeout
        self.changes: List[str] = []  # what was changed, for the summary on Ctrl-C
        self.server_override = self.ca_file = None
        self.guest_drivers, self.namespace, self.duration = False, "default", "24h"
        self.check = None

    # --- input / output ------------------------------------------------------------------------

    def say(self, text: str = "") -> None:
        self._write(text + "\n")

    def header(self, n: int, title: str) -> None:
        text = "[%d/%d] %s" % (n, STEPS, title)
        self.say("")
        self.say("\033[1m%s\033[0m" % text if self.color else text)

    def ask(self, question: str, default: str = "") -> str:
        answer = self._ask("%s%s: " % (question, " [%s]" % default if default else "")).strip()
        return answer or default

    def yes(self, question: str, default: bool = False) -> bool:
        answer = self._ask("%s [%s] " % (question, "Y/n" if default else "y/N")).strip().lower()
        return default if not answer else answer in ("y", "yes")

    # --- steps ---------------------------------------------------------------------------------

    def prerequisites(self) -> bool:
        self.header(1, "Prerequisites")
        self.say("  harvester-reports %s, Python %s" % (__version__, platform.python_version()))
        try:
            import yaml  # noqa: F401
            self.say("  PyYAML: installed (needed only for --bundle and --config)")
        except ImportError:
            self.say("  PyYAML: not installed (needed only for --bundle and --config; a live audit works without)")
        env = {"PATH": os.environ.get("PATH", os.defpath)}
        try:
            proc = subprocess.run(["kubectl", "version", "--client", "-o", "json"], capture_output=True, text=True,
                                  timeout=self.timeout, env=env)
            version = json.loads(proc.stdout or "{}").get("clientVersion", {}).get("gitVersion", "unknown")
        except FileNotFoundError:
            self.say("  kubectl: NOT FOUND in PATH. Install kubectl (any version within one minor of the cluster) "
                     "and run setup again; without it only a support bundle can be audited (audit --bundle).")
            return False
        except (subprocess.TimeoutExpired, ValueError):
            version = "unknown"
        self.say("  kubectl: %s" % version)
        return True

    def _runner(self, kubeconfig, cache_dir, admin=False):
        from harvester_reports.access import ADMIN_VERBS, CHECK_VERBS, make_kubectl
        return make_kubectl(kubeconfig, None, cache_dir, self.timeout, verbs=ADMIN_VERBS if admin else CHECK_VERBS)

    def _reachable(self, runner, what: str) -> bool:
        rc, out, err = runner(["get", "--raw", "/version"], None)
        if rc == 0:
            try:
                version = json.loads(out).get("gitVersion", "")
            except ValueError:
                version = ""
            self.say("  API server reachable%s." % (" (Kubernetes %s)" % version if version else ""))
            return True
        from harvester_reports.sources.live import redact
        message = redact(err.strip()) or "kubectl exit %d" % rc
        hint = explain(message)
        if what == "anonymous" and hint and hint[0].startswith("the credentials"):
            self.say("  API server reachable (it requires authentication: expected without credentials).")
            return True
        self.say("  Cannot use the API server: %s" % message.splitlines()[-1][:300])
        if hint:
            self.say("  Cause: %s." % hint[0])
            self.say("  Fix: %s." % hint[1])
        return False

    def _test_direct(self, server: str, ca_data: Optional[str], cache_dir: str) -> bool:
        """Reachability of a direct API URL with its CA and no credentials (anonymous /version)."""
        from harvester_reports.access import kubeconfig_text, write_private
        probe = os.path.join(cache_dir, "probe.yaml")
        write_private(probe, kubeconfig_text(server, "", ca_data))
        return self._reachable(self._runner(probe, cache_dir), "anonymous")

    def cluster(self, cache_dir: str) -> bool:
        from harvester_reports.access import _admin_cluster, is_rancher_proxy
        self.header(2, "Cluster")
        asked = not self.admin and not self.kubeconfig
        if asked:
            default = os.path.expanduser(DEFAULT_ADMIN)
            self.say("  An administrator kubeconfig lets setup create the read-only audit account (after your y).")
            self.say("  Without one, give a kubeconfig made for auditing (read-only mode, step 3 skipped).")
            if self.yes("  Do you have an administrator kubeconfig of the cluster?", True):
                self.admin = self.ask("  Administrator kubeconfig", default if os.path.isfile(default) else "")
            else:
                self.kubeconfig = self.ask("  Audit kubeconfig", self.out if os.path.isfile(self.out) else "")
        path = self.admin or self.kubeconfig
        if not path or not os.path.isfile(os.path.expanduser(path)):
            self.say("  Kubeconfig not found: %s" % (path or "(none given)"))
            return False
        path = os.path.expanduser(path)
        if self.admin:
            self.admin = path
        else:
            self.kubeconfig = path
        runner = self._runner(path, cache_dir, admin=bool(self.admin))
        try:
            info = _admin_cluster(runner)
        except HarvesterReportsError as exc:
            self.say("  Cannot read %s: %s" % (path, exc))
            return False
        server = info.get("server") or ""
        if not asked:
            self.say("  %s kubeconfig: %s" % ("Administrator" if self.admin else "Audit", path))
        self.say("  API server: %s" % server)
        if not is_rancher_proxy(server):
            while not self._reachable(runner, "admin" if self.admin else "audit"):
                if not self.yes("  Retry?", True):
                    return False
            return True
        self.say("  This URL goes through the Rancher proxy, which authenticates Rancher users and may refuse the")
        self.say("  audit ServiceAccount token. The audit kubeconfig must use the cluster API directly.")
        if not self.admin:
            self.say("  Ask the cluster administrator for an audit kubeconfig on https://<cluster VIP>:6443")
            self.say("  (harvester-reports access create --server https://<cluster VIP>:6443).")
            return self.yes("  Continue with this kubeconfig anyway?", False)
        while True:
            self.server_override = self.ask("  Direct API address", "https://<cluster VIP>:6443")
            if not re.match(r"^https://[^<>\s]+$", self.server_override):
                self.say("  Give the address as https://<host or IP>:6443.")
                continue
            self.ca_file = self.ask("  CA file of that address (empty: the CA of the administrator kubeconfig)") or None
            ca_data = info.get("certificate-authority-data")
            if self.ca_file:
                try:
                    import base64
                    with open(os.path.expanduser(self.ca_file), "rb") as fh:
                        ca_data = base64.b64encode(fh.read()).decode("ascii")
                except OSError as exc:
                    self.say("  Cannot read %s: %s" % (self.ca_file, exc.strerror))
                    continue
            if self._test_direct(self.server_override, ca_data, cache_dir):
                return True
            if not self.yes("  Retry with another address or CA?", True):
                return False

    def account(self) -> bool:
        self.header(3, "Audit account")
        self.guest_drivers = self.yes("  Also collect the driver versions of Windows guests (grants exec in the VM "
                                      "namespaces)?", False)
        if not self.admin:
            self.say("  Read-only mode: using %s as it is." % self.kubeconfig)
            return True
        if os.path.isfile(self.out) and self.yes("  %s exists: check it before creating a new one?" % self.out, True):
            self.kubeconfig = self.out
            return True
        self.duration = self.ask("  Token lifetime", "24h")
        self.namespace = self.ask("  Namespace of the ServiceAccount", "default")
        return self._create()

    def _create(self) -> bool:
        from harvester_reports.access import access_create

        def confirm(plan):
            self.say("  Plan (audit kubeconfig on %s):" % plan.server)
            width = max(len(a["kind"]) for a in plan.actions)
            for a in plan.actions:
                self.say("    %-8s %-*s  %s" % (a["action"], width, a["kind"], "%s/%s" % (a["namespace"], a["name"])
                                                if a["namespace"] else a["name"]))
            for w in plan.warnings:
                self.say("  warning: " + w)
            return self.yes("  Apply this plan?", False)

        try:
            result = access_create(self.admin, out=self.out, namespace=self.namespace, duration=self.duration,
                                   guest_drivers=self.guest_drivers, server=self.server_override,
                                   certificate_authority=self.ca_file, confirm=confirm, timeout=self.timeout,
                                   changes=self.changes)
        except HarvesterReportsError as exc:
            self.say("  Failed: %s" % exc)
            return False
        if not result.done:
            self.say("  Nothing changed.")
            return False
        self.say("  Applied %d objects; wrote %s (mode 0600, token %s)." % (
            len(result.applied), self.out, "expires " + result.expires_at if result.expires_at else "expiry unknown"))
        self.kubeconfig = self.out
        self.check = result.check
        return True

    def _print_check(self, check) -> None:
        for i in check.items:
            what = "%s %s%s" % (i["verb"], i["resource"], " --subresource=" + i["subresource"] if i["subresource"] else "")
            status = "ok" if i["ok"] else ("MISSING" if i["expected"] == "yes" else "TOO WIDE")
            self.say("    %-8s %-5s %s (%s)" % (status, i["answer"], what,
                                               "namespace " + i["namespace"] if i["namespace"] else "all namespaces"))
        for err in check.errors:
            self.say("    error: %s" % err)
        self.say("  Identity: %s; token %s." % (check.user or "unknown (kubectl auth whoami not available)",
                                                "expires " + check.expires_at if check.expires_at else "expiry unknown"))

    def _explain_check(self, check) -> None:
        missing = [i for i in check.items if not i["ok"] and i["expected"] == "yes"]
        kinds = [i for i in missing if i["verb"] != "create"]
        execs = [i["namespace"] for i in missing if i["verb"] == "create"]
        if kinds:
            self.say("  The read-only role is missing or older than this version (each version may read new kinds).")
            self.say("  Fix: harvester-reports access create --admin-kubeconfig <admin.yaml>")
        if execs:
            self.say("  No exec in %s: the RoleBinding or its ClusterRole harvester-reports-guest-drivers is missing."
                     % ", ".join(execs))
            if self.admin:
                self._exec_role_state()
            self.say("  Fix: harvester-reports access create --admin-kubeconfig <admin.yaml> --guest-drivers")
        too_wide = [i for i in check.items if not i["ok"] and i["expected"] == "no"]
        if any(i["resource"] == "secrets" for i in too_wide):
            self.say("  The account can read secrets: another binding grants it more than the audit needs.")
            self.say("  Fix: review the RoleBindings and ClusterRoleBindings of the ServiceAccount.")
        if any(i["subresource"] == "exec" for i in too_wide):
            self.say("  The account can exec into pods although --guest-drivers was not requested: a stale "
                     "RoleBinding of its ClusterRole harvester-reports-guest-drivers grants it more than the "
                     "audit needs.")
            self.say("  Fix: harvester-reports access create --admin-kubeconfig <admin.yaml> (it removes stale "
                     "RoleBindings when --guest-drivers is not given).")
        for err in check.errors[:1]:
            hint = explain(err)
            if hint:
                self.say("  Cause: %s. Fix: %s." % hint)

    def _exec_role_state(self) -> None:
        from harvester_reports.access import GUEST_ROLE, _exists
        with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
            try:
                if not _exists(self._runner(self.admin, cache_dir, admin=True), "clusterrole", GUEST_ROLE):
                    self.say("  The ClusterRole %s does not exist." % GUEST_ROLE)
            except Exception:  # a diagnosis only: the fix below covers both cases
                pass

    def checks(self) -> bool:
        from harvester_reports.access import access_check
        self.header(4, "Checks")
        while True:
            try:
                check = self.check or access_check(self.kubeconfig, guest_drivers=self.guest_drivers,
                                                   timeout=self.timeout)
            except HarvesterReportsError as exc:
                self.say("  Failed: %s" % exc)
                return False
            self.check = None
            self._print_check(check)
            if check.ok:
                self.say("  All %d checks passed." % len(check.items))
                return True
            self._explain_check(check)
            if self.admin and self.yes("  Fix it now (apply the roles again and write a new token)?", False):
                if not self._create():
                    return False
                continue
            if not self.yes("  Check again?", False):
                return False

    def first_audit(self) -> bool:
        from harvester_reports.api import audit
        from harvester_reports.cli import DriverProgress, write_reports
        self.header(5, "First audit")
        flags = " --collect-guest-drivers" if self.guest_drivers else ""
        if not self.yes("  Run a first audit now?", True):
            self.say("  Later: harvester-reports audit --kubeconfig %s%s --cluster-name <name> --out report-<name>"
                     % (self.kubeconfig, flags))
            return True
        name = self.ask("  Cluster name for the report", "cluster")
        out = self.ask("  Output directory", "report-%s" % name)
        self.say("  Host checks (CPU and NUMA, iSCSI and multipath, disks, kernel errors) read the host files of a")
        self.say("  support bundle (Harvester UI, Support page, Generate a support bundle); network and time checks")
        self.say("  read node-exporter through --prometheus. Both are optional: without them these checks say")
        self.say("  \"not evaluable\".")
        bundle = None
        while True:
            answer = self.ask("  Support bundle to combine for the host checks (path, empty for none)", "")
            if not answer:
                break
            if os.path.exists(answer):
                bundle = answer
                break
            self.say("  Not found: %s" % answer)
        try:
            result = audit(kubeconfig=self.kubeconfig, bundle=bundle, cluster_name=name,
                           collect_guest_drivers=self.guest_drivers,
                           progress=DriverProgress(_Stream(self._write)), timeout=self.timeout * 2)
        except HarvesterReportsError as exc:
            self.say("  Audit failed: %s" % exc)
            return False
        write_reports(out, result)
        c = result.clusters[0]
        self.say("  %d VMs, %d findings%s. Report: %s" % (
            len(c.vms), len(c.findings), ", %d items not collected" % len(c.errors) if c.errors else "",
            os.path.join(out, "report.html")))
        self.say("  Next time: harvester-reports audit --kubeconfig %s%s%s --cluster-name %s --out %s"
                 % (self.kubeconfig, flags, " --bundle %s" % bundle if bundle else "", name, out))
        return True

    def _undo_hint(self) -> str:
        cmd = "harvester-reports access remove --admin-kubeconfig %s" % self.admin
        if self.namespace != "default":
            cmd += " --namespace %s" % self.namespace
        return cmd

    def summary_of_changes(self) -> None:
        if not self.changes:
            self.say("Nothing was changed in the cluster.")
            return
        self.say("Already changed: %s." % "; ".join(self.changes))
        if self.admin:
            self.say("To undo: %s, then delete %s." % (self._undo_hint(), self.out))

    def run(self) -> int:
        try:
            if not self.prerequisites():
                return 1
            with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
                if not self.cluster(cache_dir):
                    self.say("Stopped at step 2: nothing was changed.")
                    return 1
            if not self.account():
                self.say("Stopped at step 3. Run setup again, or use access create / access check.")
                return 2 if not self.changes else 1
            if not self.checks():
                self.summary_of_changes()
                return 1
            if not self.first_audit():
                return 1
            if self.admin:
                self.say("")
                self.say("When the audits are done: %s" % self._undo_hint())
            return 0
        except (KeyboardInterrupt, EOFError):
            self.say("")
            self.say("Interrupted.")
            self.summary_of_changes()
            return 130


class _Stream:
    """A write() function as a stream for DriverProgress (never a terminal: one line per 10 %)."""

    def __init__(self, write):
        self.write_fn = write

    def write(self, text):
        self.write_fn("  " + text if text.strip() else text)

    def flush(self):
        pass

    def isatty(self):
        return False


def use_color(stream) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def run_setup(admin_kubeconfig=None, kubeconfig=None, out="audit.yaml", stdin=None, stdout=None) -> int:
    """The CLI entry: interactive only."""
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    if not (stdin.isatty() and stdout.isatty()):
        sys.stderr.write("error: setup is interactive and needs a terminal; for scripts use "
                         "`harvester-reports access create --yes` and `harvester-reports access check`\n")
        return 2

    def ask(prompt):
        stdout.write(prompt)
        stdout.flush()
        line = stdin.readline()
        if not line:
            raise EOFError
        return line.rstrip("\n")

    def write(text):
        stdout.write(text)
        stdout.flush()

    return Wizard(ask, write, admin_kubeconfig, kubeconfig, out, color=use_color(stdout)).run()
