import argparse
import json
import os
import re
import sys
import warnings
from typing import List, Optional

from harvester_reports import __version__
from harvester_reports.api import AuditResult, audit, merge
from harvester_reports.errors import ConfigError, HarvesterReportsError, read_error_reason
from harvester_reports.report import render_csv, render_html, render_json


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="harvester-reports")
    p.add_argument("--version", action="version", version="harvester-reports " + __version__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit", help="audit the VMs of one cluster")
    a.add_argument("--bundle", help="support bundle directory or zip; with --kubeconfig, only its host files "
                                    "(supportconfig, OEM files, kernel log) are read, for the host checks")
    a.add_argument("--kubeconfig", help="kubeconfig of the cluster (live, read-only)")
    a.add_argument("--context", help="kubeconfig context")
    a.add_argument("--no-guest", action="store_true", help="do not query guest agent information")
    a.add_argument("--collect-guest-drivers", action="store_true",
                   help="live only: ask each running Windows VM's guest agent for its PCI device drivers "
                        "(one read-only virsh query per VM in its virt-launcher pod, needs create on pods/exec)")
    a.add_argument("--drivers-csv", help="CSV with namespace,vm,driver_name,driver_version[,driver_date]")
    a.add_argument("--guest-nics-csv", help="CSV of guest network adapter settings written by "
                                            "scripts/collect-guest-drivers.ps1 -NicOutFile")
    a.add_argument("--guest-software-csv", help="CSV of software left in the guests after a migration from VMware, "
                                                "written by scripts/collect-guest-drivers.ps1 -SoftwareOutFile")
    a.add_argument("--prometheus", help="Prometheus URL of Rancher Monitoring")
    a.add_argument("--prometheus-token-file", help="file containing a bearer token")
    a.add_argument("--window", default="24h", help="metrics window, e.g. 24h")
    a.add_argument("--config", help="YAML file overriding thresholds")
    a.add_argument("--known-issues", help="YAML table that replaces the built-in known issues table "
                   "(docs/known-issues.md); an invalid entry is reported and skipped")
    a.add_argument("--cluster-name", help="name shown in the report (default: cluster); also used, when "
                                          "given, to filter a cluster column in --drivers-csv, --guest-nics-csv and "
                                          "--guest-software-csv")
    a.add_argument("--vm-annotation", action="append", default=[], metavar="KEY",
                   help="VM annotation shown as a column (VMs, Problems, findings, CSV); repeatable, at most 3 "
                        "annotation and label keys in total")
    a.add_argument("--vm-label", action="append", default=[], metavar="KEY",
                   help="VM label shown as a column, as --vm-annotation")
    a.add_argument("--out", required=True, help="output directory")
    m = sub.add_parser("merge", help="combine report.json files of several clusters into one report")
    m.add_argument("reports", nargs="+", help="report.json files written by audit (or merge)")
    m.add_argument("--out", required=True, help="output directory")
    _access_parser(sub)
    s = sub.add_parser("setup", help="interactive first run: prerequisites, connection, audit account, checks, "
                                     "first audit")
    s.add_argument("--admin-kubeconfig", help="administrator kubeconfig (else asked)")
    s.add_argument("--kubeconfig", help="existing audit kubeconfig (read-only mode)")
    s.add_argument("--out", default="audit.yaml", help="audit kubeconfig to write (default: audit.yaml)")
    return p


def _access_parser(sub) -> None:
    ac = sub.add_parser("access", help="create, check or remove the read-only audit account")
    asub = ac.add_subparsers(dest="access_command", required=True)
    c = asub.add_parser("create", help="create the audit account and write its kubeconfig (administrator kubeconfig)")
    c.add_argument("--admin-kubeconfig", required=True, help="administrator kubeconfig of the cluster (explicit path)")
    c.add_argument("--context", help="context of the administrator kubeconfig")
    c.add_argument("--namespace", default="default", help="namespace of the ServiceAccount (default: default)")
    c.add_argument("--duration", default="24h", help="token lifetime, e.g. 24h (the API server may cap it)")
    c.add_argument("--guest-drivers", action="store_true",
                   help="also grant exec for --collect-guest-drivers: one RoleBinding per namespace that has VMs")
    c.add_argument("--server", help="API server for the audit kubeconfig, e.g. https://<cluster VIP>:6443 "
                                    "(required when the administrator kubeconfig goes through Rancher)")
    c.add_argument("--certificate-authority", help="CA file of --server (default: the administrator kubeconfig's)")
    c.add_argument("--out", default="audit.yaml", help="audit kubeconfig to write (default: audit.yaml, mode 0600)")
    c.add_argument("--yes", action="store_true", help="apply without asking (required without a terminal)")
    k = asub.add_parser("check", help="check the rights of an audit kubeconfig (read-only)")
    k.add_argument("--kubeconfig", required=True, help="audit kubeconfig")
    k.add_argument("--context", help="kubeconfig context")
    k.add_argument("--guest-drivers", action="store_true", help="also check exec in every namespace that has VMs")
    r = asub.add_parser("remove", help="delete the audit account, its roles and bindings (administrator kubeconfig)")
    r.add_argument("--admin-kubeconfig", required=True, help="administrator kubeconfig of the cluster (explicit path)")
    r.add_argument("--context", help="context of the administrator kubeconfig")
    r.add_argument("--namespace", default="default", help="namespace of the ServiceAccount (default: default)")
    r.add_argument("--yes", action="store_true", help="delete without asking (required without a terminal)")


def write_reports(out_dir: str, result: AuditResult) -> None:
    os.makedirs(out_dir, exist_ok=True)
    files = {"report.html": render_html(result), "report.json": render_json(result)}
    files.update(render_csv(result))
    for name, text in files.items():
        # newline="" keeps the CSV line endings chosen by the csv module
        with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)


class DriverProgress:
    """Progress of --collect-guest-drivers on stderr: one line updated in place on a terminal, one
    line every 10 % otherwise (a log file or a CI job). Other audit steps are not printed."""

    COUNTS = re.compile(r"(\d+)/(\d+)")

    def __init__(self, stream=None, tty=None):
        self.stream = stream if stream is not None else sys.stderr
        self.tty = self.stream.isatty() if tty is None else tty
        self.decile = 0

    def __call__(self, step: str, message: str) -> None:
        m = self.COUNTS.search(message) if step == "drivers" else None
        if not m:
            return
        done, total = int(m.group(1)), int(m.group(2))
        if self.tty:
            self.stream.write("\r" + message + ("\n" if done >= total else ""))
        else:
            decile = done * 10 // max(total, 1)
            if decile <= self.decile and done < total:
                return
            self.decile = decile
            self.stream.write(message + "\n")
        self.stream.flush()


def _read_text(path: str, what: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError("cannot read %s %s: %s" % (what, path, read_error_reason(exc)))


def _audit(args) -> int:
    token = _read_text(args.prometheus_token_file, "token file").strip() if args.prometheus_token_file else None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result = audit(kubeconfig=args.kubeconfig, bundle=args.bundle, cluster_name=args.cluster_name,
                       config=args.config, context=args.context, guest=not args.no_guest,
                       drivers_csv=args.drivers_csv, guest_nics_csv=args.guest_nics_csv, prometheus_url=args.prometheus, prometheus_token=token,
                       window=args.window, collect_guest_drivers=args.collect_guest_drivers,
                       progress=DriverProgress(), known_issues=args.known_issues,
                       vm_annotations=args.vm_annotation, vm_labels=args.vm_label,
                       guest_software_csv=args.guest_software_csv)
    for w in caught:
        print("warning: %s" % w.message, file=sys.stderr)
    write_reports(args.out, result)
    cluster = result.clusters[0]
    print("%d VMs, %d findings, report in %s/report.html" % (len(cluster.vms), len(cluster.findings), args.out))
    if cluster.cluster.bundle_incomplete:
        print("degraded mode: the support bundle holds no cluster resources (no yamls/), host checks only; "
              "generate a new bundle a few minutes later")
    for err in cluster.errors:
        print("warning: " + err["message"], file=sys.stderr)
    return 0 if cluster.vms else 1


def _load_report(path: str) -> AuditResult:
    try:
        doc = json.loads(_read_text(path, "report"))
    except ValueError as exc:
        if isinstance(exc, ConfigError):
            raise
        raise ConfigError("%s is not valid JSON" % path)
    try:
        return AuditResult.from_dict(doc)
    except ConfigError as exc:
        raise ConfigError("%s: %s" % (path, exc))


def _merge(args) -> int:
    result = merge(_load_report(p) for p in args.reports)
    write_reports(args.out, result)
    print("%d clusters, %d VMs, report in %s/report.html"
          % (len(result.clusters), sum(len(c.vms) for c in result.clusters), args.out))
    return 0


class Refused(Exception):
    """The operator did not confirm, or could not be asked (no terminal and no --yes)."""


def _confirm(args, question: str, stdin=None) -> bool:
    if args.yes:
        return True
    stdin = stdin or sys.stdin
    if not stdin.isatty():
        raise Refused("refusing to change the cluster without confirmation: run it in a terminal or add --yes")
    sys.stdout.write(question + " [y/N] ")
    sys.stdout.flush()
    try:
        line = stdin.readline()
    except KeyboardInterrupt:
        sys.stdout.write("\n")
        raise Refused("cancelled")
    return line.strip().lower() in ("y", "yes")


def _object(a: dict) -> str:
    return "%s/%s" % (a["namespace"], a["name"]) if a.get("namespace") else a["name"]


def _print_actions(actions) -> None:
    width = max(len(a["kind"]) for a in actions)
    for a in actions:
        print("  %-8s %-*s  %s" % (a["action"], width, a["kind"], _object(a)))


def _expiry(expires_at: Optional[str]) -> str:
    return "expires %s" % expires_at if expires_at else "expiry unknown (not a JWT)"


def print_check(check, kubeconfig: str) -> None:
    print("Rights of %s%s, token %s:" % (kubeconfig, " (%s)" % check.user if check.user else "",
                                         _expiry(check.expires_at)))
    for i in check.items:
        what = "%s %s%s" % (i["verb"], i["resource"], " --subresource=" + i["subresource"] if i["subresource"] else "")
        status = "ok" if i["ok"] else ("MISSING" if i["expected"] == "yes" else "TOO WIDE")
        print("  %-8s %-5s %s (%s)" % (status, i["answer"], what,
                                       "namespace " + i["namespace"] if i["namespace"] else "all namespaces"))
    for err in check.errors:
        print("error: " + err, file=sys.stderr)
    bad = sum(1 for i in check.items if not i["ok"])
    if check.ok:
        print("All %d checks passed." % len(check.items))
    else:
        print("%d of %d checks failed." % (bad or len(check.errors), len(check.items)))


def _undo_hint(admin_kubeconfig: str, namespace: str = "default", context: Optional[str] = None) -> str:
    cmd = "harvester-reports access remove --admin-kubeconfig %s" % admin_kubeconfig
    if namespace != "default":
        cmd += " --namespace %s" % namespace
    if context:
        cmd += " --context %s" % context
    return cmd


def _access_create(args) -> int:
    from harvester_reports.access import access_create
    print("Administrator kubeconfig: %s%s" % (args.admin_kubeconfig, " (context %s)" % args.context
                                              if args.context else ""))

    def confirm(plan):
        print("Audit kubeconfig API server: %s" % plan.server)
        if args.guest_drivers:
            print("VM namespaces for exec: %s" % (", ".join(plan.vm_namespaces) or "none"))
        print("Plan:")
        _print_actions(plan.actions)
        print("  (token valid %s, file mode 0600)" % args.duration)
        for w in plan.warnings:
            print("warning: " + w, file=sys.stderr)
        return _confirm(args, "Apply this plan?")

    result = access_create(args.admin_kubeconfig, out=args.out, context=args.context, namespace=args.namespace,
                           duration=args.duration, guest_drivers=args.guest_drivers, server=args.server,
                           certificate_authority=args.certificate_authority, confirm=confirm)
    if not result.done:
        print("Cancelled, nothing changed.")
        return 2
    print("Applied:")
    for a in result.applied:
        print("  %-10s %s %s" % (a["status"], a["kind"], _object(a)))
    print("Wrote %s (mode 0600, token %s)." % (result.kubeconfig, _expiry(result.expires_at)))
    print_check(result.check, result.kubeconfig)
    if not result.check.ok:
        return 1
    print("Next:\n  harvester-reports audit --kubeconfig %s%s --cluster-name <name> --out report-<name>"
          % (result.kubeconfig, " --collect-guest-drivers" if args.guest_drivers else ""))
    print("Afterwards: %s" % _undo_hint(args.admin_kubeconfig, args.namespace, args.context))
    return 0


def _access_check(args) -> int:
    from harvester_reports.access import access_check
    check = access_check(args.kubeconfig, context=args.context, guest_drivers=args.guest_drivers)
    print_check(check, args.kubeconfig)
    return 0 if check.ok else 1


def _access_remove(args) -> int:
    from harvester_reports.access import access_remove

    def confirm(actions):
        print("Plan:")
        _print_actions(actions)
        return _confirm(args, "Delete these objects?")

    actions, done = access_remove(args.admin_kubeconfig, context=args.context, namespace=args.namespace,
                                  confirm=confirm)
    if not actions:
        print("Nothing to remove.")
        return 0
    if not done:
        print("Cancelled, nothing changed.")
        return 2
    print("Deleted %d objects; the tokens of the ServiceAccount are no longer valid." % len(actions))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = parser()
    args = p.parse_args(argv)
    if args.command == "audit" and not args.bundle and not args.kubeconfig:
        p.error("give --kubeconfig, --bundle, or both (live audit with the host files of a bundle)")
    try:
        if args.command == "setup":
            from harvester_reports.setup import run_setup
            return run_setup(args.admin_kubeconfig, args.kubeconfig, args.out)
        if args.command == "access":
            return {"create": _access_create, "check": _access_check,
                    "remove": _access_remove}[args.access_command](args)
        return _merge(args) if args.command == "merge" else _audit(args)
    except Refused as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except HarvesterReportsError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
