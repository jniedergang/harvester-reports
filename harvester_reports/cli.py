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
    src = a.add_mutually_exclusive_group(required=True)
    src.add_argument("--bundle", help="support bundle directory or zip")
    src.add_argument("--kubeconfig", help="kubeconfig of the cluster (live, read-only)")
    a.add_argument("--context", help="kubeconfig context")
    a.add_argument("--no-guest", action="store_true", help="do not query guest agent information")
    a.add_argument("--collect-guest-drivers", action="store_true",
                   help="live only: ask each running Windows VM's guest agent for its PCI device drivers "
                        "(one read-only virsh query per VM in its virt-launcher pod, needs create on pods/exec)")
    a.add_argument("--drivers-csv", help="CSV with namespace,vm,driver_name,driver_version[,driver_date]")
    a.add_argument("--prometheus", help="Prometheus URL of Rancher Monitoring")
    a.add_argument("--prometheus-token-file", help="file containing a bearer token")
    a.add_argument("--window", default="24h", help="metrics window, e.g. 24h")
    a.add_argument("--config", help="YAML file overriding thresholds")
    a.add_argument("--cluster-name", help="name shown in the report (default: cluster); also used, "
                                          "when given, to filter a cluster column in --drivers-csv")
    a.add_argument("--out", required=True, help="output directory")
    m = sub.add_parser("merge", help="combine report.json files of several clusters into one report")
    m.add_argument("reports", nargs="+", help="report.json files written by audit (or merge)")
    m.add_argument("--out", required=True, help="output directory")
    return p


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
                       drivers_csv=args.drivers_csv, prometheus_url=args.prometheus, prometheus_token=token,
                       window=args.window, collect_guest_drivers=args.collect_guest_drivers,
                       progress=DriverProgress())
    for w in caught:
        print("warning: %s" % w.message, file=sys.stderr)
    write_reports(args.out, result)
    cluster = result.clusters[0]
    print("%d VMs, %d findings, report in %s/report.html" % (len(cluster.vms), len(cluster.findings), args.out))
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


def main(argv: Optional[List[str]] = None) -> int:
    args = parser().parse_args(argv)
    try:
        return _merge(args) if args.command == "merge" else _audit(args)
    except HarvesterReportsError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
