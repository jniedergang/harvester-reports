#!/usr/bin/env python3
"""Regenerate the README screenshots (docs/images/*.png) from the committed demo fixtures only.

Report tabs: tests/demo_report.py (fixture bundle with its synthetic host files, fake node-exporter
answers + tests/fixtures/guest-drivers.csv, and its Forbidden variant for the Collection tab), rendered with render_html and captured with Playwright
at 1440x900. Terminal images: real runs of `access create` and `setup` in a pty against the fake
kubectl of tests/fake_kubectl.py, shown in an HTML terminal mock. Not part of the package.

Usage: python3 scripts/screenshots.py   (needs Playwright with Chromium; Linux/macOS for the pty)
"""
import html
import os
import pty
import re
import select
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]
OUT = os.path.join(ROOT, "docs", "images")
VIEWPORT = {"width": 1440, "height": 900}


def run_pty(argv, answers, work):
    """Run harvester-reports in a pty, answering each prompt (a line ending with "] " or ": ")."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(work)
        env = {"PATH": os.path.join(work, "bin") + os.pathsep + os.environ.get("PATH", os.defpath),
               "HOME": "/home/operator", "TERM": "xterm", "COLUMNS": "110", "LINES": "60", "PYTHONPATH": ROOT}
        os.execve(sys.executable, [sys.executable, "-m", "harvester_reports.cli"] + argv, env)
    out, queue, mark = b"", list(answers), 0
    while True:
        ready, _, _ = select.select([fd], [], [], 30)
        if not ready:
            break
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        if queue and len(out) > mark and (out.endswith(b"] ") or out.endswith(b": ")):
            time.sleep(0.05)
            os.write(fd, (queue.pop(0) + "\n").encode())
            mark = len(out) + 1
    os.waitpid(pid, 0)
    return out.decode(errors="replace").replace("\r\n", "\n")


def workdir(**state):
    import fake_kubectl
    import test_access
    work = tempfile.mkdtemp(prefix="audit-")
    state.setdefault("token", test_access.TOKEN)
    fake_kubectl.install(os.path.join(work, "bin"), **state)
    for name, text in (("admin.yaml", "fake"), ("ca.crt", "-----BEGIN CERTIFICATE-----\n")):
        with open(os.path.join(work, name), "w") as fh:
            fh.write(text)
    return work


def transcripts():
    import test_setup
    access = workdir(vm_namespaces=["prod", "sap"], realistic=True,
                     existing=["serviceaccount/default/harvester-reports", "clusterrole//harvester-reports-readonly"])
    setup = workdir(vm_namespaces=["demo"], realistic=True, objects=test_setup.objects(),
                    server="https://rancher.example.test/k8s/clusters/c-m-7xk2p")
    try:
        cmd = ["access", "create", "--admin-kubeconfig", "./admin.yaml", "--guest-drivers"]
        yield ("access-create.png", "harvester-reports access create", False,
               "$ harvester-reports " + " ".join(cmd) + "\n" + run_pty(cmd, ["y"], access))
        answers = ["", "./admin.yaml", "https://172.16.3.100:6443", "./ca.crt", "y", "", "", "y", "", "demo", "", ""]
        yield ("setup.png", "harvester-reports setup", True, "$ harvester-reports setup\n" + run_pty(["setup"], answers, setup))
    finally:
        shutil.rmtree(access, ignore_errors=True)
        shutil.rmtree(setup, ignore_errors=True)


def terminal_html(text, title, prompts):
    body = html.escape(text.rstrip("\n"))
    body = re.sub(r"\x1b\[1m(.*?)\x1b\[0m", r"<b>\1</b>", body)
    body = re.sub(r"^(\$ .*)$", r"<span class='cmd'>\1</span>", body, flags=re.M)
    body = re.sub(r"(\[(?:y/N|Y/n)\] )(\S*)$", r"\1<span class='in'>\2</span>", body, flags=re.M)
    if prompts:  # answers typed after a "question: " prompt (setup only)
        body = re.sub(r"((?:\]|\)|lifetime|report|directory|address|kubeconfig): )(\S+)$",
                      r"\1<span class='in'>\2</span>", body, flags=re.M)
    body = re.sub(r"^(\s+)(ok)(\s)", r"\1<span class='ok'>\2</span>\3", body, flags=re.M)
    body = re.sub(r"(All \d+ checks passed\.)", r"<span class='ok'>\1</span>", body)
    return ("<!doctype html><meta charset='utf-8'><style>body{margin:0;background:#e9eeec;padding:24px;"
            "display:inline-block}.win{background:#0c1f1b;border-radius:10px;box-shadow:0 8px 30px rgba(0,0,0,.25);"
            "overflow:hidden;display:inline-block}.bar{background:#1d332e;padding:9px 14px;color:#9fb5ae;"
            "font:13px sans-serif}.bar i{display:inline-block;width:11px;height:11px;border-radius:50%%;"
            "margin-right:6px;background:#e5675a}.bar i+i{background:#e8b04b}.bar i+i+i{background:#5cbf6b;"
            "margin-right:14px}pre{margin:0;padding:14px 18px 18px;color:#d8e4e0;"
            "font:13.5px/1.45 'DejaVu Sans Mono',monospace;white-space:pre}b{color:#7fe0a8}"
            ".cmd{color:#fff;font-weight:bold}.in{color:#ffd479}.ok{color:#7fe0a8}</style>"
            "<div class='win'><div class='bar'><i></i><i></i><i></i>%s</div><pre>%s</pre></div>"
            % (html.escape(title), body))


def main():
    from playwright.sync_api import sync_playwright
    from harvester_reports import render_html
    from demo_report import demo_result

    tmp = tempfile.mkdtemp(prefix="hr-shots-")
    pages = {"demo": demo_result(), "forbidden": demo_result(forbidden=True)}
    for name, result in pages.items():
        with open(os.path.join(tmp, name + ".html"), "w", encoding="utf-8") as fh:
            fh.write(render_html(result))
    shots = [  # (file, page, hash, full page[, colour scheme, element selector])
        ("report-problems.png", "demo", "", False),
        ("report-summary.png", "demo", "#tab=summary", False),
        ("report-upgrade.png", "demo", "#tab=upgrade", False),
        ("report-findings.png", "demo", "#tab=findings&rule=HW-EMULATED-NIC", False),
        ("report-vms.png", "demo", "#tab=vms", False),
        ("report-vm-panel.png", "demo", "#tab=vms&vm=demo%2Fwin-legacy", False),
        ("report-hosts.png", "demo", "#tab=hosts", False),
        ("report-host-panel.png", "demo", "#tab=hosts&host=node-b", False),
        ("report-drivers.png", "demo", "#tab=drivers", True),
        ("report-cluster.png", "demo", "#tab=cluster", False),
        ("report-collection.png", "forbidden", "#tab=collection", True),
        # 0.12.0 views (an element only when a selector is given) and the dark theme
        ("report-heatmap.png", "demo", "#tab=findings", False, "light", ".view:has(table.heat)"),
        ("report-capacity-timeline.png", "demo", "#tab=hosts", False, "light", "[data-scope='0']:has(svg.timeline)"),
        ("report-summary-dark.png", "demo", "#tab=summary", False, "dark", None),
        ("report-hosts-dark.png", "demo", "#tab=hosts", False, "dark", None),
    ]
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            for png, title, prompts, text in transcripts():
                path = os.path.join(tmp, png + ".html")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(terminal_html(text, title, prompts))
                page = browser.new_page(viewport={"width": 1000, "height": 600})
                page.goto("file://" + path)
                page.locator(".win").screenshot(path=os.path.join(OUT, png))
                page.close()
                print("wrote docs/images/" + png)
            contexts = {scheme: browser.new_context(viewport=VIEWPORT, color_scheme=scheme) for scheme in ("light", "dark")}
            pages_by_scheme = {scheme: ctx.new_page() for scheme, ctx in contexts.items()}
            for png, name, fragment, full, *rest in shots:
                scheme, selector = (rest + ["light", None])[:2]
                page = pages_by_scheme[scheme]
                page.goto("file://%s/%s.html%s" % (tmp, name, fragment))
                page.wait_for_timeout(300)
                if "rule=" in fragment:
                    page.evaluate("window.scrollTo(0, 0)")
                if selector:
                    page.locator(selector).first.screenshot(path=os.path.join(OUT, png))
                else:
                    page.screenshot(path=os.path.join(OUT, png), full_page=full)
                print("wrote docs/images/" + png)
            browser.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
