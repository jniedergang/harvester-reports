"""Signature type of guest drivers (whql, attestation, vendor:<name>, unsigned): collector, CSV,
model, report and the DRIVER-NOT-WHQL rule."""
import os
import re
import subprocess

import pytest

from harvester_reports import AuditResult, audit, render_csv, render_html
from harvester_reports.config import DEFAULTS
from harvester_reports.drivers import load_driver_csv, normalise_driver, parse_guest_devices
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.fleet_rules import FLEET_BY_ID
from pwsh_runner import PWSH, SKIP_REASON

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "collect-guest-drivers.ps1")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "bundle")
DRIVERS_FIXTURE = os.path.join(ROOT, "tests", "fixtures", "guest-drivers.csv")
WHQL_EKU = "1.3.6.1.4.1.311.10.3.39"
WHQL_EKU_2 = "1.3.6.1.4.1.311.10.3.5"
ATTESTATION_EKU = "1.3.6.1.4.1.311.10.3.5.1"
CODE_SIGNING_EKU = "1.3.6.1.5.5.7.3.3"
MS_SIGNER = "Microsoft Windows Hardware Compatibility Publisher"
BLOCK = "SUSE Block Driver for Windows"


# --- CSV and model -----------------------------------------------------------------------------

def test_csv_signature_column_is_optional(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version,signature\n"
                 "ns,a,%s,2.6.0.24,whql\nns,b,%s,2.6.0.24,vendor:SUSE LLC\nns,c,%s,2.6.0.24,bogus\n"
                 "ns,d,%s,2.6.0.24,ATTESTATION\n" % (BLOCK, BLOCK, BLOCK, BLOCK))
    d = load_driver_csv(str(f))
    assert [d[("ns", v)][0]["signature"] for v in "abcd"] == ["whql", "vendor:SUSE LLC", "", "attestation"]
    old = tmp_path / "old.csv"
    old.write_text("namespace,vm,driver_name,driver_version\nns,a,%s,2.6.0.24\n" % BLOCK)
    assert load_driver_csv(str(old))[("ns", "a")][0]["signature"] == ""


def test_agent_entries_and_old_reports_have_an_empty_signature():
    reply = '{"return":[{"driver-name":"%s","driver-version":"2.6.0.24","id":{"type":"pci","vendor-id":6900,' \
            '"device-id":4162}}]}' % BLOCK
    assert parse_guest_devices(reply)[0]["signature"] == ""
    assert normalise_driver({"name": BLOCK, "version": "1"})["signature"] == ""


def test_drivers_csv_round_trips_the_signature(tmp_path):
    result = audit(bundle=FIXTURE, cluster_name="demo", drivers_csv=DRIVERS_FIXTURE)
    text = render_csv(result)["drivers.csv"]
    assert text.splitlines()[0].endswith(",source,signature")
    out = tmp_path / "drivers.csv"
    out.write_text(text)
    again = load_driver_csv(str(out), cluster_name="demo")
    assert {d["signature"] for ds in again.values() for d in ds} >= {"whql", "attestation", "vendor:SUSE LLC"}
    # and the JSON report keeps it
    doc = result.to_dict()
    vms = AuditResult.from_dict(doc).clusters[0].vms
    assert {d["signature"] for vm in vms for d in vm.drivers} >= {"whql", "attestation", "vendor:SUSE LLC", ""}


# --- rule --------------------------------------------------------------------------------------

def vm(name, drivers, **kw):
    base = dict(namespace="ns", name=name, os_family="windows", running=True, vcpu=2, memory_gib=4, drivers=drivers)
    base.update(kw)
    return VMRecord(**base)


def drv(sig, name=BLOCK, version="2.6.0.24"):
    return {"name": name, "version": version, "date": "", "vendor_id": None, "device_id": None, "source": "csv",
            "signature": sig}


def run(vms):
    return FLEET_BY_ID["DRIVER-NOT-WHQL"].check_fleet(vms, ClusterFacts(), DEFAULTS)


def test_driver_not_whql_finding_pass_and_not_evaluable():
    vms = [vm("whql", [drv("whql"), drv("whql", "SUSE Network Driver for Windows")]),
           vm("attest", [drv("whql"), drv("attestation", "SUSE Network Driver for Windows")]),
           vm("vendor", [drv("vendor:SUSE LLC")]),
           vm("unsigned", [drv("unsigned")]),
           vm("unknown", [drv("")]),
           vm("nodata", []),
           vm("redhat", [drv("attestation", "Red Hat VirtIO Ethernet Adapter")]),
           vm("linux", [], os_family="linux")]
    findings, counts = run(vms)
    assert {f.target for f in findings} == {"ns/attest", "ns/vendor", "ns/unsigned"}
    detail = next(f.detail for f in findings if f.target == "ns/attest")
    assert "SUSE Network Driver for Windows 2.6.0.24: attestation" in detail and "Block" not in detail
    assert counts == {"pass": 3, "finding": 3, "na": 2}  # whql, redhat (no VMDP), linux / unknown, nodata


def test_driver_not_whql_rule_is_documented():
    rule = FLEET_BY_ID["DRIVER-NOT-WHQL"]
    assert rule.severity == "info"
    assert "/preserve_net_params" in rule.fix
    assert "https://www.suse.com/download/suse-vmdp/" in rule.references


# --- report ------------------------------------------------------------------------------------

def _drivers_panel(html):
    return html[html.index("id='p-drivers'"):html.index("<!--/p-drivers-->")]


def test_drivers_tab_shows_signatures_with_a_legend():
    html = render_html(audit(bundle=FIXTURE, cluster_name="demo", drivers_csv=DRIVERS_FIXTURE))
    panel = _drivers_panel(html)
    assert re.search(r"<th(?: [^>]*)?>signature</th>", panel)
    assert "<td>vendor:SUSE LLC</td>" in panel
    assert re.search(r"whql \d+, attestation \d+", panel)
    assert "class='legend'" in panel and "WHQL" in panel and "attestation" in panel
    assert '"vendor:SUSE LLC"' in html  # VM panel data


def test_no_signature_legend_without_signature_data(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version\ndemo,win-dc01,%s,2.6.0.24\n" % BLOCK)
    html = render_html(audit(bundle=FIXTURE, cluster_name="demo", drivers_csv=str(f)))
    assert "class='legend'" not in _drivers_panel(html)


# --- collector ---------------------------------------------------------------------------------

def _script():
    with open(SCRIPT, encoding="ascii") as fh:
        return fh.read()


def test_collector_header_has_the_signature_column():
    assert "device_id,signature'" in _script()
    for value in ("whql", "attestation", "vendor:", "unsigned", WHQL_EKU, ATTESTATION_EKU):
        assert value in _script()
    assert "Get-AuthenticodeSignature" in _script()


def _function(name):
    m = re.search(r"(?ms)^function %s\b.*?\n\}\n" % re.escape(name), _script())
    assert m, name
    return m.group(0)




@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_signature_classification_with_powershell(tmp_path):
    constants = "\n".join(l for l in _script().splitlines() if re.match(r"^\$(Whql|Attestation)Eku|^\$Microsoft", l))
    cases = [  # (status, EKUs, signer, expected), as measured on the VMDP 2.5.5.3 packages
        ("Valid", [WHQL_EKU, WHQL_EKU_2], MS_SIGNER, "whql"),
        ("Valid", [ATTESTATION_EKU], MS_SIGNER, "attestation"),
        ("Valid", [WHQL_EKU, ATTESTATION_EKU], MS_SIGNER, "attestation"),  # a future cert carrying both
        ("Valid", [CODE_SIGNING_EKU], "SUSE LLC", "vendor:SUSE LLC"),
        ("NotSigned", [], "", "unsigned"),
        ("HashMismatch", [WHQL_EKU], MS_SIGNER, "unsigned"),
        ("Valid", [CODE_SIGNING_EKU], MS_SIGNER, ""),
    ]
    body = "".join("Write-Output ('[' + (Get-SignatureType '%s' @(%s) '%s') + ']')\n"
                   % (s, ",".join("'%s'" % e for e in ekus), signer) for s, ekus, signer, _ in cases)
    script = tmp_path / "classify.ps1"
    script.write_text("Set-StrictMode -Version 2.0\n" + constants + "\n" + _function("Get-SignatureType") + body)
    os.chmod(script, 0o644)
    result = subprocess.run(PWSH(str(script)), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["[%s]" % c[3] for c in cases]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_collector_parses_with_powershell(tmp_path):
    assert "\n'@" not in _script()
    probe = tmp_path / "parse.ps1"
    probe.write_text("$src = @'\n" + _script() + "\n'@\n$errors = $null\n"
                     "[void][System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$errors)\n"
                     "if ($errors.Count -gt 0) { $errors | Out-String | Write-Output; exit 1 }\nWrite-Output ok\n")
    os.chmod(probe, 0o644)
    result = subprocess.run(PWSH(str(probe)), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0 and result.stdout.strip() == "ok", result.stdout + result.stderr


def test_driver_rules_agree_that_a_guest_reboot_is_not_a_vm_restart():
    from harvester_reports.rules.base import all_rules
    rules = {r.id: r for r in all_rules()}
    assert rules["DRIVER-NOT-WHQL"].restart is rules["DRIVER-OUTDATED"].restart is False
