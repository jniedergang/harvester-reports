"""Static checks of the guest-side PowerShell collector (no PowerShell needed to run them)."""
import os
import re
import subprocess

import pytest

from harvester_reports.drivers import REQUIRED_COLUMNS, load_driver_csv
from pwsh_runner import PWSH, SKIP_REASON

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts",
                      "collect-guest-drivers.ps1")
HEADER = "namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id,signature"


def _text():
    with open(SCRIPT, "rb") as fh:
        raw = fh.read()
    # Windows PowerShell 5.1 reads a file without BOM in the ANSI code page: keep it ASCII
    assert all(b < 128 for b in raw), "non-ASCII byte in the PowerShell script"
    return raw.decode("ascii")


def test_header_matches_the_csv_loader(tmp_path):
    text = _text()
    assert "'%s'" % HEADER in text
    assert set(REQUIRED_COLUMNS) <= set(HEADER.split(","))
    sample = tmp_path / "d.csv"
    sample.write_text(HEADER + "\nprod,app01,SUSE Block Driver for Windows,2.6.0.24,2026-10-19,0x1af4,0x1042,whql\n")
    entry = load_driver_csv(str(sample))[("prod", "app01")][0]
    assert entry["date"] == "2026-10-19" and entry["signature"] == "whql"
    assert entry["vendor_id"] == 0x1af4 and entry["device_id"] == 0x1042


def test_parameters_and_quickstart_are_documented():
    text = _text()
    for name in ("Namespace", "VmName", "OutFile", "NoHeader"):
        assert "[string]$%s" % name in text or "[switch]$%s" % name in text, name
        assert ".PARAMETER %s" % name in text, name
    assert "Quickstart" in text and "--drivers-csv" in text


def test_script_is_read_only():
    text = _text().lower()
    for verb in ("set-item", "remove-", "new-item", "invoke-expression", "iex ", "start-process", "restart-",
                 "stop-", "invoke-webrequest", "invoke-restmethod", "pnputil", "set-cim", "invoke-cimmethod",
                 "add-content", "out-file"):
        assert verb not in text, verb
    assert "win32_pnpsigneddriver" in text


def test_balanced_braces_and_parentheses():
    code = re.sub(r"<#.*?#>", "", _text(), flags=re.S)
    code = re.sub(r"'[^']*'", "''", code)
    for open_, close in ("{}", "()", "[]"):
        assert code.count(open_) == code.count(close), open_ + close


def _roles(name):
    import yaml
    path = os.path.join(os.path.dirname(SCRIPT), os.pardir, "examples", name)
    with open(path, encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if d and d["kind"] in ("ClusterRole", "Role")]


def test_guest_driver_rbac_example_adds_only_pods_exec():
    (role,) = _roles("rbac-guest-drivers.yaml")
    assert role["rules"] == [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create", "get"]}]


def test_readonly_rbac_example_still_grants_no_exec():
    for role in _roles("rbac-readonly.yaml"):
        for rule in role["rules"]:
            assert not any("exec" in r for r in rule["resources"])
            assert "create" not in rule["verbs"]


def _rbac_path():
    return os.path.join(os.path.dirname(SCRIPT), os.pardir, "examples", "rbac-guest-drivers.yaml")


def test_guest_driver_rbac_binds_a_namespaced_rolebinding_by_default():
    """The active binding is a namespaced RoleBinding: exec is granted only where the VMs to audit
    run, not cluster-wide."""
    import yaml
    with open(_rbac_path(), encoding="utf-8") as fh:
        docs = [d for d in yaml.safe_load_all(fh) if d]
    assert [d["kind"] for d in docs] == ["ClusterRole", "RoleBinding"]
    binding = docs[1]
    assert binding["metadata"].get("namespace")
    assert binding["roleRef"] == {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                                  "name": "harvester-reports-guest-drivers"}
    assert binding["subjects"][0]["kind"] == "ServiceAccount"


def test_guest_driver_rbac_cluster_role_binding_is_commented_with_a_warning():
    """The cluster-wide alternative is documented but inactive by default (exec in kube-system or
    cattle-system is close to cluster-admin)."""
    with open(_rbac_path(), encoding="utf-8") as fh:
        text = fh.read()
    assert "ClusterRoleBinding" in text
    assert "cluster-admin" in text
    for line in text.splitlines():
        if "kind: ClusterRoleBinding" in line:
            assert line.strip().startswith("#"), "the ClusterRoleBinding must stay commented out"


def test_header_warns_against_shell_redirection_encoding():
    """Windows PowerShell 5.1's `>` / Out-File default to UTF-16LE, which the CSV loader (UTF-8)
    cannot read: the header must steer operators to -OutFile instead."""
    text = _text()
    assert "UTF-16LE" in text
    assert "-OutFile" in text


def _pci_id_pattern():
    text = _text()
    m = re.search(r"'(VEN_[^']+)'", text)
    assert m, "no VEN_/DEV_ HardwareID regex literal found in the script"
    return m.group(1)


def test_hardware_id_pattern_extracts_vendor_and_device_ids():
    pattern = _pci_id_pattern()
    m = re.search(pattern, r"PCI\VEN_1AF4&DEV_1042&SUBSYS_11001AF4&REV_00")
    assert m and m.group(1).lower() == "1af4" and m.group(2).lower() == "1042"
    assert re.search(pattern, r"USB\VID_0000&PID_0000") is None


def _function_source(name):
    m = re.search(r"(?ms)^function %s\b.*?\n\}\n" % re.escape(name), _text())
    assert m, "function %s not found in the script" % name
    return m.group(0)


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_get_pci_ids_parses_vendor_and_device_with_pwsh(tmp_path):
    script = tmp_path / "get-pci-ids.ps1"
    script.write_text(_function_source("Get-PciIds") + (
        "$r = Get-PciIds @('PCI\\VEN_1AF4&DEV_1042&SUBSYS_11001AF4&REV_00')\n"
        "Write-Output ($r.VendorId + ',' + $r.DeviceId)\n"
        "$n = Get-PciIds @('USB\\VID_0000&PID_0000')\n"
        "Write-Output ($n.VendorId + ',' + $n.DeviceId)\n"))
    os.chmod(script, 0o644)
    result = subprocess.run(PWSH(str(script)), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["0x1af4,0x1042", ","]
