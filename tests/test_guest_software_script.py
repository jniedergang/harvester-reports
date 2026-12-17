"""The guest software part of the guest collector (-SoftwareOutFile, 0.15.0).

Static checks run everywhere; the behaviour checks run the script in PowerShell against mocked
Get-ItemProperty / Get-Service / Get-PnpDevice / Get-CimInstance and a real cloudbase-init.conf in a
temporary directory (skipped without pwsh)."""
import os
import re
import subprocess

import pytest

from pwsh_runner import PWSH, SKIP_REASON

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts",
                      "collect-guest-drivers.ps1")
HEADER = "namespace,vm,kind,name,version,state,detail"
DRIVERS_HEADER = "namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id,signature"


def _text():
    with open(SCRIPT, encoding="ascii") as fh:
        return fh.read()


def test_header_and_parameter_are_documented():
    text = _text()
    assert "'%s'" % HEADER in text
    assert "[string]$SoftwareOutFile" in text and ".PARAMETER SoftwareOutFile" in text
    assert "--guest-software-csv" in text
    for needle in ("WOW6432Node", "VMTools", "cloudbase-init", "metadata_services", "Get-PnpDevice", "15AD"):
        assert needle in text, needle


def test_a_32_bit_powershell_restarts_in_the_64_bit_one():
    # HKLM:\SOFTWARE and $env:ProgramFiles are redirected in a 32-bit process on 64-bit Windows
    text = _text()
    assert "Is64BitOperatingSystem" in text and "sysnative\\WindowsPowerShell" in text
    assert "ProgramW6432" in text


def test_the_software_part_only_reads():
    m = re.search(r"(?ms)^function Get-SoftwareRows\b.*?\n\}\n", _text())
    assert m
    body = m.group(0)
    for verb in ("Set-", "Remove-", "New-Item", "Stop-", "Start-", "Restart-", "Invoke-", "Disable-", "Enable-",
                 "Out-File", "Add-Content", "pnputil"):
        assert verb not in body, verb


# mocks: VMware Tools (64-bit view), cloudbase-init in both views (one row only) with its install location
# pointing at a temporary conf file, an unrelated program, both services, and four PnP devices of which
# two VMware ones are not present (one reported only through Status, like Windows before Server 2016)
MOCKS = r"""
$global:softwareCalls = 0
$global:noSoftware = $false
$global:pnpFails = $false
$global:registryFails = $false
$global:serviceFails = $false
function Get-ItemProperty {
    [CmdletBinding()]
    param([string[]]$Path)
    $global:softwareCalls++
    if ($global:registryFails) { Write-Error 'Requested registry access is not allowed.'; return }
    if ($global:noSoftware) { return @() }
    if (@($Path).Count -ne 2 -or $Path[1] -notmatch 'WOW6432Node') { throw 'expected the 64 and 32 bit keys' }
    return @(
        [PSCustomObject]@{ DisplayName = 'VMware Tools'; DisplayVersion = '12.1.5.20735119' },
        [PSCustomObject]@{ DisplayName = 'Cloudbase-Init 1.1.6'; DisplayVersion = '1.1.6.0'; InstallLocation = '/tmp/cbi/' },
        [PSCustomObject]@{ DisplayName = 'Cloudbase-Init 1.1.6'; DisplayVersion = '1.1.6.0'; InstallLocation = '/tmp/cbi/' },
        [PSCustomObject]@{ DisplayName = 'Some, Other Program'; DisplayVersion = '1.0' },
        [PSCustomObject]@{ SystemComponent = 1 }
    )
}
function Get-Service {
    [CmdletBinding()]
    param([string]$Name)
    if ($global:serviceFails -and $Name -eq 'VMTools') { throw 'Access is denied' }
    if ($global:noSoftware) {
        Write-Error -Message "Cannot find any service with service name '$Name'." -ErrorId NoServiceFoundForGivenName
        return
    }
    switch ($Name) {
        'VMTools' { return [PSCustomObject]@{ Name = 'VMTools'; Status = 'Running'; StartType = 'Automatic' } }
        'cloudbase-init' { return [PSCustomObject]@{ Name = 'cloudbase-init'; Status = 'Stopped'; StartType = 'Manual' } }
    }
}
function Get-PnpDevice {
    [CmdletBinding()]
    param()
    if ($global:noSoftware) { return @() }
    if ($global:pnpFails) { throw 'PnP unavailable' }
    return @(
        [PSCustomObject]@{ FriendlyName = 'vmxnet3 Ethernet Adapter'; Class = 'Net'; InstanceId = 'PCI\VEN_15AD&DEV_07B0&SUBSYS_07B015AD&REV_01\FF5650'; Present = $false; Status = 'Unknown' },
        [PSCustomObject]@{ FriendlyName = 'VMware SVGA 3D'; Class = 'Display'; InstanceId = 'PCI\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00\3&1'; Present = $true; Status = 'OK' },
        [PSCustomObject]@{ FriendlyName = 'VMware PVSCSI Controller'; Class = 'SCSIAdapter'; InstanceId = 'PCI\VEN_15AD&DEV_07C0&SUBSYS_07C015AD&REV_02\FF5651'; Status = 'Unknown' },
        [PSCustomObject]@{ FriendlyName = 'Red Hat VirtIO Ethernet Adapter'; Class = 'Net'; InstanceId = 'PCI\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01\3&2'; Present = $false; Status = 'Unknown' }
    )
}
function Get-CimInstance { param([string]$ClassName) return @() }
"""

CONF = ("[DEFAULT]\n# metadata_services=cloudbaseinit.metadata.services.ovfservice.OvfService\n"
        "username=Admin\nmetadata_services=cloudbaseinit.metadata.services.vmwareguestinfoservice."
        "VMwareGuestInfoService,\n  cloudbaseinit.metadata.services.nocloudservice.NoCloudConfigDriveService\n"
        "logdir=C:\\\\Logs\n")

EXPECTED = [
    HEADER,
    "prod,app01,,,,,",
    "prod,app01,program,VMware Tools,12.1.5.20735119,,",
    "prod,app01,program,Cloudbase-Init 1.1.6,1.1.6.0,,",
    "prod,app01,service,VMTools,,Running,Automatic",
    "prod,app01,service,cloudbase-init,,Stopped,Manual",
    "prod,app01,config,metadata_services,,set,\"cloudbaseinit.metadata.services.vmwareguestinfoservice."
    "VMwareGuestInfoService,cloudbaseinit.metadata.services.nocloudservice.NoCloudConfigDriveService\"",
    "prod,app01,ghost_device,vmxnet3 Ethernet Adapter,,Net,PCI\\VEN_15AD&DEV_07B0&SUBSYS_07B015AD&REV_01\\FF5650",
    "prod,app01,ghost_device,VMware PVSCSI Controller,,SCSIAdapter,PCI\\VEN_15AD&DEV_07C0&SUBSYS_07C015AD&REV_02\\FF5651",
]


def _run(tmp_path, args, tail, conf=CONF, mocks=MOCKS):
    src = _text()
    assert "\n'@" not in src
    wrapper = tmp_path / "run.ps1"
    setup = "New-Item -ItemType Directory -Force -Path /tmp/cbi/conf | Out-Null\n"
    if conf == "DIR":  # a directory where the file should be: Get-Content fails
        setup += ("Remove-Item -Force -ErrorAction SilentlyContinue /tmp/cbi/conf/cloudbase-init.conf\n"
                  "New-Item -ItemType Directory -Force -Path /tmp/cbi/conf/cloudbase-init.conf | Out-Null\n")
    elif conf is not None:
        setup += "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue /tmp/cbi/conf/cloudbase-init.conf\n"
        setup += "[System.IO.File]::WriteAllText('/tmp/cbi/conf/cloudbase-init.conf', @'\n%s\n'@)\n" % conf
    else:
        setup += "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue /tmp/cbi/conf/cloudbase-init.conf\n"
    wrapper.write_text("$ErrorActionPreference = 'Stop'\n" + mocks + setup + "$src = @'\n" + src + "\n'@\n"
                       "[System.IO.File]::WriteAllText('/tmp/c.ps1', $src)\n"
                       "& /tmp/c.ps1 " + args + "\n" + tail)
    os.chmod(wrapper, 0o644)
    result = subprocess.run(PWSH(str(wrapper)), capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()
    return [l for l in lines if "WARNING:" not in l], [l for l in lines if "WARNING:" in l]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_software_out_file_rows(tmp_path):
    lines, warnings = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                           "$b = [System.IO.File]::ReadAllBytes('/tmp/s.csv')\n"
                           "Write-Output ('BOM=' + ($b.Length -ge 3 -and $b[0] -eq 0xEF))\n"
                           "Get-Content /tmp/s.csv | Write-Output\nWrite-Output '--'\n"
                           "Get-Content /tmp/d.csv | Write-Output\n")
    assert warnings == []
    assert lines[0] == "BOM=False"
    sep = lines.index("--")
    assert lines[1:sep] == EXPECTED
    assert lines[sep + 1:] == [DRIVERS_HEADER]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_software_out_file_without_header_and_without_conf_line(tmp_path):
    lines, _ = _run(tmp_path, "-Namespace prod -VmName app01 -NoHeader -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                    "Get-Content /tmp/s.csv | Write-Output\n", conf="[DEFAULT]\nusername=Admin\n")
    assert lines[0] == "prod,app01,,,,,"
    assert "prod,app01,config,metadata_services,,not set," in lines


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_conf_file_missing(tmp_path):
    lines, _ = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                    "Get-Content /tmp/s.csv | Write-Output\n", conf=None)
    assert "prod,app01,config,metadata_services,,no file," in lines


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_nothing_found_writes_the_collected_row_only(tmp_path):
    lines, _ = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                    "Get-Content /tmp/s.csv | Write-Output\n", mocks=MOCKS + "$global:noSoftware = $true\n")
    assert lines == [HEADER, "prod,app01,,,,,"]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_a_failing_pnp_listing_keeps_the_other_rows(tmp_path):
    broken = MOCKS + "$global:pnpFails = $true\n"
    lines, warnings = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                           "Get-Content /tmp/s.csv | Write-Output\n", mocks=broken)
    # a marker row, so the ghost device rule says na instead of pass
    assert lines == EXPECTED[:-2] + ["prod,app01,unavailable,ghost_device,,,PnP unavailable"]
    assert len(warnings) == 1 and "PnP" in warnings[0]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_a_missing_get_pnpdevice_writes_a_marker(tmp_path):
    # Windows Server 2012 R2 has no PnpDevice module
    gone = MOCKS + "Remove-Item function:Get-PnpDevice\n"
    lines, _ = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                    "Get-Content /tmp/s.csv | Write-Output\n", mocks=gone)
    lines = lines[lines.index(HEADER):]  # the long warning wraps over several lines
    assert lines[:-1] == EXPECTED[:-2]
    assert lines[-1].startswith("prod,app01,unavailable,ghost_device,,,") and "Get-PnpDevice" in lines[-1]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_unreadable_registry_service_and_conf_write_markers(tmp_path):
    broken = MOCKS + "$global:registryFails = $true\n$global:serviceFails = $true\n"
    lines, warnings = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                           "Get-Content /tmp/s.csv | Write-Output\n", mocks=broken)
    assert lines[:5] == [HEADER, "prod,app01,,,,,",
                         "prod,app01,unavailable,program,,,Requested registry access is not allowed.",
                         "prod,app01,unavailable,service,,VMTools,Access is denied",
                         "prod,app01,service,cloudbase-init,,Stopped,Manual"]
    assert len(warnings) == 2
    # cloudbase-init.conf exists but cannot be read
    lines, warnings = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                           "Get-Content /tmp/s.csv | Write-Output\n", conf="DIR")
    marker = [l for l in lines if ",metadata_services," in l]
    assert len(marker) == 1 and marker[0].startswith("prod,app01,unavailable,config,,metadata_services,")
    assert any("cloudbase-init.conf" in w for w in warnings)


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_absent_services_are_not_markers(tmp_path):
    lines, warnings = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -SoftwareOutFile /tmp/s.csv",
                           "Get-Content /tmp/s.csv | Write-Output\n", mocks=MOCKS + "$global:noSoftware = $true\n")
    assert lines == [HEADER, "prod,app01,,,,,"] and warnings == []


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_without_software_out_file_nothing_is_read(tmp_path):
    lines, _ = _run(tmp_path, "-Namespace prod -VmName app01", "Write-Output ('calls=' + $global:softwareCalls)\n")
    assert lines == [DRIVERS_HEADER, "calls=0"]
