"""The network adapter part of the guest collector (-NicOutFile, 0.10.0).

Static checks run everywhere; the behaviour checks run the script in PowerShell against mocked
Get-NetAdapter / Get-NetAdapterAdvancedProperty / Get-CimInstance (skipped without pwsh)."""
import os
import re
import subprocess

import pytest

from pwsh_runner import PWSH, SKIP_REASON

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts",
                      "collect-guest-drivers.ps1")
NIC_HEADER = "namespace,vm,adapter,mac,model,driver_name,driver_version,keyword,display_name,value,default,min,max"


def _text():
    with open(SCRIPT, encoding="ascii") as fh:
        return fh.read()


def test_nic_header_and_parameter_are_documented():
    text = _text()
    assert "'%s'" % NIC_HEADER in text
    assert "[string]$NicOutFile" in text
    assert ".PARAMETER NicOutFile" in text
    assert "--guest-nics-csv" in text
    assert "Get-NetAdapterAdvancedProperty" in text and "-AllProperties" in text


def test_nic_keyword_list_is_the_documented_one():
    m = re.search(r"(?m)^\$NicKeywords = @\((.*)\)$", _text())
    assert m
    keywords = re.findall(r"'([^']+)'", m.group(1))
    assert keywords == ["NumRcb", "LinkSpeed", "*ReceiveBuffers", "*TransmitBuffers", "MaxRxBuffers",
                        "Init.MaxRxBuffers", "*RSS", "*NumRssQueues", "*LsoV2IPv4", "*LsoV2IPv6", "*NdisPoll",
                        "*JumboPacket", "MTU"]


# mocks: a virtio adapter (VMDP pvvxnet), an emulated e1000, a hidden software adapter (excluded), a
# virtio adapter whose name holds wildcard characters, a virtio adapter and a physical passthrough NIC
# whose advanced properties cannot be read (one row with an empty keyword each, no abort)
MOCKS = r"""
$global:nicCalls = 0
function New-Prop([string]$Kw, [string]$Display, $Value, $Default, $Min, $Max) {
    $o = [ordered]@{ RegistryKeyword = $Kw; DisplayName = $Display; RegistryValue = @($Value); DefaultRegistryValue = $Default }
    if ($null -ne $Min) { $o['NumericParameterMinValue'] = $Min; $o['NumericParameterMaxValue'] = $Max }
    return [PSCustomObject]$o
}
function Get-NetAdapter {
    param([switch]$Physical)
    $global:nicCalls++
    $all = @(
        [PSCustomObject]@{ Name = 'Ethernet'; MacAddress = '52-54-00-12-34-56'; PnPDeviceID = 'PCI\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01\3&1'; DriverDescription = 'SUSE Network Driver for Windows'; DriverVersionString = '2.6.1.51'; Virtual = $false },
        [PSCustomObject]@{ Name = 'Ethernet 2'; MacAddress = '52-54-00-AA-BB-CC'; PnPDeviceID = 'PCI\VEN_8086&DEV_100E&SUBSYS_11001AF4&REV_03\3&2'; DriverDescription = 'Intel(R) PRO/1000 MT Network Connection'; DriverVersionString = '8.4.13.0'; Virtual = $false },
        [PSCustomObject]@{ Name = 'Loopback'; MacAddress = ''; PnPDeviceID = 'ROOT\NET\0000'; DriverDescription = 'Software Loopback'; DriverVersionString = '10.0'; Virtual = $true },
        [PSCustomObject]@{ Name = 'Ethernet [3]'; MacAddress = '52-54-00-00-00-03'; PnPDeviceID = 'PCI\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01\3&3'; DriverDescription = 'SUSE Network Driver for Windows'; DriverVersionString = '2.6.1.51'; Virtual = $false },
        [PSCustomObject]@{ Name = 'Broken'; MacAddress = '52-54-00-00-00-04'; PnPDeviceID = 'PCI\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01\3&4'; DriverDescription = 'SUSE Network Driver for Windows'; DriverVersionString = '2.6.1.51'; Virtual = $false },
        [PSCustomObject]@{ Name = 'Passthrough'; MacAddress = '0C-42-A1-00-00-01'; PnPDeviceID = 'PCI\VEN_15B3&DEV_1018&SUBSYS_0\4&1'; DriverDescription = 'Some Vendor Adapter'; DriverVersionString = '1.0'; Virtual = $false }
    )
    if ($Physical) { return @($all | Where-Object { -not $_.Virtual -and $_.Name -ne 'Ethernet 2' }) }
    return $all
}
function Get-NetAdapterAdvancedProperty {
    param([string]$Name, [switch]$AllProperties)
    if (-not $AllProperties) { throw 'expected -AllProperties' }
    switch ($Name) {
        'Ethernet' { return @(
            (New-Prop 'NumRcb' 'Receive Buffers' '4096' '256' 256 4096),
            (New-Prop 'LinkSpeed' 'Link Speed' '10000' '1000' $null $null),
            (New-Prop '*RSS' 'Receive Side Scaling' '1' '1' $null $null),
            (New-Prop '*NumRssQueues' 'Maximum Number of RSS Queues' '16' '16' 1 32),
            (New-Prop '*PriorityVLANTag' 'Priority, VLAN' '3' '3' $null $null),
            (New-Prop 'MTU' 'MTU, bytes' '1500' '1500' 576 61426)) }
        'Ethernet 2' { return @(
            (New-Prop '*ReceiveBuffers' 'Receive Buffers' '256' '256' 80 2048),
            (New-Prop '*TransmitBuffers' 'Transmit Buffers' '512' '512' 80 2048),
            (New-Prop '*JumboPacket' 'Jumbo Packet' '1514' '1514' $null $null)) }
        # only the escaped name matches: an unescaped wildcard name would fall to the default
        'Ethernet `[3`]' { return @((New-Prop 'numrcb' 'Receive Buffers' '1024' '256' 256 4096)) }
        default { throw 'cannot read the advanced properties' }
    }
}
function Get-CimInstance { param([string]$ClassName) return @() }
"""

VIRTIO = "prod,app01,%s,%s,virtio,SUSE Network Driver for Windows,2.6.1.51,"
INTEL = "prod,app01,Ethernet 2,52-54-00-AA-BB-CC,e1000,Intel(R) PRO/1000 MT Network Connection,8.4.13.0,"
ETH = VIRTIO % ("Ethernet", "52-54-00-12-34-56")
EXPECTED = [
    NIC_HEADER,
    # one row with an empty keyword per adapter, before its properties: an adapter whose properties
    # cannot be read is still known to exist (WIN-NIC-RX-BUFFERS then says na, not pass)
    ETH + ",,,,,",
    ETH + "NumRcb,Receive Buffers,4096,256,256,4096",
    ETH + "LinkSpeed,Link Speed,10000,1000,,",
    ETH + "*RSS,Receive Side Scaling,1,1,,",
    ETH + "*NumRssQueues,Maximum Number of RSS Queues,16,16,1,32",
    ETH + "MTU,\"MTU, bytes\",1500,1500,576,61426",
    INTEL + ",,,,,",
    INTEL + "*ReceiveBuffers,Receive Buffers,256,256,80,2048",
    INTEL + "*TransmitBuffers,Transmit Buffers,512,512,80,2048",
    INTEL + "*JumboPacket,Jumbo Packet,1514,1514,,",
    VIRTIO % ("Ethernet [3]", "52-54-00-00-00-03") + ",,,,,",
    VIRTIO % ("Ethernet [3]", "52-54-00-00-00-03") + "numrcb,Receive Buffers,1024,256,256,4096",
    VIRTIO % ("Broken", "52-54-00-00-00-04") + ",,,,,",
    "prod,app01,Passthrough,0C-42-A1-00-00-01,other,Some Vendor Adapter,1.0,,,,,,",
]


def _run(tmp_path, args, tail):
    """Run the whole collector with the mocks, then the tail (PowerShell) to print what it wrote."""
    src = _text()
    assert "\n'@" not in src
    wrapper = tmp_path / "run.ps1"
    wrapper.write_text("$ErrorActionPreference = 'Stop'\n" + MOCKS + "$src = @'\n" + src + "\n'@\n"
                       "[System.IO.File]::WriteAllText('/tmp/c.ps1', $src)\n"
                       "& /tmp/c.ps1 " + args + "\n" + tail)
    os.chmod(wrapper, 0o644)
    result = subprocess.run(PWSH(str(wrapper)), capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    # warnings go to the host (stdout here): keep them apart from the data lines
    lines = result.stdout.splitlines()
    warnings = [l for l in lines if "WARNING:" in l]
    return "\n".join(l for l in lines if "WARNING:" not in l), warnings


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_nic_out_file_rows_filter_and_empty_ranges(tmp_path):
    out, warnings = _run(tmp_path, "-Namespace prod -VmName app01 -OutFile /tmp/d.csv -NicOutFile /tmp/n.csv",
               "$b = [System.IO.File]::ReadAllBytes('/tmp/n.csv')\n"
               "Write-Output ('BOM=' + ($b.Length -ge 3 -and $b[0] -eq 0xEF))\n"
               "Get-Content /tmp/n.csv | Write-Output\nWrite-Output '--'\nGet-Content /tmp/d.csv | Write-Output\n")
    lines = out.splitlines()
    assert len(warnings) == 2 and "Broken" in warnings[0] and "Passthrough" in warnings[1]
    assert lines[0] == "BOM=False"
    sep = lines.index("--")
    assert lines[1:sep] == EXPECTED
    # the drivers CSV is still written as before (header only here: no driver mocked)
    assert lines[sep + 1:] == ["namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id,signature"]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_nic_out_file_without_header(tmp_path):
    out, _ = _run(tmp_path, "-Namespace prod -VmName app01 -NoHeader -OutFile /tmp/d.csv -NicOutFile /tmp/n.csv",
               "Get-Content /tmp/n.csv | Write-Output\n")
    assert out.splitlines() == EXPECTED[1:]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_without_nic_out_file_the_adapters_are_not_read(tmp_path):
    out, _ = _run(tmp_path, "-Namespace prod -VmName app01",
               "Write-Output ('calls=' + $global:nicCalls)\n")
    assert out.splitlines() == ["namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id,signature",
                                "calls=0"]


@pytest.mark.skipif(PWSH is None, reason=SKIP_REASON)
def test_nic_model_from_pnp_device_id(tmp_path):
    m = re.search(r"(?ms)^function Get-NicModel\b.*?\n\}\n", _text())
    assert m
    cases = [("PCI\\VEN_1AF4&DEV_1041&SUBSYS_1", "virtio"), ("PCI\\VEN_1AF4&DEV_1000", "virtio"),
             ("PCI\\VEN_8086&DEV_100E&SUBSYS_0", "e1000"), ("PCI\\VEN_8086&DEV_10D3&SUBSYS_0", "e1000e"),
             ("PCI\\VEN_10EC&DEV_8139&SUBSYS_0", "rtl8139"), ("pci\\ven_1af4&dev_1041", "virtio"),
             ("PCI\\VEN_15B3&DEV_1018", "other"), ("ROOT\\NET\\0000", "other"), ("", "other")]
    script = tmp_path / "model.ps1"
    script.write_text("Set-StrictMode -Version 2.0\n" + m.group(0) + "".join(
        "Write-Output (Get-NicModel '%s')\n" % pnp for pnp, _ in cases))
    os.chmod(script, 0o644)
    result = subprocess.run(PWSH(str(script)), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == [c[1] for c in cases]
