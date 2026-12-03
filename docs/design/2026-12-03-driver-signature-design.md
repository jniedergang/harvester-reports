# harvester-reports 0.7.0: signature type of guest drivers, design

Date: 2026-12-03. Status: approved (decision 1 A).

## Why

The SUSE VMDP Community ISO and the official (WHQL) package of the same release ship drivers with
the same name, version and DriverVer date (2.5.5.3: pvvxblk 2.6.0.24, 10/19/2026), and on Server
2019 / 2022 / 2025 the same signer name ("Microsoft Windows Hardware Compatibility Publisher").
They differ by the signature type of the catalog: measured on the two packages (02/12/2026):
- Community, Server2019-Win10 and Server2022-25-Win11: attestation signing, leaf certificate EKU
  1.3.6.1.4.1.311.10.3.5.1 (Windows Hardware Driver Attested Verification), issuer "Microsoft
  Windows Third Party Component CA 2014".
- Official package, all OS folders: WHQL, leaf EKU 1.3.6.1.4.1.311.10.3.39 (Windows Hardware Driver
  Extended Verification) and 1.3.6.1.4.1.311.10.3.5, issuer "... Third Party Component CA 2012".
- Community, Server2016: signed by "SUSE LLC" (Sectigo Public Code Signing CA EV R36), not by
  Microsoft (refused with Secure Boot on Server 2016).
The guest agent (guest-get-devices) only returns name, version and date: only the guest-side
collector can tell them apart.

## Changes

- scripts/collect-guest-drivers.ps1: new column `signature` with values `whql`, `attestation`,
  `vendor:<signer CN>` (for example `vendor:SUSE LLC`), `unsigned`, or empty when it cannot be
  determined. Method (read-only): for each driver, find its package in the driver store
  (Win32_PnPSignedDriver InfName -> Get-WindowsDriver -Online or the DriverStore FileRepository
  folder that holds that INF), take the catalog file (.cat) named in the INF, run
  Get-AuthenticodeSignature on it and classify the SignerCertificate EnhancedKeyUsageList:
  contains 1.3.6.1.4.1.311.10.3.39 -> whql; contains 1.3.6.1.4.1.311.10.3.5.1 -> attestation;
  signer is not "Microsoft Windows Hardware Compatibility Publisher" -> vendor:<CN>; status not
  Valid / no signature -> unsigned. Keep PowerShell 5.1 compatible; no change on the guest.
- CSV loader: optional `signature` column (absent in older files: empty). Model: driver entry key
  `signature` (default empty), to_dict/from_dict compatible. drivers.csv gets the column.
- Report: Guest drivers tab shows the signature type (per version in the synthesis: count per
  signature type; per VM in the table) with a short legend.
- New rule `DRIVER-NOT-WHQL` (info, Windows VMs): a VMDP driver whose signature is known and is not
  `whql` (attestation or vendor-signed or unsigned); na when the signature is unknown (agent data
  or old CSV). Fix: install the official SUSE VMDP package from suse.com (WHQL), keeping network
  settings (`setup.exe ... /preserve_net_params`). Reference: https://www.suse.com/download/suse-vmdp/
  and Microsoft attestation signing docs.

## Testing

- Classification logic unit-tested in PowerShell where possible (pwsh in a container, e.g.
  mcr.microsoft.com/powershell, skipped when unavailable) with certificate EKU lists from the
  measurement above; Python side tests for the CSV column, model, report and rule (finding / pass /
  na). Live check on a lab Windows VM with the official package (expected `whql`) when the lab is on.
