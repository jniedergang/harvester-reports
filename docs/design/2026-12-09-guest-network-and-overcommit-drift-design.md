# harvester-reports 0.10.0: guest network adapter settings and stale overcommit ratio, design

Date: 2026-12-09. Status: approved (decisions 2, 4, 5, 6 A of 09/12/2026), implemented on
2026-12-09 for 0.10.0 (see "Implementation notes" at the end for the differences and the
real-environment checks still open). The host data from the
supportconfig planned for 0.10.0 (iostat, mpstat, kernel taint, rpm, CPU mitigations) moves to
0.11.0 (decision 1 B).

## Why

Guest network: on a Windows fleet migrated from VMware, raising the Receive Buffer setting of the
guest network adapter from its default (256) to 4096 shortened a nightly batch by 1.5 hours. The
operator wants to see, across the whole cluster, the current value per Windows VM and adapter, the
adapters left at the default, and those where raising it is most likely to help.

Neither Harvester nor the guest agent exposes adapter advanced properties: `guest-get-devices`
(the only agent command the live mode runs) returns PCI drivers only. Reading them live would need
`guest-exec`, which runs code in every guest and leaves the read-only principle; ruled out
(decision 5 A). The only source is the guest-side collector, which already runs in the guests
(Ansible, GPO) for the driver signatures, and changes nothing.

Stale overcommit ratio: the Harvester mutating webhook computes the requests of a VM from its limits
and the overcommit-config setting (`requests = limits x 100 / ratio`, for cpu and memory) only when
the VM is created or its limits change. Changing the setting later does not touch existing VMs: a
cluster where memory overcommit was lowered to stop host pressure still runs the old VMs with the
old, smaller reservation, and nothing shows it.

## Changes

### Guest network adapters

- `scripts/collect-guest-drivers.ps1`: new optional parameter `-NicOutFile <path>`. When given, it
  also writes one CSV row per network adapter of a virtio NIC (VEN_1AF4) or emulated NIC (e1000,
  e1000e, rtl8139) with:

      namespace,vm,adapter,mac,model,driver_name,driver_version,keyword,display_name,value,default,min,max

  one row per advanced property of interest (receive buffers, transmit buffers, RSS, RSS queues,
  offloads). Read with `Get-NetAdapter` and `Get-NetAdapterAdvancedProperty -AllProperties`;
  `default`, `min`, `max` come from the adapter itself (`DefaultRegistryValue`,
  `NumericParameterMinValue`, `NumericParameterMaxValue`), not from a table in the tool, so a driver
  version with another range is read as it is. Same UTF-8 output and `-NoHeader` rules as the
  drivers CSV. The drivers CSV is unchanged (older loaders keep working).
- Keywords, measured on 09/12/2026 on a lab Server 2025 VM (official VMDP 2.5.5.3, pvvxnet
  2.6.1.51 WHQL, and the Microsoft inbox e1000 driver 8.4.13.0), `Get-NetAdapterAdvancedProperty
  -AllProperties` gives `DefaultRegistryValue`, `NumericParameterMinValue` and
  `NumericParameterMaxValue` for numeric properties, so ranges are read, not hard-coded:
  - SUSE VMDP virtio-net (pvvxnet, "SUSE Network Driver for Windows"): `NumRcb` "Receive Buffers"
    (INF default 256, min 256, max 4096); also `LinkSpeed` (default 1000, display only, SUSE/vmdp#5),
    `*NumRssQueues` (default 16), `*RSS`, `*LsoV2IPv4`, `*LsoV2IPv6`, and `*NdisPoll` (only in the
    Server2022-25-Win11 build; the 2016/2019 binary has no such property, so its absence is not a
    finding). A VMDP upgrade without `/preserve_net_params` resets `NumRcb` and `LinkSpeed` to their
    defaults: the report makes that visible after an upgrade.
  - Red Hat virtio-win netkvm (seen on Server 2025 guests): different keywords (`*ReceiveBuffers`
    or `Init.MaxRxBuffers` depending on the version); read from its INF before mapping, never assumed.
  - Intel e1000 inbox driver: `*ReceiveBuffers` (default 256, 80 to 2048), `*TransmitBuffers`
    (default 512, 80 to 2048).
  - A new virtio adapter on a PCI slot used before reuses the Windows device instance and keeps the
    previous advanced settings (seen in the lab: `NumRcb` 4096 on a just-added adapter), so the
    value alone does not tell who set it.
  - Emulated e1000 / e1000e / rtl8139: listed in the table for completeness, but not evaluated by
    the new rule; the problem there is the emulated NIC itself (existing rule `HW-EMULATED-NIC`).
  The keyword to "receive buffers" mapping is the only table in the tool; an unknown keyword is
  shown raw, never guessed.
- CLI and API: `--guest-nics-csv <path>` / `audit(..., guest_nics_csv=...)`, loaded like `--drivers-csv`
  (namespace and vm keys, cluster column optional, formula prefix undone). Model: `VmRecord.guest_nics` (`nics` already holds the interfaces of the VM spec)
  (list of adapter dicts, `None` when not collected) and `guest_nics_reason`; `to_dict` / `from_dict`
  additive, `schema_version` stays 1. Bundle and live modes alone give `guest_nics = None` with the reason
  "guest network settings come from the guest collector (--guest-nics-csv)".
- Report, Guest drivers tab, new section "Network adapters": a fleet summary (adapters per model
  and driver, count per receive buffer value, how many at default and how many at maximum) and a
  per VM table (adapter, model, driver version, receive and transmit buffers as `value / max`, RSS),
  sortable and filterable like the other tables. CSV export `guest-nics.csv` and JSON key `guest_nics`.
- New rule `WIN-NIC-RX-BUFFERS` (Windows VMs, virtio adapters): finding when the receive buffers
  of an adapter are below the maximum the adapter reports. Severity info; warning when the same VM also has
  `MET-RX-DROPS` above its threshold (packets dropped towards the guest in the Prometheus window),
  which is the case where raising the buffers is most likely to help. na without collector data for
  the VM, or when the adapter does not report the property; pass when every adapter is at its
  maximum. Detail names the adapter, value, maximum and the drops when known. Fix: raise Receive
  Buffers (Device Manager, adapter Advanced tab, or `Set-NetAdapterAdvancedProperty -RegistryKeyword
  <kw> -RegistryValue <max>`; the adapter resets briefly). References: SUSE VMDP documentation, the
  driver vendor documentation for the keyword. The rule text says what the report cannot know: a
  higher value costs guest non-paged memory and is only worth it under load. Evidence is mixed:
  repeated lab runs (12/2026) showed no confirmed gain, while one operator measured a nightly
  batch 1.5 hours faster after raising it with other changes (VMDP update, CPU settings). Hence info
  by default and warning only with measured drops, never a blanket "set 4096 everywhere".
  Multi-queue interaction (repeated lab campaign, 3 passes, 8 queues, real multi-flow traffic):
  raising `NumRcb` from 256 to 1024 robustly increased drops, as if the buffers were split across
  queues. So on a VM with `networkInterfaceMultiqueue: true` the rule never escalates to warning and
  never recommends the maximum: the detail says multi-queue is on and the fix is to compare with 256
  under load. Escalation with drops applies to single-queue VMs only.
- `MET-RX-DROPS` fix text points to `WIN-NIC-RX-BUFFERS` for Windows guests.

### Stale overcommit ratio

- New rule `VM-OVERCOMMIT-STALE` (info, all VMs with cpu or memory limits): the ratio
  `limits / requests` of the VM differs from the current overcommit-config value for cpu or memory
  (tolerance for rounding, resource quantities parsed as elsewhere). Detail: "memory reserved at
  1/1.5 of the limit (150 %), the cluster setting is now 100 %". A ratio higher than the setting
  means the VM reserves less than the cluster now intends (host memory pressure risk); lower means it
  reserves more than needed. na when overcommit-config is not readable or the VM has no limits; pass
  when both match. Fix: touching the limits re-runs the webhook (for example set the same CPU and
  memory again from the UI, or change and restore them); a restart alone does not. Fleet rollup
  counts VMs per ratio.
- Webhook semantics, read in harvester/harvester `pkg/webhook/resources/virtualmachine/mutator.go`
  (identical in v1.8.2, v1.9.0 and v1.9.1) and checked on a single-node lab cluster (1.9.1, overcommit cpu 1600 /
  memory 150: every VM with limits matched) on 09/12/2026:
  - expected cpu request = `limits.cpu` in milli x 100 / cpu ratio (integer division); expected
    memory request = `limits.memory` x 100 / memory ratio, rounded down to a MiB (4Gi at 150 % gives
    2730Mi);
  - recomputed only on create, or on update when cpu or memory limits change, the
    `harvesterhci.io/reservedMemory` annotation changes, dedicated CPU is toggled, or the VM has (or
    gains or loses) host devices or GPUs; nothing re-applies a changed setting to existing VMs;
  - exceptions, never stale: dedicated CPU placement (requests = limits for cpu and memory); host
    devices or GPUs (memory request = guest memory = limit minus reserved memory; seen in the lab on a
    VM with a USB device passed through); VMs without limits (na).
  The rule compares the actual requests with these expected values (tolerance: 1 MiB, 1 millicore)
  and reports the implied ratio for each resource that differs.

## Testing

- PowerShell: the NIC part of the collector against mocked `Get-NetAdapter` /
  `Get-NetAdapterAdvancedProperty` objects in the `mcr.microsoft.com/powershell` container (skipped
  when absent), PowerShell 5.1 compatible syntax; one real run on the lab VM (output kept outside
  the repo, synthetic fixture derived from it).
- Python: CSV loader (columns, missing optional columns, formula prefix, unknown keyword kept raw),
  model round trip, report section (escaping, readable without JS), CSV/JSON export, rule
  finding / warning with drops / pass / na, overcommit rule with synthetic VMs at 100, 150, 200 %
  and the na cases. Full suite also with `-W error`, browser tests with Playwright.
- Real data check: live on the lab cluster (expected: no finding, the passthrough VM excluded) and on
  a real fleet bundle (outputs outside the repo) for the overcommit rule;
  the NIC part needs a collector run on a real fleet (outputs outside the repo).

## Implementation notes (0.10.0)

- `guest-nics.csv` written by the report has a leading `cluster` column, like `drivers.csv`, so a
  multi-cluster export can be given back with `--cluster-name` filtering; the collector's own file
  has no such column (the loader accepts both).
- The collector reads every adapter of `Get-NetAdapter -Physical` plus any virtio or emulated
  adapter found by PnPDeviceID; a physical adapter of another kind (passthrough) is listed with model
  `other` and never evaluated. MAC addresses are normalised to the `52:54:00:...` form on load.
- `WIN-NIC-RX-BUFFERS`: a VM whose adapters are all non-virtio passes (nothing in scope); a virtio
  adapter whose receive buffers have no numeric maximum is not judged, and a VM with no judged
  adapter is not evaluable rather than passing.
- `VM-OVERCOMMIT-STALE`: the detail reads "memory request 2Gi for a limit of 4Gi, computed at
  200 %; the cluster setting is now 150 % (expected 2730Mi): the VM reserves less than the cluster
  now intends". A resource with a limit but no request is not compared (missing data, not a
  finding). The fleet line is emitted only with two stale VMs or more (with one it would repeat
  the VM's own finding). The fix needs a VM restart for the new requests to reach the pod, so the
  rule is marked as needing a restart. Checked on 09/12/2026: lab cluster live (1.9.1, memory
  150 %): no finding, the VM with a passed-through device excluded; a real fleet bundle where the
  memory setting had been lowered after VM creation: most VMs flagged, confirmed independently.
- Collector run on the lab Windows VM (Server 2025, VMDP 2.5.5.3, Windows PowerShell 5.1) on
  09/12/2026: NIC rows as expected for pvvxnet and e1000, drivers CSV unchanged; the rule gives pass
  at NumRcb 4096 and an info finding at 256. Not done: a collector run on a real fleet.
