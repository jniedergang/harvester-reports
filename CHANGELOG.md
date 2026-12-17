# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/): MAJOR for incompatible CLI or output changes
(removed or renamed CSV columns or JSON keys); MINOR for new rules, options, CSV columns appended at
the end and new JSON keys; PATCH for fixes.

## [0.15.0] - unreleased

**Upgrading: re-apply the read-only role** (`kubectl apply -f examples/rbac-readonly.yaml`, or
`harvester-reports access create` again): it gains `get, list` on `jobs` (API group `batch`). Only the Jobs of
`harvester-system` are read, trimmed to name, upgrade labels, `spec.suspend`, conditions and start time. With the
older role the audit still works; the suspended pre-drain Job check is then skipped.

### Upgrade rules

- New optional kind `SystemJob`: the Jobs of `harvester-system` (bundle
  `namespaced/harvester-system/batch/v1/jobs.yaml`, live `get jobs.batch -n harvester-system`).
- `UPGRADE-STALLED`: a pre-drain Job of the upgrade in progress with `spec.suspend: true`, not already complete or
  failed, is critical whatever its age. The Harvester controller only reacts to a complete or failed Job, so the upgrade waits forever; the fix
  text says to set `spec.suspend` back to false on the same Job and never to delete it (it is not recreated).
- New rule `UPGRADE-PAUSE-NOT-APPLIED` (warning, Upgrade tab): while an upgrade is in progress, `upgrade-config`
  in manual mode (with no `pauseNodes`, or naming at least one existing node; `pauseNodes` is ignored in auto
  mode) on an upgrade without the `harvesterhci.io/node-upgrade-pause-map` annotation, or a `shutdownVMOnMigrationFailure` that differs from the
  `harvesterhci.io/shutdown-vm-on-migration-failure` annotation. The setting is read only when the upgrade
  starts. The slim Upgrade object keeps that second annotation.
- `LONGHORN-MULTIPLE-ACTIVE-ENGINES` also reports a stray migration engine (target `longhorn/stray-engines`): a
  volume with more than one engine, one of them inactive, stopped, without a node, not being deleted and older
  than `longhorn_stray_engine_min_minutes` (new config key, 10), while no migration is requested or running. The live engine upgrade and the migration then wait on each other forever
  (longhorn/longhorn#14798). Critical when the volume `status.currentImage` differs from `spec.image`, a warning
  otherwise. Engines keep `spec.image`, `status.currentImage` and their creation and deletion times, volumes `spec.image` and `status.currentImage`.
- New rule `VM-UEFI-FLASH-SIZE` (warning, critical while an upgrade to 1.9 is in progress, Upgrade tab): a running
  UEFI VM without Secure Boot on a virt-launcher image of `launcher_images_uefi_2mb` (new config key, default the
  SLE 15 SP7 images of Harvester 1.7.x and 1.8.x) runs the 2 MiB OVMF build and cannot live-migrate to the 4 MiB
  firmware of a 1.9 launcher (harvester/harvester#12313). A launcher pod that mounts a volume on `/usr/share/OVMF`
  (injected firmware) is noted in that finding, or is an info finding on a newer launcher.
- New rule `VM-EFI-PERSISTENT-NVRAM` (warning): a VM with `efi.persistent: true` on one of those launchers keeps an
  NVRAM written for the 2 MiB firmware; after a stop and start on 1.9 the firmware does not boot while the VM
  shows Running. Fix, once the upgrade has deployed the 1.9 KubeVirt: with the VM stopped, delete the NVRAM file
  of its state volume. Both fix texts follow harvester/harvester#12313: a stop and start before that gets the
  same 2 MiB launcher again.
- The virt-launcher pod keeps the image and the volume mount paths of its compute container. `report.json` VM
  records gain `efi_persistent`, `launcher_pod_image` and `launcher_ovmf_mount` (additive).
- `MIGRATION-FAILURE-HISTORY`: failed migration objects older than `migration_failure_max_age_days` that are still
  present, not being deleted and not marked `status.migrationState.completed` give one cluster-level warning
  (target `cluster/virtualmachineinstancemigrations`): the Harvester webhook refuses a change of the
  `kubevirt-migration` setting while such an object exists. The per-VM findings are unchanged. `report.json` VM
  records gain `failed_migration_incomplete_timestamps` (additive).

### Guest software left after a migration from VMware

- Guest collector: `scripts/collect-guest-drivers.ps1 -SoftwareOutFile FILE` also writes, read-only, the
  VMware Tools and cloudbase-init programs (Uninstall registry keys, 64 and 32 bit), the `VMTools` and
  `cloudbase-init` services, the `metadata_services` line of `cloudbase-init.conf` and the non-present PnP
  devices of PCI vendor `15AD` (columns `namespace,vm,kind,name,version,state,detail`, one row with an empty
  `kind` first, `-NoHeader` applies). A source that cannot be read (no `Get-PnpDevice` before Windows Server
  2016, a registry, service or file error) gives a row of `kind` `unavailable`, so its rule is not evaluable
  rather than a pass; a 32-bit PowerShell on 64-bit Windows runs the script again in the 64-bit one. Without the parameter nothing of it is read. See
  `examples/guest-software.csv` (also in the release zip).
- `--guest-software-csv FILE` (API `audit(..., guest_software_csv=...)`), bundle and live: loads that file
  into `VmRecord.guest_software` (with `guest_software_reason` when a VM has none), with the same `cluster`
  column filtering as `--drivers-csv`. `report.json` gains the additive VM fields `guest_software` and
  `guest_software_reason`; a report written before 0.15.0 loads with `None`.
- New rules, Windows VMs only, not evaluable for a VM without rows in the file:
  `GUEST-VMWARE-TOOLS-LEFTOVER` (warning, VMware Tools program or `VMTools` service), `GUEST-CLOUDBASE-INIT`
  (warning, cloudbase-init present while the VM has no cloud-init disk, or its `metadata_services` names a
  VMware or OVF service or no service reading the VM's cloud-init disk; without the line, cloudbase-init's default
  list, which has no NoCloud service), `GUEST-VMWARE-GHOST-DEVICES` (info,
  non-present VMware devices, network adapters first).
- The VM side panel gains a "Guest software" section listing what was found, or why there is no data.

## [0.14.0] - 2026-12-17

**Upgrading: re-apply the read-only role** (`kubectl apply -f examples/rbac-readonly.yaml`, or
`harvester-reports access create` again): it gains `get, list` on `namespaces`. With the older role the audit still
works, and lists the system pods over all namespaces as before.

### Report columns

- VM state in findings: a "VM state" column after Target in the Problems tab (sortable, with a help tooltip)
  and in the affected-targets table of each rule in Findings, from the VM `printableStatus` (Running, Stopped,
  Paused, Migrating...), empty for a target that is not a VM. A "Running VMs only" chip (Running, Migrating or Paused), off by default, next
  to the Problems filters and combined with them. `findings.csv` gains the column `vm_state`, appended at the
  end. `report.json` is unchanged (the state was already in the VM records).
- `report.json` is written without indentation: about a third smaller (4.0 MB to 2.7 MB on a 270-VM cluster);
  the content is the same.
- Chosen VM annotations and labels: `--vm-annotation KEY` and `--vm-label KEY` (repeatable, three keys in
  total at most, each a Kubernetes qualified name, `ConfigError` otherwise), and
  `audit(vm_annotations=[...], vm_labels=[...])`. Only the chosen keys are kept on the VM record. One column
  per key (`annotation: KEY`, `label: KEY`) in the Virtual machines tab, the Problems tab and the
  affected-targets tables, with a help tooltip; columns `annotation:KEY` / `label:KEY` appended at the end of
  `vms.csv` and `findings.csv`. `report.json` gains the additive fields `cluster.vm_metadata_keys` and, per
  VM, `metadata_values`. A merged report shows the union of the keys, in first-seen order. Each value is cut
  at read time at 256 characters followed by an ellipsis; a value of up to 256 characters that is wider
  than its column is cut with an ellipsis in the tables, the full text in the cell title. Keys that hold a
  whole object or guest user data are refused with `ConfigError` (any key ending in
  `last-applied-configuration` or `volumeClaimTemplates`, or whose name contains `userdata`, `user-data`,
  `cloud-init` or `cloudinit`). The `annotation:`/`label:` columns always come last, so a later fixed
  column goes before them: read `vms.csv` and `findings.csv` by header name.
- Upgrade tab: the "not evaluable" state badge uses the same font size and weight as the other states (it
  inherited the smaller, bold severity badge style).

### Sources and rules

- Live mode reads less (review nit N1): the pods of the system namespaces are listed one namespace at a
  time from the namespace names, never every pod of the cluster, and the CRDs are read through kubectl's
  `jsonpath` output (name and the two Helm ownership keys), never their schemas. The read-only role gains
  `get, list` on `namespaces` (re-apply it, or run `harvester-reports access create` again); with the
  older role the namespace list is forbidden and the system pods are listed over all namespaces as before.
- A support bundle without `yamls/` (its collector skipped every resource, for instance when API
  discovery failed right after a cold boot) is audited in a degraded mode instead of stopping with "no
  yamls/ directory found": host files and logs are read and the host checks run, every rule that needs
  cluster objects is not evaluable, the VM list is empty. A banner above the tabs and the Collection tab
  say so and quote the first distinct lines of `bundleGenerationError.log`; the CLI summary adds a
  "degraded mode" line; `report.json` gains `cluster.bundle_incomplete` (additive). The archive must hold
  the `metadata.yaml` or `bundleGenerationError.log` every support bundle has; any other directory or zip
  without `yamls/` still fails with `bundle_no_yamls`.
- **Library users:** `audit(bundle=...)` on a bundle without `yamls/` now returns an `AuditResult` (0 VMs,
  `cluster.bundle_incomplete=True`) instead of raising `SourceError(code="bundle_no_yamls")`; test
  `result.clusters[0].cluster.bundle_incomplete` (or each `ClusterAudit.cluster.bundle_incomplete` of a
  merge) to tell it from an audit of an empty cluster.
- For every bundle, the Collection tab lists the distinct lines of `bundleGenerationError.log` (the
  first 20, each cut at 300 characters), also in `report.json` (`cluster.bundle_generation_errors`,
  `cluster.bundle_generation_errors_total`).
- `SYSTEM-PODS-UNHEALTHY` treats the Longhorn CSI pods (`csi-attacher`, `csi-provisioner`, `csi-resizer`,
  `csi-snapshotter`, `longhorn-csi-plugin`, `longhorn-driver-deployer`) as core components: critical, since
  no volume can be attached without them (the CSI crash loop seen after a cold boot). A pod younger than
  `system_pods_min_age_minutes` (new, 5) that never restarted is left out, being rolled out at capture
  time; system pods now keep their creation time.
- `LONGHORN-REBUILD-STALLED`: the first line counts the replicas stopped while desired running per node
  (the five top nodes, then how many more), next to the volume counts; replicas now keep
  `spec.desireState`.
- `HOST-KERNEL-ERRORS`: the OOM kills kept for a host are counted per pod (memory cgroup pod uid to pod: a
  system pod by namespace and name, a VM's virt-launcher pod by its VM, any other by its uid), the five
  top pods first; qemu kills stay with `VM-QEMU-OOM`, and the line count stays. System pods now keep
  their uid.
- New rule `LONGHORN-HOTPLUG-ORPHAN` (warning): a KubeVirt hotplug attachment pod (`hp-volume-*`) whose
  owner virt-launcher pod is gone or not running, one Pending for longer than
  `longhorn_hotplug_pending_minutes` (new, 10) or Failed while its VM runs, or one mounting a claim that
  no longer exists. The hotplug pods are a new optional kind, `HotplugPod`, read from the pods files of a
  bundle and live with the label selector `kubevirt.io=hotplug-disk` (the role already grants `pods`).
  A pod being deleted is left out, and an owner that stopped (a VM just stopped, the source pod of a
  migration just finished) counts only once stopped for longer than that delay, from its stop time; a gone
  owner only for an attachment pod older than the delay; not evaluable without these times. The quoted
  form of the label is read too.
- `report.json`: `cluster.kinds_count` also counts `LauncherPod`, `PersistentVolumeClaim` and `HotplugPod`.
- `report.json` size: measured on a large real bundle, the VM records are dominated by the host-model CPU
  labels of the launcher node selector and by the disks, both read by rules; no VM field is dropped (the
  keys of `report.json` only ever grow). A test bounds the bytes per VM on a large synthetic cluster.

### Known issues

Built-in table version `2026.12.11`, after a re-check of each entry against the upstream issues and release notes.

- `KI-CVE-2025-1974-INGRESS-NGINX`: affects Harvester before 1.4.3 (was before 1.5.0), fixed in v1.4.3 or v1.5.0:
  1.4.3 ships RKE2 v1.31.7 with the fixed ingress-nginx controller (harvester#7948). The fix text says the
  admission webhook is re-enabled by the upgrade to 1.5.0 only (harvester#7956), by hand after 1.4.3.
- `KI-PCIDEVICE-HOTPLUG-LIBVIRT55`: also affects 1.8.0 (fixed in v1.8.1 by the backport harvester#10371), now
  fixed in v1.7.2 or v1.8.1; title updated.
- `KI-CVE-2026-98432` and `KI-CVE-2026-99999-PWNESCAPE` cite the v1.8.3 release notes;
  `KI-KUBECONFIG-ENDPOINT-REGRESSION` points to the hotfix image on the v1.7.2 release page.
- New `KI-CVE-2024-21626-RUNC` (critical): runc container escape before Harvester 1.2.2, fixed in v1.2.2 or
  v1.3.0 (RKE2 release notes). Version only.
- New `KI-LONGHORN-V2-WORKQUEUE` (warning): kernel workqueue lockups with the Longhorn V2 data engine enabled
  (Longhorn setting `v2-data-engine`), open upstream (harvester#11030), so no `fixed_in`.
- `HOST-MGMT-BRIDGE-MAC-DRIFT`: the rule text says the upstream fix is planned for v1.11.0 (harvester#11260).
- Left out, as no condition of the table can express them precisely: the default disk reserved percentage
  before 1.7.0 (harvester#8200, a feature exposing the setting: the condition would hold on nearly every older
  cluster), a VLAN bridge shown down in the UI when its link state is UNKNOWN (harvester#9140, needs the host
  link states, which no condition reads), the validating webhook panic on VMs without resource limits
  (harvester#12322, needs several per-VM and per-namespace facts together) and the vm-import-controller add-on
  ignoring its storage class (harvester#11576, the add-on values are not collected).

### Not in this release

- `LONGHORN-DISK-MISSING`: no bundle seen so far has a Longhorn disk that is not Ready (every disk of the
  bundles checked, the cold-boot ones included, is Ready), so neither the signal nor the boot-time guard
  against the documented false positive can be validated.
- `HOST-NIC-NAME-UNPINNED`: still no bundle with a NIC inventory (links and NICs are empty on every bundle
  checked), so a missing pin cannot be proven.
- Review nits N3 (`LONGHORN-EXPANSION-ERROR` one pass per cluster) and N4 (`INGRESS-NGINX-LEFTOVER` not
  evaluable with one source unread) were already fixed in 0.13.0.

## [0.13.0] - 2026-12-10

**Upgrading: re-apply the read-only role** (`kubectl apply -f examples/rbac-readonly.yaml`, or
`harvester-reports access create` again). It gains `get, list` on `upgrades.harvesterhci.io`,
`plans.upgrade.cattle.io`, `machines.cluster.x-k8s.io`, `clusters.cluster.x-k8s.io`,
`clusters.fleet.cattle.io`, `bundles.fleet.cattle.io`, `customresourcedefinitions.apiextensions.k8s.io`,
`engines.longhorn.io`, `replicas.longhorn.io`, `volumeattachments.longhorn.io`, `backingimages.longhorn.io`,
`instancemanagers.longhorn.io`, `orphans.longhorn.io`, `backuptargets.longhorn.io`,
`networkfilesystems.harvesterhci.io`, `addons.harvesterhci.io`, `pcideviceclaims.devices.harvesterhci.io`,
`blockdevices.harvesterhci.io`, `resourcequotas`, `helmcharts.helm.cattle.io` and
`ingressclasses.networking.k8s.io`, and the pods of the system namespaces are now listed too. With the older
role these kinds are Forbidden in the Collection tab, the checks that need them are `na`, and the rest of the
audit is unchanged.

### Added

- Upgrade tab, after Summary: a go / no-go verdict per cluster, then one row per rule flagged as an upgrade
  blocker with its state (blocker, to check, OK, partly evaluated, not evaluable), its counts, a link to the
  rule and to the Problems tab filtered on it; at the top, the current Harvester version and the latest
  upgrade (state, versions, node states). A rule with passes next to not evaluable targets or parts is
  "partly evaluated", never OK, and counts with the not evaluable ones in the verdict. Readable without
  JavaScript. Rules gain an `upgrade_blocker` attribute (also in `report.json` rules); among the existing
  rules it is set on `VM-NOT-MIGRATABLE`, `VM-MIGRATION-TARGETS`, `EVICTION-STRATEGY-NONE`,
  `PDB-BLOCKS-DRAIN`, `CLUSTER-N1-HEADROOM`, `LONGHORN-REDUNDANCY` and `MIGRATION-FAILURE-HISTORY`.
- Known issues as data: a YAML table of upstream issues, each tied to version ranges (Harvester, Longhorn,
  RKE2, kernel) and a condition from a closed vocabulary, evaluated like a rule (`KI-*` ids, in Findings,
  Problems and the heatmap). The built-in table ships in the package; `--known-issues FILE` (and
  `audit(known_issues=...)`) replaces it, an invalid entry is skipped and reported (error code
  `known_issues_invalid`). The table used is shown in the Collection tab and recorded in `report.json`
  (`cluster.known_issues`). Schema: `docs/known-issues.md`. 14 entries: `KI-CVE-2025-1974-INGRESS-NGINX`,
  `KI-LH-PROXY-BACKING-IMAGE`, `KI-KVM-NESTED-ENABLED`, `KI-CVE-2026-53359-JANUSCAPE`, `KI-CVE-2026-98432`,
  `KI-CVE-2026-99999-PWNESCAPE`, `KI-PCIDEVICE-HOTPLUG-LIBVIRT55`, `KI-ARM-CPU-PINNING`,
  `KI-VM-DHCP-CONTROLLER-1-6`, `KI-ADDON-VCLUSTER-DEPRECATED`, `KI-KUBECONFIG-ENDPOINT-REGRESSION`,
  `KI-NIC-RENAME-1-7-0` and `KI-CPU-HT-TOPOLOGY-1-9-0` (both upgrade blockers), `KI-NTP-SYNC-STATUS`.
  `KI-KVM-NESTED-ENABLED` does not assume the kernel default: it is not evaluable unless nested is set
  explicitly on the kernel command line or in /etc/modprobe.d.
- Upgrade readiness rules, all cluster rules and upgrade blockers (README "Upgrade readiness rules"):
  `UPGRADE-STALLED`, `CLUSTER-RECONCILE-PAUSED`, `CERT-EXPIRY`, `MANAGEDCHART-NOT-READY`,
  `LONGHORN-EXPANSION-ERROR`, `CRD-ORPHANED-KNOWN`, `HARVESTER-DEV-BUILD`, `SYSTEM-PODS-UNHEALTHY`,
  `INGRESS-NGINX-LEFTOVER` and `UPGRADE-CLEANUP-PENDING`. `UPGRADE-STALLED` gives the upgrade plans the same
  per-node allowance as the upgrade, judges a plan without a `Complete` condition by its `applying` list, and
  is critical when an upgrade in progress is held by nodes paused by the administrator, whatever the pause
  age, naming how long they have been paused at least. `MANAGEDCHART-NOT-READY` leaves out Helm bundles that
  target no cluster.
- Longhorn integrity rules (README "Longhorn integrity"):
  - `LONGHORN-MULTIPLE-ACTIVE-ENGINES` (critical): more than one engine with `spec.active` for a volume.
  - `LONGHORN-ORPHAN-INSTANCE` (warning, critical on a cordoned node or during an upgrade): engine or replica
    processes without their object (instance manager process names against Engine and Replica objects, and
    the Orphan objects of type `engine-instance` and `replica-instance`); critical variant, the
    PodDisruptionBudget of an instance manager on a cordoned node that holds only orphans, a manual
    attachment, or an instance manager of a previous Longhorn version.
  - `LONGHORN-STUCK-MIGRATION` (critical): `status.currentMigrationNodeID` set while no migration is requested.
  - `LONGHORN-STALE-ATTACHMENT-TICKET` (warning, critical when the CSI ticket is unsatisfied): a `longhorn-api`
    ticket on another node than the VM's CSI ticket.
  - `LONGHORN-BACKING-IMAGE-UNHEALTHY` (critical when a VM disk uses the image, warning otherwise): no ready
    copy on any disk; uploaded images flagged as not fetchable again.
  - `LONGHORN-STORAGE-NETWORK-NOT-APPLIED` (warning): Longhorn `status.applied` false on `storage-network` or
    either name of the RWX network setting, or the Harvester `storage-network` / `rwx-network` `configured`
    condition not True, with its age.
  - `BACKUP-TARGET-UNAVAILABLE` (warning): a configured backup target reported unavailable (message without
    URL).
  - `LONGHORN-REBUILD-STALLED` (warning, critical during an upgrade): a replica in ERR or a running replica
    outside the engine replica map while the replacement is stopped, or a rebuild in error. An ERR rebuild
    whose replacement is younger than `longhorn_rebuild_stalled_hours`, or any ERR rebuild while deadlocked
    rebuilds hold the rebuild slots, is listed apart as queued, one severity lower.
  - `LONGHORN-SHAREMANAGER-UNHEALTHY` (warning): a NetworkFilesystem wanted Enabled but Disabled, Disabling,
    Unknown or without an endpoint.
  - `LONGHORN-IM-RESTARTS` (warning, critical on several nodes): recent instance manager restarts (reboots
    left out) and liveness probe failures; not evaluable when no instance-manager pod was read.
  - The first six are upgrade blockers. Each finding names the first `longhorn_detail_max_volumes` (10)
    volumes and counts the rest.
- Host and VM rules (README "Host and VM rules"): `VM-QEMU-OOM`, `PCIDEVICE-CLAIM-ORPHANED`,
  `QUOTA-BLOCKS-MIGRATION` (upgrade blocker), `HOST-MULTIPATH-RISK`, `HOST-MGMT-BRIDGE-MAC-DRIFT`,
  `HOST-SYSTEMD-LEAK`, `HOST-SLOW-DISK-ETCD`, `VMI-STATE-DESYNC`. `VM-QEMU-OOM` keeps qemu kills apart from
  the kills of other processes, and is not evaluable on a host that logged more qemu kills than it keeps.
- Thresholds: `upgrade_stall_hours`, `upgrade_stall_hours_per_node`, `cert_expiry_warn_days`,
  `upgrade_cleanup_grace_hours`, `longhorn_detail_max_volumes`, `longhorn_im_restart_recent_days`,
  `longhorn_rebuild_stalled_hours`, `vm_qemu_oom_repeat`, `host_fs_readonly_recent_days`,
  `host_pid1_rss_warn_mib`, `host_pid1_rss_critical_percent`, `host_mountinfo_lines_warn`,
  `host_systemd_units_critical_percent`, `vmi_desync_minutes` (all in `examples/config.yaml`).
- The new kinds above, read in bundle and live modes as optional kinds and trimmed when read to the fields
  the rules use; `report.json` keeps their counts only (`cluster.kinds_count`), shown in the Collection tab.
  The upgrades and upgrade plans keep the `lastUpdateTime` of their conditions and the plans their
  `harvesterhci.io/upgrade` labels; the upgrades keep the node pause map annotation and the time it was last
  written (from the bundle's managed fields); replicas keep their creation time. Longhorn volumes are kept
  (slim: migration fields, access mode, robustness) for the rules, and the status of the Harvester and
  Longhorn settings (`status.applied`, `status.conditions`); instance managers keep their image and instance
  names, backing images their source type. None of it is written to `report.json`.
- `cluster.upgrade` in `report.json`: the latest Harvester upgrade (name, version, previous version, state,
  in progress, node states counted), `null` when the upgrades were not read.
- `cluster.ssl_certificate`: whether the `ssl-certificates` setting holds a certificate and its expiry date
  (read by a small standard library DER reader; never the certificate or its key).
- Host data from the bundle (additive `HostRecord` fields): OEM kernel arguments and interface name pins,
  management interfaces and links (MAC, master), PID 1 resident memory, mount count, loaded kernel modules
  and module parameters, `kernel_oom_kills`, `kernel_qemu_oom_dropped`, `runtime_erofs`,
  `launcher_sandboxes`, `multipathd_enabled`, `multipath_maps`, `systemd_units`; VM data: `vmi_uid`,
  `launcher_pod_uids`, `vmi_deletion_timestamp`, `vmi_finalizers`, `migration_config`;
  `cluster.orphan_launcher_pods`. The kernel log `kernel_events` gain the `fs_readonly` kind, with the time
  of the last remount per device (`device_last`).

### Changed

- Warning events in `report.json` are aggregated per namespace, kind, reason and object (count, first and
  last times), capped to the 1000 most recent entries, with `warning_events_total` and
  `warning_events_dropped`; the rules still see every event during an audit. A cold-boot bundle wrote
  2.7 MB of events before.
- `HOST-KERNEL-ERRORS` reports read-only filesystems: runtime EROFS errors and recent kernel remounts of a
  host disk are critical (`host_fs_readonly_recent_days`, 30), older remounts and those of devices holding no
  host filesystem (Longhorn volumes mounted for pods) a warning; the read-only root image is never reported.
  It also cross-links the OOM kills that chose a VM's qemu.
- `MIGRATION-FAILURE-HISTORY` explains a failure whose migration ran without auto-converge and post-copy.

### Not in this release

- `HOST-NIC-NAME-UNPINNED`: bundles carry no NIC inventory, and the install-time management interfaces do not
  match the interface pins on real clusters; the 1.7.0 rename is covered by `KI-NIC-RENAME-1-7-0`.
- `LONGHORN-DISK-MISSING`: the host record keeps a Longhorn disk's Ready flag but not its condition reason nor
  its time, so a disk not yet mounted after a boot cannot be told from a removed one.
- `LONGHORN-HOTPLUG-ORPHAN`: the hotplug pods live in VM namespaces, which are not collected.
- Known issue candidates left out: those without a public fixed version or still open upstream, those whose
  condition is not expressible in the closed vocabulary (per-VM fields, setting status, disk size), and those
  that would duplicate a rule (`HOST-MGMT-BRIDGE-MAC-DRIFT`, `PCIDEVICE-CLAIM-ORPHANED`).

## [0.12.0] - 2026-12-10

**Upgrading: re-apply the read-only role** (`kubectl apply -f examples/rbac-readonly.yaml`, or
`harvester-reports access create` again). It gains `get, list` on `ksmtuneds.node.harvesterhci.io`;
with the older role the KSM data is missing (a Forbidden in the Collection tab, the KSM rule `na`)
and the rest of the audit is unchanged.

### Added

- Visual views, drawn in Python as SVG and HTML/CSS so they are present without JavaScript and in
  print, each with a table equivalent: a visual summary (findings by severity as a segmented bar,
  findings by theme as ranked bars, both opening the Problems tab filtered) and a cluster map (one
  bar per host, one segment per running VM sized by memory or vCPU and coloured by its worst
  finding, with the host capacity mark) in the Summary tab; capacity meters per host (vCPU per
  thread, guest memory over allocatable, 15-minute load per thread, Longhorn storage used, each with
  its threshold tick) and an event timeline in the Hosts tab; a rules x hosts heatmap in the
  Findings tab, whose cells open the Problems tab filtered on the rule and the host (shareable link,
  `on=` in the address).
- Event timeline: storage path and iSCSI failures (journal), link downs (journal or kernel log),
  kernel errors and OOM kills (kernel log) and failed migrations, one row per host, one lane and
  one shape per kind, marks grouped per few pixels with their count in the tooltip.
- `HostRecord.event_times` (additive, `None` when no journal or kernel log was read): the sorted
  times of those events, at most 500 per host and kind (the most recent), so `report.json` grows by
  about 60 KiB per host at most.
- Dark theme: follows the system setting, with a switch in the header (remembered in the browser);
  every colour has its own dark step, print is always light.
- Help layer: a tooltip on every rule id (title, severity, scope, first sentence of the rationale),
  column header (meaning, unit, source), severity badge, stat tile, VM and host name, opened on
  hover, keyboard focus or touch, closed with Escape.
- KSM per node from the Harvester `Ksmtuned` objects (`ksmtuneds.node.harvesterhci.io`, read in
  bundle and live modes, an optional kind): `HostRecord` fields `ksm_run`, `ksm_mode`, `ksm_phase`,
  `ksm_shared`, `ksm_sharing`, `ksm_unshared`, `ksm_full_scans`; a KSM row in the host panel; "KSM"
  and "KSM saved MiB" columns in the Hosts tab; `hosts.csv` gains `ksm` and `ksm_saved_mib`
  (appended).
- Rule `HOST-KSM-OFF-OVERCOMMIT` (info): KSM not running on a host while the overcommit-config
  memory ratio is above 100 % or the guest memory of its running VMs exceeds its allocatable memory;
  `na` without Ksmtuned data, and `na` too when the ratio or the guest memory is unknown and
  nothing known shows an overcommit.

### Changed

- `VM-OVERCOMMIT-STALE` fix text, confirmed in a lab (Harvester 1.8.2, KubeVirt 1.7.4): after
  touching the limits, stop and start the VM or use Restart (the restart subresource recreates the
  VMI); a live migration, a Soft Reboot or a reboot inside the guest keeps the old requests; an
  in-place resize of the compute container's memory request is a stopgap that the next migration
  reverts.
- Colours go through tokens (light and dark); the heatmap ramp and the event kind colours were
  checked with a palette validator for both themes. Severity badges and marks use the new
  critical red `#c62d2d` (and its own dark step), so a critical badge looks slightly different
  from 0.11.0 reports.

## [0.11.0] - 2026-12-09

### Added

- Host data from the supportconfig of each node: load averages (`uptime`), a CPU snapshot
  (`mpstat -P ALL`: all CPUs and the busiest CPU in softirq and hardware interrupts), a disk I/O
  snapshot (`iostat -x`, the averages since boot skipped, idle devices left out), the kernel taint
  value and its letters (with the SUSE bit 31, `n`, unsupported module), the loaded modules that are
  not SUSE in-tree (`modinfo` in `modules.txt`, now read: no `intree: Y` line, no signer, or a
  signer that does not name SUSE), the CPU vulnerability statuses, and the package list (`rpm.txt`, now read) with the
  image build date. Columns of `mpstat` and `iostat` are read by name (old and new sysstat).
- `HostRecord` fields (additive, `None` when absent): `load_avg`, `load_at`, `cpu_snapshot`,
  `disk_io_snapshot`, `kernel_tainted`, `kernel_taint_flags`, `modules_checked`,
  `third_party_modules`, `cpu_vulnerabilities`, `os_packages` (count, digest and the kernel,
  microcode, containerd and rke2 versions; the full package list is not written to `report.json`),
  `image_build_date`, `packages_differing` and `packages_differing_count` (packages whose version
  differs from the other nodes, computed when the hosts are built); `ClusterFacts.packages_differing_total`
  (distinct differing packages, counted before the per-host lists are capped).
- Rules `HOST-LOAD-HIGH` (15-minute load per thread, `host_load_per_thread_info` 1.0 and
  `host_load_per_thread_warn` 1.5), `HOST-CPU-SNAPSHOT` (info: iowait, steal, one CPU saturated by
  interrupts), `HOST-DISK-IO-SNAPSHOT` (info: a device above 90 % util with an await above 20 ms),
  `HOST-KERNEL-TAINTED` (warning for D, L, M, B, W; info for module and other taints),
  `HOST-MODULES-THIRD-PARTY` (info), `HOST-CPU-VULNERABLE` (info, factual), and the cluster rules
  `CLUSTER-OS-IMAGE-SKEW` (warning; info when only the microcode differs) and
  `CLUSTER-MITIGATION-SKEW` (info: hosts of the same CPU model with different statuses). New
  thresholds: `host_cpu_snapshot_iowait_percent`, `host_cpu_snapshot_steal_percent`,
  `host_cpu_snapshot_irq_percent`, `host_disk_io_snapshot_util_percent`,
  `host_disk_io_snapshot_await_ms`.
- Report: host panel topics Load and CPU (snapshot), Disk I/O (snapshot), Kernel, CPU
  vulnerabilities and Packages; a "load 15 min / threads" column in the Hosts tab; an OS image
  table per node in the Cluster tab; `hosts.csv` gains `load_1`, `load_5`, `load_15`,
  `load_per_thread`, `kernel_tainted`, `taint_flags`, `image_build_date`, `ucode_intel` and
  `ucode_amd`, appended after the existing columns.

## [0.10.0] - 2026-12-09

### Added

- Guest collector: `scripts/collect-guest-drivers.ps1 -NicOutFile FILE` also writes the advanced
  settings of the guest network adapters (physical, virtio, e1000, e1000e, rtl8139), one row per
  adapter (empty keyword, so an adapter whose properties cannot be read is still listed) and one per
  property of interest (receive and transmit buffers, link speed, RSS, RSS queues, offloads, NDIS
  poll mode, jumbo packet, MTU) with the current value and the default and range declared by the
  driver itself. Read-only; without the parameter the script does exactly what it did before.
- `--guest-nics-csv FILE` (API `audit(..., guest_nics_csv=...)`): loads that file into
  `VmRecord.guest_nics` (with `guest_nics_reason` when a VM has none), with the same `cluster`
  column filtering and formula escape handling as `--drivers-csv`.
- Report: a "Network adapters" part in the Guest drivers tab (adapters per model and driver, receive
  buffer values with how many are at the default and at the maximum, one row per adapter with
  receive and transmit buffers as `value / max`, RSS, RSS queues and VM multi-queue), a
  `guest-nics.csv` export (reloadable with `--guest-nics-csv`) and `guest_nics` in `report.json`.
- Rule `WIN-NIC-RX-BUFFERS` (info): receive buffers of a virtio adapter of a Windows guest below the
  maximum the adapter reports; warning only on a single-queue VM whose measured RX drops are above
  `metrics_rx_drops_warn`; never escalated on a multi-queue VM, where the detail suggests comparing
  with 256 under load.
- Rule `VM-OVERCOMMIT-STALE` (info): VM requests that no longer match what the Harvester webhook
  would compute from the current `overcommit-config` (exact integer arithmetic of the webhook,
  dedicated CPU and host device exceptions; memory hotplug with host devices is not evaluable),
  with a fleet line counting the stale VMs per implied ratio. The fix is to touch the limits and stop
  and start the VM: a live migration keeps the old requests. `VmRecord` gains the exact template quantities (`cpu_limit_milli`, `cpu_request_milli`,
  `memory_limit_bytes`, `memory_request_bytes`, `memory_guest_bytes`) and `host_devices`.

### Changed

- `MET-RX-DROPS` fix text points to `WIN-NIC-RX-BUFFERS` for Windows guests.
- `render_csv` returns a fifth file, `guest-nics.csv` (additive; the other files are unchanged).
  `report.json` VM records gain the 0.10.0 keys above; `schema_version` stays 1 and reports written
  by 0.9.0 load with `guest_nics` set to `None`.

## [0.9.0] - 2026-12-04

### Added

- Report: a Problems tab, the default one when there is a finding: every finding in one table,
  sorted by severity, rule and target, every column sortable, filters by severity, target kind
  (VM, host, cluster, fleet), theme (rule scope) and text, counts that follow the filters, the VM
  or host side panel on a click, the rule's fix on expanding a row; a static table without
  JavaScript, first in print. The Summary severity figures open it pre-filtered
  (`#tab=problems&sev=<severity>`). The Findings tab collapses the rules without findings behind
  "Show rules without findings (N)" (expanded in print and without JavaScript).
- Host data from the supportconfig, read in memory as in 0.8.0: the system journal
  (`messages.txt`: multipathd, iSCSI and kubelet pressure events by kind and UTC day, link downs), the
  filesystems and the D/Z processes of `basic-health-check.txt`, the SMART details of
  `fs-smartmon.txt` and the NIC firmware probe lines (dmesg of `boot.txt`, journal, kernel log).
  `messages.txt` and `boot.txt` are streamed and counted with byte searches, never held;
  `boot.txt` is scanned in its first 16 MiB. Six host rules: `HOST-STORAGE-PATH-EVENTS`,
  `HOST-LINK-FLAPS`, `HOST-NIC-FIRMWARE-SKEW`, `HOST-FS-FULL`, `HOST-DISK-HEALTH`,
  `HOST-STUCK-PROCESSES`, with the configuration keys `host_storage_path_events_warn` (path down
  episodes and iSCSI error events, not lines), `host_storage_events_recent_days` (older journal
  events are graded lower), `host_link_flaps_warn`, `host_fs_warn_percent`, `host_fs_critical_percent`,
  `host_disk_wear_warn_percent`, `host_disk_reallocated_warn`,
  `host_disk_temperature_warn_celsius` and `host_stuck_processes_warn` (supportconfig's own
  processes left out). The host side panel shows the new data. Each part of a
  supportconfig (and the kernel log) is parsed on its own: a part that fails on an unexpected
  layout is recorded as a host files error and leaves only its own data unknown.
- Kubernetes Warning events (live with the field selector `type=Warning`, and from the bundle) and
  PodDisruptionBudgets: events are attached to their VM (VM, VMI, virt-launcher pod, volume claim)
  and host (Node) and shown in the side panels; rules `EVENTS-WARNINGS` (by reason, configuration
  key `events_repeat_warn`) and `PDB-BLOCKS-DRAIN` (KubeVirt migration and Longhorn instance
  manager budgets left out). A bundle holds the events of some namespaces only: the Collection
  tab names them, and the VMs of the others are "not read", not "no event"; without any events
  file `EVENTS-WARNINGS` is not evaluable. The Collection tab also names the namespaces whose
  PodDisruptionBudgets were read (a bundle omits empty lists: a namespace it collected has none
  unless `bundleGenerationError.log` says listing them failed); `PDB-BLOCKS-DRAIN` is not evaluable
  when a VM namespace is not among them or a budget has no status.
- New kinds read (read-only, added to the role of `access create`, to
  `examples/rbac-readonly.yaml` and to `access check`): `events` (core group only: the
  `events.k8s.io` copies of the same objects are not read) and `poddisruptionbudgets.policy`.
  Re-run `access create` (or re-apply the example) to grant them; without them the two rules are
  not evaluable.
- JSON: hosts gain `storage_events`, `link_flaps`, `nic_firmware`, `filesystems`, `smart_disks`,
  `smart_unreadable`, `smart_san`, `smart_logical`, `stuck_processes` and `warning_events`; VMs gain
  `warning_events`; the cluster gains `warning_events`, `event_namespaces`, `pdbs` and
  `pdb_namespaces` (additive: a report written before 0.9.0 loads with them unknown).

### Changed

- `findings.csv` lists the findings in the order of the Problems tab (severity, rule id, target)
  instead of the rule order; its columns are unchanged.

## [0.8.1] - 2026-12-04

### Changed

- `HOST-RESERVED-LOW` says the missing memory reservation is Harvester's default (the installer
  reserves CPU only, allocatable memory equals capacity), links harvester/harvester#12523 and
  #12269, and recommends lowering memory overcommit first; reserving memory by hand is to be checked
  with SUSE support.

## [0.8.0] - 2026-12-03

### Added

- Host analysis: one record per node from the Kubernetes API, the host files of a support bundle
  and Prometheus node-exporter, each value with its source and capture time. Twenty-three rules
  with scope `host`, each from a real incident class: `HOST-CPU-OVERCOMMIT`,
  `HOST-MEM-OVERCOMMIT`, `HOST-RESERVED-LOW`, `HOST-NUMA-FIT` (overallocation);
  `HOST-ISCSI-INITIATOR-DUP`, `HOST-ISCSI-PATHS`, `HOST-MULTIPATH-PROFILE`,
  `HOST-VENDOR-RULES-MISSING`, `HOST-DISK-ERRORS`, `HOST-DISK-SCHEDULER`,
  `LONGHORN-DISK-PRESSURE` (storage); `HOST-MTU`, `HOST-LINK`, `HOST-BOND-DEGRADED`,
  `HOST-NIC-ERRORS` (network); `HOST-CPU-MISMATCH`, `HOST-VERSION-SKEW` (homogeneity);
  `HOST-CLOCKSOURCE`, `HOST-POWER-PROFILE`, `HOST-THP-HUGEPAGES`, `HOST-SWAP`,
  `HOST-KERNEL-ERRORS` (tuning); `HOST-NTP` (time). Missing data is "not evaluable" with the
  missing source named; thresholds are new configuration keys (`host_*`,
  `longhorn_disk_min_available_percentage`).
- `HOST-MULTIPATH-PROFILE` checks the multipath device section against the storage vendor's
  published values; first profile Pure Storage / Everpure FlashArray.
- Support bundle host files: each node's supportconfig archive is read in memory (never
  extracted, unsafe member names refused, sizes capped, only the needed files kept), with its OEM
  file names and categories, kubelet reserved arguments and kernel logs. Node archives nested in
  the bundle (`nodes/<host>.zip`) and extracted node directories are both read.
- Combined mode: `--kubeconfig` and `--bundle` together (library: `audit(kubeconfig=...,
  bundle=...)`): the current state from the API and Prometheus, the host files from the bundle.
  A bundle alone or a kubeconfig alone behave as before.
- Report: a Hosts tab (sortable, filterable), a host side panel (data by topic with source and
  date, findings with their fix), host targets clickable in the findings, hosts in the Summary key
  figures, per-host source availability in the Collection tab, and `hosts.csv`.
- New kinds read (read-only, added to the role of `access create` and to
  `examples/rbac-readonly.yaml`): Longhorn nodes (`nodes.longhorn.io`) and VLAN statuses
  (`vlanstatuses.network.harvesterhci.io`). Re-run `access create` (or re-apply the example) to
  grant them; without them the dependent checks are not evaluable.
- `setup` explains which checks need a support bundle or Prometheus and offers to combine a bundle
  with the first audit.
- Partial error codes `host_files_unreadable`, `host_files_unsafe`, `host_files_too_large`,
  `host_files_no_match`.
- Host file reading is bounded against hostile or oversized bundles: kernel logs are read only
  from regular files (symlinks, FIFOs and devices skipped), up to their recorded size, with a line
  cut every 1 MiB without newline; a supportconfig archive stops after 32 GiB decompressed; GNU
  long name / long link and pax (path, size) headers are applied and negative sizes refused; a
  file above its cap is skipped (`host_files_too_large`) instead of dropping the host's
  supportconfig. A kernel log above 512 MiB is reported, and when the current `kernel.log` was not
  read `HOST-KERNEL-ERRORS`, `HOST-DISK-ERRORS` and `HOST-CLOCKSOURCE` are not evaluable instead
  of passing on rotated logs.
- `HOST-MULTIPATH-PROFILE` reads `/etc/multipath/conf.d/*.conf` drop-ins after
  `/etc/multipath.conf`, as multipathd does.
- `HOST-RESERVED-LOW` uses the tiered kube-reserved formula of GKE and AKS (configuration keys
  `host_reserved_tiers`, `host_reserved_above_percent`; `host_reserved_min_percent` is now a flat
  override, 0 by default). `HOST-DISK-ERRORS` grades by evidence (new key
  `host_disk_io_error_lines_warn`). `HOST-POWER-PROFILE` reads the cpupower driver and both idle
  state formats, and no longer reports powersave under `intel_pstate` alone.
- `HOST-CPU-MISMATCH` compares only nodes labelled `kubevirt.io/schedulable=true` and treats an
  empty CPU model label list as unknown (no false critical on witness nodes); bundle hosts that
  match no node of the cluster are left out of every comparison between hosts; an empty iSCSI
  InitiatorName is a finding.
- Bundle hosts are read by three workers (`HARVESTER_REPORTS_NODE_WORKERS`), nested node zips one
  per worker, archive data released after parsing: a seven-node bundle (638 MB of node zips)
  audits in about 15.5 s with a 400 MB peak, from 18.0 s and 621 MB.
- JSON: hosts gain `kernel_log_incomplete`, `cpufreq_driver`, `kubevirt_schedulable` and
  `in_cluster` (additive).
- Live lab validation (a nested Harvester cluster with Longhorn volumes) found three false
  positives, now fixed. `HOST-ISCSI-PATHS` excludes Longhorn's own per-volume iSCSI target
  (`iqn.2019-10.io.longhorn:*`, a single local session on the node where the volume is attached,
  not a storage-array path) and no longer compares the stale `iscsiadm -m node` records as if they
  were live sessions when sessions cannot be read (named, not graded). `HOST-DISK-ERRORS` names
  the device of an I/O error or "beyond end of device" line when the kernel names it, and excludes
  a device that lsblk reports as a Longhorn volume (model VIRTUAL-DISK) from the count and from
  severity. `HOST-CLOCKSOURCE` reports kvm-clock as information, not a warning, on a host whose
  CPU flags include `hypervisor` (a nested or virtualized host).

### Changed

- `NODE-HYGIENE` ("Node state differences") no longer reports kernel and OS image differences:
  `HOST-VERSION-SKEW` reports them per host, with the kubelet, container runtime and Harvester
  versions. The rule id is kept.
- JSON: `clusters[].cluster.hosts` and `clusters[].cluster.vlan_status` are new keys,
  `cluster.nodes[]` gains `kubelet`, `container_runtime`, `addresses` and `taints`,
  `cluster.vlanconfigs[]` gains `nics` and `node_selector` (additive, `schema_version` stays 1;
  older reports load).

## [0.7.0] - 2026-12-03

### Added

- HTML report in six tabs (Summary, Findings, Virtual machines, Guest drivers, Cluster,
  Collection), for audits of 200+ VMs that no longer fit one long page. Every table sorts by
  column, comparing numbers, quantities, versions (2.6.1.51 after 2.6.1.9) and severities as such;
  the Findings and VM tables have text filters, Findings also severity and scope filters. A rule
  row expands to its rationale, fix and affected VMs.
- VM side panel: clicking a VM opens its hardware summary, its findings grouped by severity with
  their fix, and its guest drivers.
- Collection tab: for each kind, read, forbidden, absent or failed with the message; a `Forbidden`
  gets the RBAC fix and the `kubectl auth can-i` command to check it (re-apply the read-only role,
  or the guest-drivers RoleBinding per namespace), plus guest agent coverage and driver collection
  errors per namespace. Field feedback: Forbidden errors and a missing ClusterRole cost time to
  diagnose.
- Merged reports get a cluster selector that filters every tab.
- The open tab, cluster and VM are kept in the address (`#tab=vms&vm=<namespace>/<name>`): links
  can be shared and the back button works.
- `harvester-reports access create | check | remove`: sets up the read-only audit account from an
  administrator kubeconfig (plan, confirmation, `--yes` required without a terminal), with
  `--guest-drivers` the exec RoleBinding in every namespace that has VMs, writes `audit.yaml`
  (mode 0600, token never printed nor on a command line) and checks every right the audit needs
  (`auth can-i` per kind, `--subresource=exec` per VM namespace, `get secrets` must be `no`, token
  expiry); `remove` deletes everything, idempotent. A Rancher proxy URL is refused without
  `--server https://<VIP>:6443`. Field feedback: the manual steps were adapted wrongly (RoleBindings
  without their ClusterRole, a wrong exec check, a role older than 0.4.0). The Collection tab
  hints and the QUICKSTART now use these commands; the manual steps stay documented.
- `harvester-reports setup`: an interactive first run in five steps (prerequisites, cluster
  connection with Rancher proxy detection and explained TLS, timeout and 401/403 errors, audit
  account through `access create`, rights check with a fix offered for a missing right, first
  audit). Safe defaults (Enter never changes the cluster), explicit `y` before any change, no
  secret printed, a summary of what was changed on Ctrl-C; refuses without a terminal. Field
  feedback: the first run hit Python 3.6, an outdated role, a missing ClusterRole and a wrong exec
  check one after the other.
- Signature type of guest drivers: `scripts/collect-guest-drivers.ps1` writes a `signature` column
  (`whql`, `attestation`, `vendor:<signer>`, `unsigned`, or empty when unknown) from the catalog of
  each driver package, read-only, PowerShell 5.1. The VMDP Community ISO and the official WHQL
  package ship drivers with the same name, version and date: only the catalog signature tells them
  apart. The CSV loader, the driver entries (`signature` key), `drivers.csv` (new last column) and
  the Guest drivers tab (count per signature type for each version, a legend, a column in the
  per-VM table and the VM panel) carry it.
- Rule `DRIVER-NOT-WHQL` (info): a VMDP driver whose signature is known and is not `whql`; not
  evaluable without signature data (guest agent, older CSV).
- `--collect-guest-drivers` shows its progress on stderr (`guest drivers: 57/190`), in place on a
  terminal, one line every 10 % otherwise; the library reports it as the `drivers` step of the
  `progress` callback.

### Changed

- A support bundle whose name has no time stamp (renamed, or an extracted directory) takes its
  capture time from `bundlecreatedat` in its `metadata.yaml`: the Summary said "captured unknown"
  and the age-based rules measured from now.

- The report stays one self-contained file readable without JavaScript (every tab stacked in
  order); the script and stylesheet add about 24 KB and build every node with `textContent`, never
  from report data as markup. Printing shows every tab with details expanded. The file is about
  1.7 times larger on a 200-VM cluster (sort and filter attributes, VM panel data).
- QUICKSTART: re-apply the read-only role after an upgrade (a role from before 0.4.0 answers
  `Forbidden` for the kinds added since).

### Fixed

- `access check`: the guest OS info right is now checked with a `SelfSubjectAccessReview`
  (`kubectl create --validate=false -f - -o json`, parsing `status.allowed`) instead of `kubectl
  auth can-i`, which resolves the resource through API discovery and answers `no` for
  `virtualmachineinstances.subresources.kubevirt.io --subresource=guestosinfo` on Kubernetes 1.36
  (that group only lists the subresource form), even when the right is granted; every other check
  (list per kind, exec, secrets) moved to the same mechanism for one consistent code path.
- Printing the report (or saving it to PDF) no longer shows the VM detail panel and its dark
  backdrop on every page and hides the tab counters: a CSS tie let the print rule meant to reveal
  filtered-out rows also reveal the closed panel.
- `setup`: an interrupt (Ctrl-C) or a failure during account creation no longer claims "nothing was
  changed" when the roles were already applied and `audit.yaml` already written, including when it
  happens during the final rights check that `access create` runs on its own; the summary lists
  what happened and how to undo it. `access check` failing with an error (not just a missing or
  excess right) is now reported like any other failure instead of a raw traceback.
- `access create` without `--guest-drivers` now removes an existing
  `harvester-reports-guest-drivers` RoleBinding instead of leaving it in place silently, and with
  `--guest-drivers` also removes the ones left over from a namespace that no longer has a VM (both
  shown in the plan). `access check` expects exec to be refused everywhere without
  `--guest-drivers`, reporting a leftover right as `TOO WIDE`, and with it checks both verbs
  `kubectl exec` may use (`create` for the classic SPDY transport, `get` for the newer WebSocket
  one), not just the first.
- `scripts/collect-guest-drivers.ps1`: a catalog signature carrying both the attestation and the
  WHQL EKU (a certificate format Microsoft may ship in the future) now classifies as `attestation`,
  the more specific one, instead of `whql`.
- The undo hint printed by `access create` and `setup` (`access remove --admin-kubeconfig ...`)
  includes `--namespace` when it is not `default` and `--context` when one was given; omitting them
  could target the wrong namespace or cluster.
- `access create` and `access remove`: Ctrl-C or end-of-input at the confirmation prompt now exits
  cleanly (no traceback, nothing applied) instead of a raw `KeyboardInterrupt`.
- The report's URL hash router ignores inherited `Object` properties (`#tab=constructor`,
  `#vm=__proto__`) instead of a blank panel or a JavaScript error.

## [0.6.1] - 2026-12-03

### Fixed

- On a Python older than 3.9 (for example the Python 3.6 of SLES 15), `harvester-reports.pyz` now
  stops with a message saying which version is needed and how to run it with a newer interpreter,
  instead of a `ModuleNotFoundError: No module named 'dataclasses'` traceback.
- QUICKSTART: check exec with `auth can-i create pods --subresource=exec` (`pods/exec` names a pod
  called `exec` and always answers no), check that the guest-drivers ClusterRole exists before
  binding it, use the cluster API rather than the Rancher proxy for the ServiceAccount token, add
  the rights check, the guest-side collector and a cleanup step.

### Added

- Releases ship a single download, `harvester-reports-X.Y.Z.zip`: the tool, QUICKSTART, README,
  CHANGELOG, LICENSE, the RBAC and configuration examples, the guest driver collector and a
  `SHA256SUMS` file under one folder (`scripts/build-bundle.sh`, called by `scripts/release.sh`).
  The RBAC examples and the QUICKSTART now say what to adapt before applying them.

## [0.6.0] - 2026-12-02

### Added

- Guest driver collection through the guest agent, opt-in: `--collect-guest-drivers` (library
  `audit(..., collect_guest_drivers=False)`, live only, `ConfigError` with a bundle) runs, for each
  running Windows VM with a connected guest agent (including one whose OS is not yet known: it is
  still queried, a Linux guest then shows up as `guest_drivers_failed`), one fixed read-only query
  in the compute container of its virt-launcher pod (`virsh qemu-agent-command --timeout 10
  <namespace>_<vm> '{"execute":"guest-get-devices"}'`, `virsh list --name` as a fallback, once per
  VM that needs it, to find the domain, its result checked against a plain domain name pattern),
  with the live source's explicit kubeconfig and minimal environment, a timeout per call shorter
  than the read (`get`) timeout by default (30 s, a constant) and at most 8 calls in parallel.
  Nothing runs in the guest OS. The exec runner refuses any other command. Failures are partial
  errors for that VM (new codes `guest_drivers_failed`, and `exec_forbidden`, after which no other
  VM in that namespace is tried; another namespace is still attempted). It needs `pods/exec`,
  granted by the new, separate `examples/rbac-guest-drivers.yaml` (a namespaced `RoleBinding` by
  default, a commented-out cluster-wide `ClusterRoleBinding` as an alternative);
  `examples/rbac-readonly.yaml` stays read-only.
- `scripts/collect-guest-drivers.ps1`: read-only PowerShell 5.1 collector, run in each Windows
  guest, that writes `--drivers-csv` rows (virtio, SUSE and Red Hat drivers from
  `Win32_PnPSignedDriver`, including vendor_id/device_id parsed from the driver's HardwareID), for
  audits without `pods/exec` or from a bundle.
- `--drivers-csv` accepts optional `driver_date`, `vendor_id` and `device_id` columns; with
  `--collect-guest-drivers` the CSV wins for the VMs it lists. A leading `cluster` column (as
  written by `drivers.csv`) filters to `--cluster-name` when given, so a multi-cluster
  `drivers.csv` fed back to one named audit does not cross-apply a VM's drivers to a same-named VM
  in another cluster; a value escaped by `render_csv` against formula injection (a name or version
  starting with `=+-@`) is unescaped back on load.
- Report: a "Guest drivers" HTML section (VMs per driver version against the latest known
  version, mixed versions, a filterable per-VM table, VMs without driver data and why) and a new
  `drivers.csv` (`cluster, namespace, vm, driver_name, driver_version, driver_date, vendor_id,
  device_id, source`), which can be fed back to `--drivers-csv`.
- Model, additive (`schema_version` stays 1): driver entries gain `date`, `vendor_id`,
  `device_id` and `source`; `VMRecord.drivers_reason`; `ClusterFacts.vmdp_latest` (the reference
  the report was checked against). Reports written before 0.6.0 load with defaults.

### Changed

- `DRIVER-MIX` no longer compares drivers of emulated non-virtio devices reported by the guest
  agent (an e1000 NIC driver is out of the VMDP scope) and treats any virtio driver (PCI vendor
  `0x1af4`) not named `SUSE ...` as non-SUSE (QEMU platform devices of vendor `0x1b36`, driven by Microsoft inbox drivers, are ignored); `DRIVER-OUTDATED` reports each driver
  family once per VM instead of once per device, and skips an entry with an empty driver-version
  (it no longer produces a false "X < latest"). A VM with driver data but no VMDP/virtio entry to
  judge is now `na` on both rules instead of a silent `pass`. Both were checked against the real
  driver names of VMDP 2.5.5.3 (`SUSE Block Driver for Windows` and siblings).
- `render_csv` returns a third file, `drivers.csv`.
- `vmdp_latest` default now also covers the other drivers of VMDP 2.5.5.3, the latest official
  release: `SUSE Bus/Balloon Driver` 2.6.0.14, `SUSE SCSI Driver` 1.0.1.18, `SUSE Serial Driver`
  1.0.1.14 (Network 2.6.1.51 and Block 2.6.0.24 unchanged). A config file that sets
  `vmdp_latest` replaces the whole mapping, so list every driver in it.

### Fixed

- Live audits no longer crash on a Windows guest that reports its time zone: KubeVirt's
  `guestosinfo` returns `timezone` as a `"<zone>, <offset>"` string, which 0.5.0 read as a
  mapping (`AttributeError`). Users of 0.5.0 in live mode should upgrade.
- `DRIVER-MIX` no longer reports the Microsoft inbox drivers of QEMU platform devices (vendor
  `0x1b36`: PCI bridges, USB controller) as non-SUSE virtio drivers.

## [0.5.0] - 2026-12-02

### Added

- `WIN-CLOCK-UTC`: warning when a Windows VM has no `spec.domain.clock.timezone` and its guest
  reports a non-zero UTC offset (or none at all, from a bundle or without a connected guest
  agent), since KubeVirt otherwise presents the RTC in UTC and Windows reads it as local time
  until Windows Time corrects it at each boot; also a warning when `clock.timezone` is set but the
  VM's virt-launcher image is known to ship no time zone data, so the setting is silently ignored
  (new threshold `launcher_images_without_tzdata`, default the Harvester 1.9.x sles/16.0 image,
  matched by registry/repository prefix against the VMI status `launcherContainerImageVersion`,
  already read from the VMI object; an unknown image is not assumed to lack it). The documented
  fix is `RealTimeIsUniversal=1` in the guest (a guest reboot only); `clock.timezone` is now the
  alternative, for a launcher image known to carry time zone data. New VM fields `clock_timezone`,
  `launcher_image`, and the live-only `guest_timezone_offset_seconds` / `guest_timezone_zone`
  (from the `guestosinfo` subresource's `timezone` field).

## [0.4.0] - 2026-12-02

### Added

- Data collection for the 0.4.0 rules, live and from a bundle: VM instance migrations,
  persistent volume claims, storage classes, Harvester VM backups, VLAN configs and cluster
  networks, Longhorn volumes and settings (optional: absent Longhorn is not an error), and the
  running virt-launcher pod of each VM, read by label selector and reduced to its scheduling
  fields (never containers or environment). The RBAC example grants `get`/`list` on them.
- A kind whose API group is present in a bundle but has no file is now known to be empty (a
  support bundle omits empty lists), so "no backup" is told apart from "backups not collected".
- New VM fields (runtime state, migration history, memory hotplug state, TPM and Secure Boot,
  input devices, launcher scheduling constraints, backups, resolved disk storage) and cluster
  facts (node labels, readiness and versions, KubeVirt default eviction strategy, selected
  Harvester and Longhorn settings, VLAN config MTUs, capture time); `backup-target` is reduced to
  a boolean, its value (which may hold credentials) is never kept.

- Migration and availability rules: `VM-NOT-MIGRATABLE`, `VM-MIGRATION-TARGETS` (critical with no
  other node able to host the VM, warning with one), `CPU-MODEL-NOT-PORTABLE` (warning, info for
  the implicit host-model on a homogeneous cluster, critical when node CPU labels differ or a
  named model is missing on a node), `EVICTION-STRATEGY-NONE`, `CLUSTER-N1-HEADROOM`,
  `VMI-PAUSED-OR-ERROR`, `MIGRATION-FAILURE-HISTORY`, `UPGRADE-MIGRATION-FAILURE-POLICY` (info,
  warning when non-migratable VMs are running), `VMI-OUTDATED-LAUNCHER`, `VM-RESTART-REQUIRED`.
- Windows and SQL Server rules: `WIN-MEMORY-HOTPLUG-NO-DRIVER` (VMDP has no virtio-mem driver;
  critical when memory was actually hot-added or a `HotMemoryChange` condition is reported; merely
  being open to hotplug is not reported), `WIN-SQL-SOCKET-LIMIT`, `WIN-SQL-64LP-NUMA`,
  `WIN-TPM-NOT-PERSISTENT` (Windows 11 / Server 2025 and later only), `WIN-LEFTOVER-DEVICES`
  (install ISO and VMDP container disk CD-ROMs; the default USB tablet input device is not
  flagged).
- Storage, backup and Longhorn rules: `BACKUP-COVERAGE` (backup target, recent ready backup of
  Longhorn disks, one fleet-level finding for disks on another CSI driver, `csi-driver-config`
  entries), `SNAPSHOT-ACCUMULATION`, `LONGHORN-REDUNDANCY` (single replica, critical for the root
  disk except on a single-node cluster where it is info; degraded or faulted volumes; Longhorn
  settings), `NO-STORAGE-NETWORK`, `DISK-FILESYSTEM-MODE`. New thresholds `backup_max_age_days`
  (7), `snapshot_max_age_days` (30), `snapshot_max_count` (10) and
  `longhorn_min_available_percentage` (10).
- Network and cluster rules: `NET-MTU-CONSISTENCY`, `RUNSTRATEGY-HA-GAP`,
  `CLUSTER-RESILIENCE-SETTINGS` (force reset policy, RKE2 certificate rotation, NTP servers),
  `NODE-HYGIENE`.
- New threshold `migration_failure_max_age_days` (7): the maximum age of a failed migration still
  counted by `MIGRATION-FAILURE-HISTORY`.

### Changed

- Bundle loading strips `metadata.managedFields` before parsing and scans the pod files as text,
  so a large bundle loads faster than in 0.3.0 despite the extra kinds.
- Tuned after a run on a real production bundle: `CPU-MODEL-NOT-PORTABLE`, `WIN-LEFTOVER-DEVICES`,
  `WIN-MEMORY-HOTPLUG-NO-DRIVER`, `WIN-TPM-NOT-PERSISTENT`, `LONGHORN-REDUNDANCY` and
  `BACKUP-COVERAGE` as described above, to cut noise that applied to nearly every VM.
- Fixed after a second review pass:
  - `VMI-PAUSED-OR-ERROR` exempts both `PausedByUser` and the transient `PausedByMigrationMonitor`
    reason (KubeVirt 1.7 uses `PausedByUser`, not the `PausedUser` string this rule used to check).
  - `STORAGE_KINDS` now also requires `StorageClass`: when it failed to be read, every disk
    provisioner resolved to `None` and `NO-STORAGE-NETWORK`, the `backup-target` and
    `csi-driver-config` parts of `BACKUP-COVERAGE`, and `LONGHORN-REDUNDANCY` wrongly passed
    instead of reporting not evaluable.
  - `DISK-FILESYSTEM-MODE` and `LONGHORN-REDUNDANCY` report not evaluable, not pass, for a disk
    whose claim could not be resolved (including a Longhorn volume missing with no
    `numberOfReplicas` in its storage class).
  - `VM-MIGRATION-TARGETS` adds the `cpu-model-migration.node.kubevirt.io/<model>` and
    `host-model-required-features` constraints KubeVirt only sets on the next migration's target
    pod (never on the running source pod) for a host-model VM, derived from the source node's own
    `host-model-cpu`/`host-model-required-features` labels; a single target is info, not warning,
    on a cluster with only 2 schedulable VM nodes (structural, not a configuration gap).
  - `CLUSTER-RESILIENCE-SETTINGS` documents in the finding detail when a setting object was not
    found at all (Harvester's own default assumed) rather than found with an explicit value.
  - `snapshot-max-count` (Longhorn's own per-volume snapshot cap) is no longer collected: no rule
    reads it, and checking "near the cap" would need each Longhorn volume's own snapshot count,
    which is not read either.
  - `MIGRATION-FAILURE-HISTORY` ignores failed migrations older than the new
    `migration_failure_max_age_days` threshold (default 7) and is not evaluable, rather than always
    counted or always ignored, when a failed migration's timestamp cannot be read.
  - `WIN-MEMORY-HOTPLUG-NO-DRIVER` title renamed to "Windows VM with memory hot-added without a
    guest driver" (unchanged behaviour).

## [0.3.0] - 2026-12-01

### Added

- `WIN-VBS-NESTED`: Windows 11 / Server 2025 guests whose CPU exposes VMX/SVM may run
  virtualization-based security nested (version from the guest build number).
- `DC-RESTORE-ROLLBACK`: advisory per domain controller, KubeVirt exposes no VM-Generation ID; a
  fleet with no domain controller candidate is in scope (pass), not not-evaluable.
- `WIN-SHUTDOWN-GRACE`: Windows VMs whose grace period (the running VMI spec, else the VM spec,
  else KubeVirt's own default of 180 s) is below `windows_min_grace_seconds` (default 3600); the
  Harvester `default-vm-termination-grace-period-seconds` setting is reported in the detail text
  only, since it never retroactively changes an existing VM.
- `MIGRATION-SINGLE-STREAM`: VMs with a CPU limit and at least `large_vm_migration_memory_gib`
  (default 32) of memory migrate over a single stream.
- `MIGRATION-NETWORK`: the `vm-migration-network` setting is empty.
- `WIN-RESERVED-MEMORY`: Windows VMs above 8 GiB with less than 256 MiB reserved memory
  (limits.memory minus guest memory, else the `harvesterhci.io/reservedMemory` annotation);
  passes without that check when the Harvester `additional-guest-memory-overhead-ratio` setting
  is above 0 (it multiplies KubeVirt's computed memory overhead, Harvester's own default is 1.5
  since 1.4), which covers the same risk; not evaluable when the `Setting` kind was not read.
- `PANIC-DEVICE`: Hyper-V panic device on a Windows VM.
- `DISK-CACHE-POLICY`: disk `cache` writeback/unsafe or `errorPolicy` report/ignore/enospace.
- `INVTSC-WINDOWS`: `invtsc` required or forced on a Windows VM.
- New VM fields in `report.json` (guest OS version and build, CPU features, grace period,
  reserved memory, panic devices, disk cache and error policy) and cluster facts (KubeVirt default
  CPU model, grace period setting, migration network, guest memory overhead ratio); reports
  written by 0.2.0 and 0.1.0 still load, the new fields taking their defaults.

## [0.2.0] - 2026-11-30

### Added

- Library API (`harvester_reports.audit`, `merge`, `render_html`, `render_csv`, `render_json`,
  `AuditResult`, `ClusterAudit`) for tools that embed the audit; it follows semver from 0.2.0.
- `audit()` accepts a progress callback and a per-call timeout for kubectl and Prometheus; a
  timeout is reported as a partial error.
- `merge` command and multi-cluster HTML report: global and per-cluster KPIs, a cluster column
  in the finding and VM tables.
- Exceptions `HarvesterReportsError`, `SourceError` and `ConfigError`; the CLI prints
  `error: <message>` and exits 1 instead of a traceback.
- Structured partial errors with stable codes (see the README "Library API" section).
- The release script also builds a wheel containing only the `harvester_reports` package.
- Threshold overrides are type-checked; a wrong type is a `ConfigError`.

### Changed

- `report.json` now uses the `AuditResult` layout (`schema_version`, `tool_version`,
  `generated_at`, `rules`, `clusters`); 0.1.0 reports are still read by `merge` and
  `AuditResult.from_dict`.
- `vms.csv` and `findings.csv` start with a `cluster` column.
- kubectl always runs with the given `--kubeconfig`, a private `--cache-dir` and an environment
  limited to `PATH` and `HOME`; the `KUBECONFIG` variable and `~/.kube` are never used.
  stderr lines mentioning a token or an Authorization header are redacted.
- The HTML report loads nothing from outside and works with scripts disabled; the VM filter box
  is added by a script at load time.
- A support bundle without a `yamls/` directory, a missing bundle path, a missing `kubectl` or a
  cluster where no resource could be read now stop the audit with a `SourceError`.

### Fixed

- Release script tests no longer depend on whether the current version is already released.
- Bundle and configuration read errors no longer quote the content of the file.

## [0.1.0] - 2026-11-27

### Added

- `audit` command reading a cluster from a support bundle (`--bundle`) or live through `kubectl`
  (`--kubeconfig`, read-only `get`/`list` only).
- 18 audit rules covering hardware (emulated NIC/disk), Windows tuning (Hyper-V enlightenments,
  clock timers), VM sizing (domain controller sizing and anti-affinity), guest agent presence,
  guest driver versions and mix, VM/node placement, network settings, live migration, node
  overcommit, and measured metrics (CPU throttling, vCPU delay, RX drops).
- Optional guest driver inventory CSV (`--drivers-csv`) and Prometheus metrics (`--prometheus`)
  feeding the corresponding rules.
- Self-contained HTML report with the SUSE colour palette, plus CSV and JSON reports for
  scripting.
- Single-file `dist/harvester-reports.pyz` zipapp, built with the standard library `zipapp`
  module, carrying no third-party dependency.
- Minimal prerequisites: Python 3.9+ and `kubectl` for live mode; PyYAML only for `--bundle` and
  `--config`, loaded lazily.
