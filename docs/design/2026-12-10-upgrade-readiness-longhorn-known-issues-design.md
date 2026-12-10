# harvester-reports 0.13.0: upgrade readiness, Longhorn integrity, known issues, design

Date: 2026-12-10. Status: approved (maintainer decisions 33 to 41 of 10/12/2026).

## Why

A review of field support cases (kept outside this repository) showed three things:

- most problems leave a clear signal in the data a support bundle already contains;
- the current rules would have flagged only a small share of them;
- about half of them were met while preparing or running an upgrade, or were revealed by one.

The largest gaps are:

- upgrades that stall or are blocked by a leftover state;
- Longhorn objects in an inconsistent state;
- issues tied to a precise version range, whether CVEs or regressions.

Every candidate below was checked against the upstream trackers (Harvester, Longhorn, KubeVirt, RKE2) before it was kept. Public references are given per rule in the code and the README.

## Scope (decisions 34 A, 36 A)

All three lots go into 0.13.0. Inside each lot, T1 rules are the core of the release and T2 rules are a bonus. A rule that is not green at integration (tests, review, real-bundle run) moves to 0.14.0 without holding up the release.

### Foundation (one change, before the lots; decision 38 A)

- **New kinds**, read in bundle and live mode. All are optional: a missing API is silent, and a Forbidden is recorded per kind as today. Each object is trimmed at read time to the fields the rules use, so `report.json` stays bounded.
  - Harvester upgrade: `upgrades.harvesterhci.io`, `plans.upgrade.cattle.io`;
  - Rancher: `machines.cluster.x-k8s.io`, `clusters.cluster.x-k8s.io`, `clusters.fleet.cattle.io`, `bundles.fleet.cattle.io` (`managedcharts` resolve through their bundles);
  - `customresourcedefinitions`, names only;
  - Longhorn: `engines`, `replicas`, `volumeattachments`, `backingimages`, `instancemanagers`, `orphans`, `backuptargets`;
  - `networkfilesystems.harvesterhci.io`, `addons.harvesterhci.io`, `pcideviceclaims.devices.harvesterhci.io`, `blockdevices.harvesterhci.io`, `resourcequotas`, `helmcharts.helm.cattle.io`, `ingressclasses`;
  - pods of the system namespaces: status, restarts, owner, node.
- **Read-only role:** one grouped change for all the new kinds in `examples/rbac-readonly.yaml` and in `access create` / `access check` (decision 37 A). The release notes open with "re-apply the read-only role".
- **New host data from the bundle:**
  - the kernel command line and the OEM `third_party_kernel_args`;
  - link MACs from the supportconfig network data;
  - PID 1 memory and the mountinfo line count when present.
- **Warning events in `report.json`** are aggregated per namespace, kind, reason and object, with counts, and capped (most recent kept, number dropped recorded). Since 0.9.0 the list was unbounded: a single-node bundle taken after a cold boot produced about 2.7 MB. The rules keep their current inputs.
- **A minimal DER reader in the standard library** for the expiry date of the certificate stored in the `ssl-certificates` setting (decision 40 A). No new dependency.
- **Upgrade tab** (decision 39 A): a go / no-go checklist. It lists every rule flagged `upgrade_blocker`, plus the existing rules that block a node drain (non-migratable VMs, PDBs, eviction strategy). Each item gets a state (blocker, to check, OK, not evaluable) and a link to its finding. The tab is readable without JavaScript.

### Known issues as data (decision 35 C)

- **The table:** a YAML table of known issues ships inside the package. Each entry has:
  - an id (`KI-...`), a severity, a title;
  - an affected version range per component (Harvester, Longhorn, RKE2, kernel);
  - a condition written in a closed vocabulary: setting value, add-on enabled, kind or field present, host module parameter, node architecture, object count;
  - public references, the fixed version and the fix text.
- **`--known-issues FILE`** replaces the built-in table, so a new entry needs no new release of the tool. Integrators can ship and update the file on their own. A file is validated against the schema; an invalid entry is reported and skipped, never applied.
- **Evaluation:**
  - an entry gives a finding when its version range and its condition both hold;
  - it passes when the version is known and outside the range, or when the condition is known to be false;
  - it is na in every other case (missing data is never a pass).
- **The report** shows which table was used (built-in or file, with its version).

### Lot A, upgrade

| Rule | Tier | Severity | Signal |
|---|---|---|---|
| UPGRADE-STALLED | T1 | critical | latest `upgrades.harvesterhci.io` not Succeeded or Failed, where one node's state stays far behind its peers (condition and state timestamps), or a plan job does not progress. Paused nodes are ignored. One generic rule for every phase. |
| CLUSTER-RECONCILE-PAUSED | T1 | warning, critical during an upgrade | `clusters.cluster.x-k8s.io/local` or `clusters.fleet.cattle.io/local` in `fleet-local` with `spec.paused: true` |
| CERT-EXPIRY | T1 | critical if expired, warning if close | `CertificateExpirationWarning` node events; expiry of the `ssl-certificates` certificate |
| MANAGEDCHART-NOT-READY | T1 | warning, critical during an upgrade | fleet bundle `mcc-harvester` (and the bundles of the Helm managed charts) not fully ready |
| LONGHORN-EXPANSION-ERROR | T1 | warning, critical before an upgrade | engine `status.lastExpansionError` set |
| CRD-ORPHANED-KNOWN | T1 | warning | known CRDs present before the version that ships them, or without Helm ownership |
| HARVESTER-DEV-BUILD | T1 | warning | server version that is not a semantic version: an in-place upgrade to a release is refused |
| SYSTEM-PODS-UNHEALTHY | T1 | warning, critical for core components | system pods not Ready, same predicate as the official upgrade pre-check |
| INGRESS-NGINX-LEFTOVER | T1 | critical | on 1.9.0 or later, the RKE2 ingress-nginx chart, DaemonSet or IngressClass still present next to Traefik |
| HOST-NIC-NAME-UNPINNED | T2 | warning, critical when a VlanConfig names a missing NIC | an uplink or bond member NIC without an `ifname=<name>:<mac>` pin |
| UPGRADE-CLEANUP-PENDING | T2 | warning | an upgrade that completed but whose cleanup label never reached Succeeded |

### Lot B, Longhorn integrity

| Rule | Tier | Severity | Signal |
|---|---|---|---|
| LONGHORN-MULTIPLE-ACTIVE-ENGINES | T1 | critical | more than one engine with `spec.active: true` for a volume |
| LONGHORN-ORPHAN-INSTANCE | T1 | warning, critical on a cordoned node or during an upgrade | `orphans.longhorn.io` of type engine or replica instance; an instance-manager PDB that blocks a drain |
| LONGHORN-STUCK-MIGRATION | T1 | critical | `status.currentMigrationNodeID` set while no migration is requested |
| LONGHORN-STALE-ATTACHMENT-TICKET | T1 | warning, critical when a CSI ticket is unsatisfied | a `longhorn-api` ticket on a different node from the CSI attacher ticket |
| LONGHORN-BACKING-IMAGE-UNHEALTHY | T1 | critical if used by a VM or template, warning otherwise | no ready copy on any disk |
| LONGHORN-STORAGE-NETWORK-NOT-APPLIED | T1 | warning | storage or RWX network setting with `status.applied: false`. Both setting names are checked: the RWX one was renamed upstream. |
| BACKUP-TARGET-UNAVAILABLE | T1 | warning, critical if backup schedules exist | backup target set but unavailable |
| LONGHORN-REBUILD-STALLED | T2 | warning | degraded volume whose rebuild errors or a replica missing from the engine's replica map |
| LONGHORN-DISK-MISSING | T2 | warning | Longhorn disk not ready (no disk info, filesystem changed) while still configured |
| LONGHORN-HOTPLUG-ORPHAN | T2 | warning | hotplug attachment pods failing or pointing at a missing claim |
| LONGHORN-SHAREMANAGER-UNHEALTHY | T2 | warning | NetworkFilesystem state not matching its desired state while RWX consumers remain. A stopped share-manager alone is normal. |
| LONGHORN-IM-RESTARTS | T2 | warning | instance-manager restarts or liveness failures |

### Lot C, hosts, VMs, known issues

| Rule | Tier | Severity | Signal |
|---|---|---|---|
| VM-QEMU-OOM | T1 | warning, critical if repeated | memcg OOM kill of `qemu-system-*` in the kernel log, traced back to its VM. Extends `WIN-RESERVED-MEMORY` to every guest OS. |
| PCIDEVICE-CLAIM-ORPHANED | T1 | info | claim without a user or on a node that no longer exists |
| QUOTA-BLOCKS-MIGRATION | T1 | warning or info depending on the version | namespace quota headroom below the largest running VM's limits; stale migration annotation |
| HOST-MULTIPATH-RISK | T1 | warning or critical | explicit sub-checks: multipathd active without SAN; boot disk on SAN without multipath; systemd unit count near its limit |
| HOST-MGMT-BRIDGE-MAC-DRIFT | T2 | critical | MAC of `mgmt-br` different from its bond's (an open upstream issue) |
| HOST-SYSTEMD-LEAK | T2 | warning | PID 1 memory high with thousands of mountinfo lines |
| HOST-SLOW-DISK-ETCD | T2 | warning | Longhorn or system disk reported as rotational |
| VMI-STATE-DESYNC | T2 | warning | VMI stuck deleting with finalizers, launcher without VMI, VM status out of sync |

Two candidates are merged into existing rules rather than added:

- filesystem remounted read-only: a new critical kind in `HOST-KERNEL-ERRORS`;
- migration without auto-converge or post-copy: an added explanation in `MIGRATION-FAILURE-HISTORY`.

**Known-issue entries:** the 0.13.0 table starts with the entries whose version range and fix are confirmed upstream:
- ingress-nginx admission CVE;
- KVM nested enabled on a vulnerable kernel;
- two kernel CVEs fixed in 1.9.1 and 1.8.3;
- proxy with backing images on 1.7.x;
- ARM CPU pinning before 1.7.1;
- kubeconfig endpoint regression on 1.7.2 and 1.8.1;
- NIC renaming in 1.7.0;
- snapshot restore with a storage network on 1.7.0;
- host device names containing a dot before 1.8.0;
- VM socket limit without hotplug before 1.9.0;
- default disk reservation at 30 %;
- runc CVE;
- vm-dhcp-controller 1.6;
- PCI passthrough with a hotplugged volume on 1.7.0 and 1.7.1;
- deprecated vcluster add-on;
- user interface scale before 1.10.0;
- others as confirmed.

## Not in 0.13.0

- **Signals visible only on a guest cluster.**
- **Data that a bundle does not contain:** node certificate files, the etcd member list.
- **Entries whose fixed version is not confirmed upstream.** They stay out of the table until it is.

## Testing

- **Python:** synthetic fixtures per rule (pass, finding, na, and missing kind); trimming and size bounds of each new kind; the warning-event cap; the DER reader (valid, expired, malformed); known-issues loading (valid, invalid entry skipped, replaced file) and evaluation (in range, out of range, unknown version); the RBAC example contains every new kind; README rule table regenerated.
- **Browser (Playwright):** the Upgrade tab renders without JS and with JS, its links reach the findings, and both themes work.
- **Real bundles, outside the repository:**
  - a stalled upgrade with Longhorn rebuild trouble;
  - a production cluster with kernel OOM kills and multipath noise;
  - a lab node frozen by memory exhaustion without any OOM kill, the negative case for `VM-QEMU-OOM`;
  - a healthy lab cluster, as a false-positive baseline.

  Only counts are recorded.
