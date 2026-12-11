# harvester-reports 0.14.0: VM state and chosen VM metadata in findings, 0.13 backlog, design

Date: 2026-12-11. Status: approved (maintainer decisions 47 to 54 of 11/12/2026).

## Why

User feedback on 0.13.0:

- a finding on a stopped VM does not have the same priority as one on a running VM, yet the Problems tab, the rule
  details and `findings.csv` do not say which is which (only the VMs tab does);
- teams route follow-up by owner, and the owner is often recorded in a VM annotation or label specific to each site.

Decision 51 B: one 0.14.0 release with these two features and the 0.13 backlog.

## 1. VM state in findings (decision 48 A)

- **Value:** the VM `status.printableStatus` already read (`Running`, `Stopped`, `Paused`, `Migrating`,
  `ErrorUnschedulable`...). Empty when the target is not a VM (host, cluster, namespace...).
- **Problems tab:** a new "VM state" column after Target, sortable, with a help tooltip. A filter chip
  "Running VMs only" next to the existing filters, off by default. Default order unchanged (severity first).
- **Findings tab:** the affected-targets table of each rule gains the same column.
- **`findings.csv`:** column `vm_state` appended at the end (columns are only ever appended).
- **`report.json`:** nothing new, the state is already in the VM records; the HTML joins on the target.
- **Merge:** works per cluster as today.
- Without JavaScript, the column is plain text and the filter is absent (as other filters).

## 2. Chosen VM annotations and labels (decision 49 B)

- **Options:** `--vm-annotation KEY` and `--vm-label KEY`, each repeatable, three keys in total at most. Same in the
  library API: `audit(vm_annotations=[...], vm_labels=[...])`.
- **Reading:** only the chosen keys are kept; every other annotation and label stays out of the result. The key is
  validated (Kubernetes qualified name syntax); an invalid key is a configuration error.
- **Display:** one column per key, headed `annotation: KEY` or `label: KEY`, in the VMs tab, the Problems tab and the
  affected-targets tables. Empty for a VM without the key and for targets that are not VMs.
- **CSV:** one column per key appended at the end of `vms.csv` and `findings.csv`, named `annotation:KEY` /
  `label:KEY`.
- **`report.json`:** additive. The chosen keys at cluster level (`vm_metadata_keys`), and per VM a
  `metadata_values` mapping holding only those keys.
- **Merge:** the union of the keys of the merged reports, in first-seen order, empty cells where a report lacks a key.
- **Live mode:** nothing new to read, VMs are already read in full.

## 3. Bundle without resources (decision 53 A)

A support bundle generated too soon after a cold boot can hold no `yamls/` at all: the collector skips every
resource when API discovery fails (for instance a stale aggregated API), and says so in `bundleGenerationError.log`.
Today the audit stops with "no yamls/ directory found".

- The audit runs in a degraded mode: host data (node archives) and logs are read, every rule that needs cluster
  resources is na, and the VM list is empty.
- A banner at the top of the report, and an entry in the Collection tab, say that the bundle holds no resources,
  quote the first distinct lines of `bundleGenerationError.log` (bounded), and advise generating a new bundle a few
  minutes later.
- `report.json`: an additive cluster field `bundle_incomplete` (true, with the bounded error lines). The CLI exits
  as for a normal audit; the summary line names the degraded mode.
- A bundle with `yamls/` and a generation error log (common, harmless lines about review APIs) keeps the normal
  mode; the Collection tab lists the distinct error lines, bounded.

## 4. Longhorn CSI as a core component (decision 54 A)

SYSTEM-PODS-UNHEALTHY treats the Longhorn CSI pods (csi-attacher, csi-provisioner, csi-resizer, csi-snapshotter,
longhorn-csi-plugin, longhorn-driver-deployer) as core components: critical, since volumes can no longer be attached.
The age gate of nit N5 (default 5 minutes, configurable) keeps a pod being rolled out at capture time out of the
count, unless it has already restarted.

## 5. 0.13 backlog

- **LONGHORN-REBUILD-STALLED:** the detail gives the per-node count of replicas stopped while desired running (the
  figure upstream engineering quotes), next to the volume counts.
- **HOST-KERNEL-ERRORS:** an OOM kill whose memory cgroup names a pod is shown with the pod namespace and name
  (memcg pod uid to pod), as VM-QEMU-OOM does for VMs; the line count stays.
- **Upgrade tab:** the "not evaluable" badge uses the same font size as the other states.
- **Review nits:**
  - N1: live mode lists system pods per namespace and reads CRDs with only names and the two ownership keys;
  - N3: LONGHORN-EXPANSION-ERROR counts one pass per cluster;
  - N4: INGRESS-NGINX-LEFTOVER is na when one of its two sources is unread and the other shows nothing;
  - N5: SYSTEM-PODS-UNHEALTHY ignores pods younger than a configurable age (rollout at capture time), see section 4.
- **report.json size** driven by VM records: measure on the largest real bundle, then trim per-VM fields that no
  rule nor view reads.
- **Rules left out of 0.13.0** (decision 44 A), each shipped only when its data exists, else left out again with the
  reason:
  - LONGHORN-DISK-MISSING: keep the Longhorn disk condition reason and transition time in the host record, and
    ignore a disk not ready shortly after the node boot (the documented false positive).
  - LONGHORN-HOTPLUG-ORPHAN: needs the `hp-volume-*` pods of VM namespaces, a new collected kind (read-only role
    change).
  - HOST-NIC-NAME-UNPINNED: no bundle seen so far has a NIC inventory; stays out unless one does.
- **SURE references** of the known-issues table: re-checked when the tracker is reachable again.

## Not in 0.14.0

- Accepted exceptions (a file of acknowledged findings with a reason and an expiry): decision 50 B, not now.

## Testing

- Python: VM state column (VM target, non-VM target, unknown status), CSV column order, chosen keys (present,
  absent, invalid key, more than three), report.json additive fields, merge of reports with different keys; one test
  per backlog item.
- Browser: the "Running VMs only" filter, the new columns sortable, both themes, readable without JavaScript.
- Real bundles, outside the repository, counts only; the two cold-boot lab bundles (one without resources, one
  with the Longhorn CSI crash loop). The cold-boot bundle showed every Longhorn disk Ready, so it is not the negative
  case LONGHORN-DISK-MISSING needs.
