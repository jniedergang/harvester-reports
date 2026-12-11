# harvester-reports 0.14.0: VM state and chosen VM metadata in findings, 0.13 backlog, design

Date: 2026-12-11. Status: approved (maintainer decisions 47 to 51 of 11/12/2026).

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

## 3. 0.13 backlog

- **LONGHORN-REBUILD-STALLED:** the detail gives the per-node count of replicas stopped while desired running (the
  figure upstream engineering quotes), next to the volume counts.
- **HOST-KERNEL-ERRORS:** an OOM kill whose memory cgroup names a pod is shown with the pod namespace and name
  (memcg pod uid to pod), as VM-QEMU-OOM does for VMs; the line count stays.
- **Upgrade tab:** the "not evaluable" badge uses the same font size as the other states.
- **Review nits:**
  - N1: live mode lists system pods per namespace and reads CRDs with only names and the two ownership keys;
  - N3: LONGHORN-EXPANSION-ERROR counts one pass per cluster;
  - N4: INGRESS-NGINX-LEFTOVER is na when one of its two sources is unread and the other shows nothing;
  - N5: SYSTEM-PODS-UNHEALTHY ignores pods younger than a configurable age (rollout at capture time).
- **report.json size** driven by VM records: measure on the largest real bundle, then trim per-VM fields that no
  rule nor view reads.
- **Rules left out of 0.13.0** (decision 44 A), each shipped only when its data exists, else left out again with the
  reason:
  - LONGHORN-DISK-MISSING: keep the Longhorn disk condition reason and transition time in the host record, and
    ignore a disk not ready shortly after the node boot (the documented false positive). The cold-boot bundle
    (decision 47 A) is the negative case.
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
- Real bundles, outside the repository, counts only; the cold-boot lab bundle for LONGHORN-DISK-MISSING.
