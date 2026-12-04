# harvester-reports 0.9.0: Problems view, more host data, events, design

Date: 2026-12-04. Status: approved (1 A Problems tab + collapse passing rules, 2 B five supportconfig
data items now, the rest in 0.10.0, 3 A Kubernetes Warning events and PodDisruptionBudgets).

## 1. Problems tab (report UX)

Field feedback: the Findings tab lists every rule, including the ones with nothing detected; the
analyst wants every actual problem in one sortable list.
- New first tab "Problems" (the Summary tab stays reachable, default tab becomes Problems when there
  is at least one finding, Summary otherwise; hash routing unchanged for existing links): one row per
  finding (severity, rule id + title, scope, target kind (VM / host / cluster / fleet), target name,
  detail, restart flag, fix on expand), sorted by severity (critical, warning, info) then rule id then
  target by default; every column sortable; filters: severity chips, target kind, theme (rule scope /
  topic), text; counts follow filters; clicking a VM or host target opens its side panel; works
  without JS (static table in default order); print shows it first.
- Findings tab: rules with at least one finding first (as today); rules with no finding (pass only
  and/or not evaluable) collapsed by default behind "Show rules without findings (N)", still
  available (and expanded in print and without JS).
- Summary key figures link to the Problems tab pre-filtered by severity.
- CSV: findings.csv already lists findings; keep it, ensure same order as the default Problems sort.

## 2. Host data from the supportconfig (priority five)

Read in the same safe, in-memory way as 0.8.0 (sources/nodes.py), with captured time and source:
1. System journal (messages.txt, `journalctl ... --lines 200000`): count by kind and time bucket
   multipathd path failures / reinstatements ("failing path", "reinstated", "remaining active
   paths: 0", "queue_if_no_path"), iscsid connection errors ("connection... error", "detected
   conn error", "session recovery timed out"), kubelet eviction and node pressure messages; first
   and last timestamps. New rule HOST-STORAGE-PATH-EVENTS (warning above thresholds, critical when
   "remaining active paths: 0" or "session recovery timed out" appears).
2. NIC link flaps from the kernel log and journal (driver messages "Link is down"/"Link is up",
   "NIC Link is Down", bonding "link status definitely down"): per interface count and last time;
   NIC driver and firmware strings when printed at boot. New rule HOST-LINK-FLAPS (warning above a
   threshold per interface in the log window); network becomes partly evaluable without Prometheus.
   Also feed homogeneity: NIC driver/firmware differing between nodes (info, in HOST-VERSION-SKEW or a
   new HOST-NIC-FIRMWARE-SKEW).
3. Filesystems (basic-health-check / fs-diskio `df -hT` and `df -i`): usage and inode usage per
   mount; new rule HOST-FS-FULL (warning above 85 %, critical above 95 %, configurable; mounts that
   matter: /, /usr/local, /var, /var/lib/rancher, /var/lib/kubelet, /var/lib/longhorn, Longhorn and
   Harvester data disks; ignore read-only images, tmpfs, overlay of containers).
4. SMART details (fs-smartmon `smartctl --all` per disk): health, SSD wear (percentage used / media
   wearout), reallocated / pending / uncorrectable sectors, temperature, power-on hours; extend
   HOST-DISK-ERRORS (or new HOST-DISK-HEALTH) with thresholds; the disk list shows model, serial
   (hash or last 4 only? keep full serial: it is not a secret, but it is customer data in reports
   only, never in the repo), wear.
5. Processes in D or Z state at capture (basic-health-check `awk '$8 ~ /D|Z/'` over ps output): count
   and the commands; new rule HOST-STUCK-PROCESSES (warning when D-state processes are present,
   info for zombies).

## 3. Kubernetes Warning events and PodDisruptionBudgets

- Read Events (core v1 `events`, and `events.k8s.io` if needed) of type Warning, live and bundle,
  keep reason, involved object, count, first/last time, message (truncated), namespace; attach to
  VMs (VirtualMachine / VirtualMachineInstance / virt-launcher pod / PVC) and hosts (Node).
  Show them in the VM and host panels ("recent warnings") and a rule EVENTS-WARNINGS (info,
  aggregated by reason: FailedMigration, FailedAttachVolume, FailedMount, Evicted, NodeNotReady,
  ...; warning for repeated ones).
- PodDisruptionBudgets (policy/v1): a PDB with disruptionsAllowed 0 covering pods on a node blocks
  draining; rule PDB-BLOCKS-DRAIN (warning) listing the PDBs and namespaces (Harvester creates PDBs
  for VMs during migrations: exclude kubevirt-generated ones that are expected, document it).
- RBAC: add get/list on events (core and events.k8s.io) and poddisruptionbudgets (policy) to the
  embedded role, examples/rbac-readonly.yaml and access check.

## Rest (0.10.0)

iostat / mpstat / load, kernel taint and modules, rpm last patch date and package skew, CPU
vulnerability mitigations.

## Testing

Unit tests per parser on synthetic excerpts (formats from real files, values invented), per rule
finding / pass / na; browser tests for the Problems tab (default sort, sorting, filters, panel
opening, no-JS view) and the collapsed rules; real bundle run outside the repo; screenshots
regenerated (Problems tab first).
