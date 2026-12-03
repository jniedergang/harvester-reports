# harvester-reports 0.8.0: host analysis, design

Date: 2026-12-03. Status: approved (1 A extend harvester-reports read-only, 2 A all six topics,
3 A live + bundle combinable, 4 A generic checks + documented defaults + vendor profiles,
5 A Hosts tab, host side panel, scope "host" in Findings, hosts.csv, version 0.8.0).

## Goal

Audit the platform under the VMs: host capacity and reservations, storage paths, network,
homogeneity, host tuning and time, with the same principles as the VM audit (read-only, missing
data = not evaluable, every finding with rationale, fix, restart flag and source). Checks come from
real incidents: management cluster OOM (reservations), memory saturation without OOM, VM slowness
from NUMA placement, an iSCSI/multipath outage cascade, MTU and migration connectivity issues,
CPU feature mismatch between nodes, SAP HANA clocksource and tuning findings, a KVM host freeze,
FC LUN limits.

## Sources (no new privilege)

1. Kubernetes API (live and bundle, already read or to add read-only): nodes (capacity,
   allocatable, nodeInfo kernel/OS/kubelet, conditions, taints, labels incl. KubeVirt CPU model /
   feature labels and cpumanager), Harvester settings (overcommit-config, ntp-servers,
   storage-network, vm-migration-network, additional-guest-memory-overhead-ratio...), VlanConfig,
   ClusterNetwork, VlanStatus if present, NetworkAttachmentDefinitions, Longhorn nodes (disks,
   storageReserved, scheduling, conditions), PCI devices if present. New kinds: add to live
   RESOURCES, bundle FILES, the embedded RBAC (access) and examples/rbac-readonly.yaml (get/list).
2. Support bundle node data: `nodes/<n>/<host>/scc/scc_supportconfig_*.txz` (a supportconfig per
   collected node) plus `nodes/<n>/<host>/configs/oem/*.yaml` and `logs/kernel.log*`. Read the
   archive in memory with tarfile (never extract to disk, refuse absolute paths / .., size caps),
   parse only the needed sections by their `# <command or file>` headers: hardware.txt (lscpu,
   /proc/cmdline, cpupower frequency-info / idle-info, clocksource if present), memory.txt
   (meminfo, numactl --hardware, sysctl -a, hugepages, THP), fs-diskio.txt (lsblk incl. model and
   scheduler, iostat, scheduler files), fs-iscsi.txt (initiatorname, iscsid.conf, iscsiadm sessions),
   fs-smartmon.txt (SMART health), boot.txt / kernel logs (MCE, hung task, soft lockup, OOM,
   I/O errors, "beyond end of device"), basic-environment.txt (versions), OEM yaml (multipath and
   vendor udev rules, NVMe/TCP, iSCSI interfaces, custom kernel args). Unknown or missing sections =
   na for the dependent rules. Hosts absent from the bundle = na with that reason.
3. Prometheus node-exporter (optional, existing --prometheus option): node_network_mtu_bytes,
   node_network_speed_bytes, node_network_carrier / up, node_bonding_active vs node_bonding_slaves,
   rate of node_network_receive_errs/drop and transmit, disk latency
   (node_disk_read/write_time_seconds_total / completed), node_memory pressure, node_timex_sync_status
   and offset, node_cpu_scaling_frequency. Instance to node mapping by node IP / name label.
4. Combined mode: `--kubeconfig` and `--bundle` together: current state from the API and
   Prometheus, host files from the bundle; the report shows the source and capture time of each host
   datum (bundle capture time already parsed from metadata.yaml). Library: audit(kubeconfig=...,
   bundle=...) accepted together (previously exclusive): keep backward compatibility.

## Model

HostRecord per node (name, roles, CPU model/flags, sockets/cores/threads, NUMA nodes and memory
per node, memory, allocatable, reserved (system, kube, eviction from kubelet config / capacity -
allocatable), kernel, OS, Harvester, kubelet versions, cmdline, clocksource, governor, C-states,
THP, hugepages, swap, sysctl subset, NICs (name, MTU, speed, carrier, bond membership, error
rates), iSCSI (initiator, sessions per target, iscsid timeouts), multipath settings, vendor rules
present, disks (model, size, scheduler, SMART health, rotational), kernel log events counts by
kind with first/last timestamps, NTP sync status/offset, VMs placed (running VMI count, vCPU and
guest memory sums), Longhorn disks, data_sources {field: (source, captured_at)}). Part of the
AuditResult JSON (schema_version stays 1, additive; older reports load).

## Rules (scope "host"; thresholds in config.yaml with documented defaults)

Overallocation: HOST-CPU-OVERCOMMIT (running vCPU / host threads above threshold, default from the
Harvester overcommit-config setting else 16x as in Harvester's default 1600 %; warning above the
configured ratio, info above 4x), HOST-MEM-OVERCOMMIT (guest memory of running VMs vs physical and
vs allocatable; memory requests vs allocatable), HOST-RESERVED-LOW (system/kube reserved and
eviction thresholds too low for the host size, e.g. less than max(1 GiB, 3 %) of memory, from kubelet
config in the bundle rke2 config or capacity-allocatable), HOST-NUMA-FIT (a running VM larger than
one NUMA node of its host: vCPU > threads per node or memory > memory per node). Reuse
CLUSTER-N1-HEADROOM (link to it from the Hosts tab).
Storage: HOST-ISCSI-INITIATOR-DUP (same initiator name on several nodes, critical),
HOST-ISCSI-PATHS (number of sessions per target differs between nodes or below the profile
expectation), HOST-MULTIPATH-PROFILE (multipath settings vs the detected vendor profile; first
profile Pure Storage / Everpure: vendor documentation values, e.g. path grouping and no_path_retry /
queueing behaviour, fast_io_fail_tmo, dev_loss_tmo; cite the vendor KB URLs; generic consistency
between nodes always), HOST-VENDOR-RULES-MISSING (vendor udev / multipath OEM files present on some
nodes only), HOST-DISK-ERRORS (kernel I/O errors, "beyond end of device", SMART not PASSED),
HOST-DISK-SCHEDULER (scheduler of SSD/NVMe/dm devices different from none/mq-deadline as the profile
or consistency requires), LONGHORN-DISK-PRESSURE (Longhorn disk usage vs storage-minimal-available
and reserved).
Network: HOST-MTU (interface MTU differs between nodes for the same uplink, or is below the
VlanConfig / cluster network MTU), HOST-LINK (carrier down on a configured uplink, speed differs
between bond members or between nodes), HOST-BOND-DEGRADED (active slaves < slaves),
HOST-NIC-ERRORS (receive/transmit errors or drops rate above threshold).
Homogeneity: HOST-CPU-MISMATCH (CPU model or KubeVirt cpu-feature labels differ between
schedulable nodes; critical when a named VM CPU model is missing on some), HOST-VERSION-SKEW
(kernel, OS image, Harvester, kubelet differ; extend or replace NODE-HYGIENE without breaking its id
in reports: keep NODE-HYGIENE for unschedulable/maintenance nodes).
Tuning: HOST-CLOCKSOURCE (current clocksource not tsc), HOST-POWER-PROFILE (governor powersave or
deep C-states enabled: info, latency vs energy trade-off, with the BIOS / cpupower fix),
HOST-THP-HUGEPAGES (info: THP mode, hugepages reserved but unused or used), HOST-SWAP (swap enabled
on a Harvester node: warning), HOST-KERNEL-ERRORS (MCE, hung task, soft lockup, kernel OOM kills in
the kernel log window; warning, critical for MCE uncorrected).
Time: HOST-NTP (ntp-servers setting empty, or node not synchronized / offset above threshold from
node_timex or the bundle; extend CLUSTER-RESILIENCE-SETTINGS reference).

## Report

New "Hosts" tab (one row per node: roles, CPU, threads, memory, VMs, vCPU ratio, memory ratio,
kernel, MTU summary, iSCSI sessions, findings by severity; sortable / filterable), host side panel
(data grouped by topic with source and date of each datum, findings with fix), host findings in the
Findings tab with scope "host" and a scope filter value, Summary key figure for hosts, Collection
tab: per host which sources were available (API, bundle supportconfig, Prometheus) and why not.
hosts.csv (one row per node, main fields). Screenshots regenerated with scripts/screenshots.py
(fixture extended with a synthetic supportconfig and node-exporter data, no customer data).

## setup / access

setup step 5 explains that host checks need a support bundle (generated from the Harvester UI,
Support page) and/or Prometheus, and offers to pass a bundle path to combine with the live audit.
RBAC: add the new read-only kinds (Longhorn nodes, VlanStatus, PCI devices if used) to the embedded
role and the example; access check covers them.

## Testing and validation

- Unit tests per parser on synthetic supportconfig excerpts (built from the section headers seen in
  real bundles, values invented), per rule finding / pass / na, combined-mode merge, safe archive
  reading (traversal, size caps), Prometheus parsing with a fake server.
- Real bundle run outside the repo (customer data never committed), timing must stay reasonable
  (supportconfig archives are a few MB each: parse lazily, only needed sections).
- Live validation on the three-node lab cluster with Rancher Monitoring enabled, with deliberate
  anomalies (different MTU on one node, swap enabled, ...) reverted afterwards.
