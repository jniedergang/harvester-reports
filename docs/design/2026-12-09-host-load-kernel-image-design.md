# harvester-reports 0.11.0: host load, kernel taint and modules, OS image consistency, CPU mitigations, design

Date: 2026-12-09. Status: approved 09/12/2026 (scope as written; no per-node patch date, replaced by the image consistency check); implemented in 0.11.0 (see Implementation notes). Follows the 0.8.0 host analysis
and the 0.9.0 host data: same in-memory, read-only reading of the supportconfig of each node
(`sources/nodes.py`), with the capture time and the source file recorded for every value.

## What the supportconfig of a Harvester support bundle holds (checked on 1.8.2 and 1.9.1 bundles)

- `basic-health-check.txt`: `/bin/uptime` (load averages 1, 5, 15 min), `/bin/mpstat -P ALL 1 3`,
  `/bin/vmstat 1 4`, `/proc/sys/kernel/tainted`, and `grep -H . /sys/devices/system/cpu/vulnerabilities/*`.
- `fs-diskio.txt`: `/bin/iostat -x 1 4`.
- `modules.txt`: `lsmod` and one `modinfo` per loaded module (`intree`, `signer`, `vermagic`, `version`).
- `rpm.txt`: `rpm -qa --last` and the name / distribution / version-release list.
- `hardware.txt`: `/proc/cpuinfo`.

Two facts shape the rules:
- The Harvester OS is an immutable image (Elemental). Package install dates are the image build
  date, not the date a node was patched: a "last patch date" per node means nothing. What matters is
  that every node runs the same image (kernel, microcode, packages); a difference means an upgrade
  that did not complete on every node, or a node reinstalled from another ISO.
- `mpstat` and `iostat` cover 3 to 4 seconds at collection time. They are a snapshot, shown as such,
  and only extreme values raise a finding. Load averages (up to 15 minutes) are steadier.

## Changes

### 1. Host load and CPU (HOST-LOAD-HIGH, HOST-CPU-SNAPSHOT)
- Parse `uptime` (load 1/5/15) against the host thread count (cpuinfo, already read in 0.8.0).
  `HOST-LOAD-HIGH`: 15-minute load per thread above 1.0 -> info, above 1.5 -> warning (thresholds in
  config). On a Harvester host the load counts runnable vCPU threads, so a load above the thread count
  means VMs waiting for CPU; the detail links to `HOST-CPU-OVERCOMMIT` and `MET-VCPU-DELAY`.
- Parse `mpstat -P ALL` (the "all" line and per-CPU lines, averaged over the samples; header columns
  read by name since sysstat versions differ). Host panel shows %usr, %sys, %guest, %iowait, %steal,
  %soft, %idle. `HOST-CPU-SNAPSHOT` (info): %iowait above 20 % or %steal above 5 % (a bare-metal host
  should have no steal: a nested or virtualised Harvester), or one CPU at 100 % %soft or %irq (interrupt
  pinning). The detail says "snapshot of 3 s at <time>".

### 2. Disk I/O snapshot (HOST-DISK-IO-SNAPSHOT)
- Parse `iostat -x` (columns by name: r/s, w/s, r_await, w_await, aqu-sz, %util; old and new sysstat
  headers), skip the first report (averages since boot) when more than one is present, average the
  others per device. Host panel table per device. `HOST-DISK-IO-SNAPSHOT` (info): a device above 90 %
  util with await above 20 ms in the snapshot. Longhorn replica disks and the OS disk are named when
  the 0.8.0 disk data lets us tell them apart.

### 3. Kernel taint and modules (HOST-KERNEL-TAINTED, HOST-MODULES-THIRD-PARTY)
- Decode `/proc/sys/kernel/tainted` bit by bit (kernel documentation `tainted-kernels`): letters and
  meaning in the host panel. `HOST-KERNEL-TAINTED`: D (died, oops), L (soft lockup), M (machine check),
  B (bad page), W (warning) -> warning; P (proprietary), O (out-of-tree), E (unsigned module), C
  (staging), X (external support) -> info, linked to the modules below; other bits listed, info.
  Value 0 -> pass; missing -> na.
- From `modinfo`: modules with `intree: N`, or a signer other than the SUSE Secure Boot CA, or no
  signer. `HOST-MODULES-THIRD-PARTY` (info): lists them per host (name, version, signer); a third-party
  storage or network driver is relevant to support and to performance cases.

### 4. OS image consistency across nodes (CLUSTER-OS-IMAGE-SKEW)
- Per node: kernel release (already known), the full package list from `rpm.txt` (name ->
  version-release), the microcode packages (`ucode-intel`, `ucode-amd`) and the image build date
  (newest install date in `rpm -qa --last`). Cluster panel: a small table per node.
- `CLUSTER-OS-IMAGE-SKEW` (warning): nodes differ in kernel release or in the version of any package;
  the detail gives the number of differing packages and the first ones (kernel, ucode, containerd,
  rke2 first). Info when only the microcode differs (it changes CPU behaviour and mitigations, and
  can matter for live migration). Single-node cluster -> pass; fewer than two readable nodes -> na.
- No rule on the image age: the Harvester version already says it (existing version rules).

### 5. CPU vulnerability mitigations (HOST-CPU-VULNERABLE, CLUSTER-MITIGATION-SKEW)
- Parse the `vulnerabilities/*` lines into {name: status} per host; host panel lists them.
  `HOST-CPU-VULNERABLE` (info): any status starting with "Vulnerable". The text is factual: the
  mitigation choice is a security / performance trade-off for the operator, the report does not
  recommend turning mitigations off or on.
- `CLUSTER-MITIGATION-SKEW` (info): hosts of the same CPU model with different statuses (usually a
  microcode or kernel difference, or a kernel command line such as `mitigations=off` on one node).

## Not in scope
- Trends: no historical I/O or CPU data in a bundle; Prometheus node-exporter metrics already cover
  measured trends (0.8.0). Possible later: per-host metrics beyond node-exporter (backlog).
- KSM status per node (backlog idea): not in the supportconfig files above; to check later.

## Testing
- Synthetic supportconfig fragments for each parser (old and new sysstat headers, iostat with one and
  several reports, taint values 0 / single bit / many bits, modinfo with and without signer, rpm lists
  equal / kernel-only / ucode-only / many differences, vulnerabilities with Vulnerable lines).
- Rules: pass / finding / na for each, thresholds from config, single-node cluster.
- Real data: lab bundles (1.8.2 and 1.9.1) and a real fleet bundle, outputs outside the repo.
- Report: host and cluster panels readable without JS, every string escaped.

## Implementation notes (0.11.0)

- Section lookup: commands are matched by their command line without the directory of the binary
  (`/bin/uptime`, `/usr/bin/uptime` and `uptime` all match), so older and newer supportconfigs read
  the same; the mpstat and iostat intervals come from the command line of the section header.
- mpstat: the `Average:` lines are used when present, else the samples are averaged per CPU; the
  leading time of a sample takes one token or two (AM/PM), located from the header line.
- iostat prints no time: the `HOST-DISK-IO-SNAPSHOT` detail says "snapshot of N s during the
  supportconfig collection (iostat prints no time)" instead of a time. With a single report (only
  the averages since boot) the rule is not evaluable. Idle devices are left out of the stored
  snapshot and at most 64 devices are kept, busiest first (a real host lists close to 900 dm and
  sd devices).
- Disk roles: a device can be both the OS disk and a Longhorn disk (the default disk on the system
  disk); the label then reads "OS disk, Longhorn disk". Longhorn volumes are named from the lsblk
  model `VIRTUAL-DISK`.
- "One CPU at 100 %" of softirq or hardware interrupts is `host_cpu_snapshot_irq_percent` (100)
  compared with the average rounded to the unit (99.67 counts).
- Taint table: bits 0 to 19 (J, fwctl debug operation, added by recent kernels); other bits are
  listed as "bit N".
- Packages: the full list is not written to `report.json`. `os_packages` keeps the count, a 16-hex
  digest of the sorted list and the kernel, microcode, containerd and rke2 versions;
  `packages_differing` (at most 100 entries, with `packages_differing_count`) is computed when the
  hosts are built, against the most common version among the nodes of the cluster that have a list
  (a package missing on a node is "absent"; when versions are tied, every node gets an entry naming
  the other versions). `gpg-pubkey` entries (signing keys) are not packages and are left out.
- Rule placement: the two cluster rules live in `rules/host_rules.py` (`HOST_CLUSTER_RULES`, scope
  `cluster`) since they read the host records; targets are `nodes/os-image` and
  `cpu-model/<model>`. A bundle-only host (no node of that name) is not compared.
- Report: the host side panel keeps its 0.8.0 design (topics in the data block, rendered by the
  script; without scripts the Hosts table and the Cluster tab OS image table are plain HTML).
- Third-party modules (deviation from the spec, which said `intree: N`): the kernel prints an
  `intree: Y` line for in-tree modules and no intree line at all for out-of-tree ones, never `N`. A
  module is therefore out of tree unless `intree: Y` is present; an out-of-tree module signed by SUSE
  (a KMP) is listed too, which keeps HOST-MODULES-THIRD-PARTY consistent with an O taint.
- Taint bit 31: SUSE kernels define `TAINT_NO_SUPPORT` as bit 31, letter `n` ("an unsupported kernel
  module was loaded"), in `patches.suse/add-suse-supported-flag.patch` of SUSE/kernel-source (branch
  SL-16.0, checked 09/12/2026); it is decoded and graded with the module taints (information).
- Locales: load averages with a decimal comma are read; `rpm -qa --last` dates are read in the C form
  and the common `%c` variants (`Thu 06 Aug 2026 01:49:03 AM UTC`, ISO); a date in a localised
  language gives no image build date, the package map still comes from the queryformat list.
- The taint section is found by its file path as the last word of the header (`/bin/cat
  /proc/sys/kernel/tainted` works too). iostat averages each device over the reports after the first
  in which it appears.
- CLUSTER-OS-IMAGE-SKEW gives the number of distinct differing packages counted when the hosts are
  built (`ClusterFacts.packages_differing_total`, before the per-host cap); a report without it says
  "at least N". CLUSTER-MITIGATION-SKEW leaves out hosts without a known CPU model and is not
  evaluable when no two hosts share a model.
