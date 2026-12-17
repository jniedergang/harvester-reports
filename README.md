# harvester-reports

`harvester-reports` is a read-only command-line tool that audits the virtual machines of a
Harvester or SUSE Virtualization cluster against a set of documented hardware and tuning rules
(emulated NIC or disk, missing Windows Hyper-V enlightenments and other Windows guest settings,
domain controller sizing and restore risks, outdated or mixed guest drivers, disk policies,
network and migration settings, live migration and maintenance readiness, backups and Longhorn
redundancy, cluster resilience settings) and the hosts under them (capacity and reservations,
NUMA fit, iSCSI and multipath, disks, network links and MTU, CPU and version homogeneity, host
tuning and time, system journal path and link events, filesystems, SMART, stuck processes) and the
cluster's Warning events and PodDisruptionBudgets, and writes the result as a
self-contained HTML report, plus JSON and CSV files for scripting.

![Problems tab: every finding in one sortable table, most severe first, with severity, kind and theme filters](docs/images/report-problems.png)

![Summary tab: key figures, findings by severity and by theme opening the Problems tab, then the cluster map of hosts and VMs](docs/images/report-summary.png)

![Upgrade tab: go / no-go verdict, the current version and upgrade, then one row per upgrade blocker rule with its state and links](docs/images/report-upgrade.png)

![Findings tab: rules with findings first, one expanded with its rationale, fix and affected targets](docs/images/report-findings.png)

![Virtual machines tab: sortable, filterable table with hardware, OS, driver and finding columns](docs/images/report-vms.png)

![VM side panel: hardware summary, findings grouped by severity with their fix, guest drivers](docs/images/report-vm-panel.png)

![Hosts tab: one row per node, and the host side panel with each value's source and capture date](docs/images/report-host-panel.png)

![Hosts tab views: capacity meters per host with their threshold ticks, and the event timeline of storage, link and kernel events](docs/images/report-capacity-timeline.png)

More screenshots: [Hosts](docs/images/report-hosts.png), [Guest drivers](docs/images/report-drivers.png),
[Cluster](docs/images/report-cluster.png), [Collection](docs/images/report-collection.png),
[rules x hosts heatmap](docs/images/report-heatmap.png), and the dark theme:
[Summary](docs/images/report-summary-dark.png), [Hosts](docs/images/report-hosts-dark.png).

See [QUICKSTART.md](QUICKSTART.md) for a six-step walkthrough.

## What it does, and what it never does

It reads a cluster through `kubectl` (live mode) or an offline Harvester support bundle
(`--bundle` mode), normalises the virtual machines it finds, runs the rules below against them,
and writes the report. Optional inputs (a guest driver CSV, a guest network adapter CSV, a
Prometheus URL) add a few more rules; everything else works without them.

The audit never changes anything on the cluster, never runs a command inside a guest, and never
reads secrets or configmaps. In live mode every call made to the cluster is a `kubectl get`; any other
verb is refused by the code before it reaches `kubectl` (see `harvester_reports/sources/live.py`
and the read-only `ClusterRole` in `examples/rbac-readonly.yaml`). The single, opt-in exception is
`--collect-guest-drivers` (see [Guest drivers](#guest-drivers)): one fixed, read-only `virsh`
query to the guest agent per VM, run in the VM's virt-launcher pod, never in the guest OS.
Only the separate `access create` and `access remove` commands, and `setup` through `access
create` (see [Setting up access](#setting-up-access)), write to a cluster, with an administrator kubeconfig
given explicitly and after a confirmation.

## Requirements

Live mode needs only **Python 3.9+** and **`kubectl`** in `PATH`, nothing to install with pip.

**PyYAML** is only needed for `--bundle` (to parse the support bundle's YAML files) and
`--config` (to parse a YAML threshold override file). It is imported lazily: if it is missing and
one of these options is used, the tool stops with a clear message instead of a traceback.

Two ways to run it:

- Download `harvester-reports-X.Y.Z.zip` from a release (the tool, QUICKSTART, RBAC and config
  examples, the guest driver collector and SHA256SUMS in one folder), unzip it and run
  `python3 harvester-reports.pyz audit ...`. The single-file `harvester-reports.pyz` is also
  attached on its own.
  It is built from this repository with the standard library `zipapp` module
  (`scripts/build-pyz.sh`); it carries no third-party dependency.
- Clone the repository and `pip install .` to get the `harvester-reports` command (this installs
  PyYAML as well, so `--bundle` and `--config` work out of the box), or install the wheel
  attached to a release (`pip install harvester_reports-X.Y.Z-py3-none-any.whl`).

## Setting up access

The audit runs with a dedicated, read-only ServiceAccount. The recommended first step is the
interactive assistant:

```bash
harvester-reports setup [--admin-kubeconfig FILE] [--kubeconfig FILE] [--out audit.yaml]
```

![setup: prerequisites, cluster, audit account, checks and a first audit](docs/images/setup.png)

Five steps: prerequisites (tool, Python, kubectl client version, PyYAML); cluster (administrator
kubeconfig, default `~/.kube/config`, or an audit kubeconfig only: read-only mode, step 3
skipped; the API server is shown and tested, a Rancher proxy URL is replaced by the direct
address and its CA, and a TLS, timeout or 401/403 failure is explained with its fix and can be
retried); audit account (guest drivers or not, token lifetime, ServiceAccount namespace, the plan
of `access create` applied only on an explicit `y`); checks (the `access check` table; a missing
right is explained, for example the ClusterRole behind the exec RoleBindings, and can be fixed on
`y` in admin mode); first audit (default yes, with progress, then the report path, the command
for next time and the cleanup command). Every question has a safe default: pressing Enter never
changes the cluster. No secret is printed. Ctrl-C ends with what was already changed and how to
undo it. It refuses to run without a terminal: scripts use the `access` commands below. Exit
codes: 0 done, 1 a step failed, 2 no terminal or the plan was not applied, 130 interrupted.

`harvester-reports access` does the same in separate, scriptable commands: it sets the account
up, checks it and removes it; it needs an administrator kubeconfig only for `create` and
`remove`.

```bash
harvester-reports access create --admin-kubeconfig ./admin.yaml [--guest-drivers]
harvester-reports audit --kubeconfig ./audit.yaml --cluster-name prod --out report-prod
harvester-reports access remove --admin-kubeconfig ./admin.yaml
```

![access create: plan, objects applied, kubeconfig written and every right checked](docs/images/access-create.png)

- `access create --admin-kubeconfig FILE [--context C] [--namespace default] [--duration 24h]
  [--guest-drivers] [--server URL] [--certificate-authority FILE] [--out audit.yaml] [--yes]`:
  reads the administrator kubeconfig (explicit path; `KUBECONFIG` and `~/.kube` are ignored, as in
  the audit), prints the API server and the plan (each object created or updated, the namespaces
  that get an exec RoleBinding) and asks for confirmation. Without a terminal it refuses unless
  `--yes` is given. It then applies the objects of `examples/rbac-readonly.yaml` (plus, with
  `--guest-drivers`, the ClusterRole of `examples/rbac-guest-drivers.yaml` and its RoleBinding in
  every namespace that has VMs; the manifests are embedded in the tool and a test keeps them
  identical to the example files), reports `created` / `configured` / `unchanged` per object,
  creates a token (`kubectl create token`), writes the kubeconfig (mode 0600, written atomically)
  and runs `access check` on it. The token is read from kubectl's output and written by Python:
  it never appears on a command line, in the output or in an error message. A stale
  `harvester-reports-guest-drivers` RoleBinding is deleted: every one of them without
  `--guest-drivers`, and with it, the ones in a namespace that no longer has a VM (both shown in
  the plan).
- An administrator kubeconfig that goes through Rancher (`/k8s/clusters/` in the URL) is refused
  without `--server https://<cluster VIP>:6443`: the Rancher proxy authenticates Rancher users and
  may not accept a ServiceAccount token. The CA comes from the administrator kubeconfig, or from
  `--certificate-authority` (`certificate-authority-data` of `/etc/rancher/rke2/rke2.yaml` on a
  control-plane node).
- `access check --kubeconfig FILE [--context C] [--guest-drivers]` (read-only): sends a
  `SelfSubjectAccessReview` (`kubectl create --validate=false -f - -o json`, parsing
  `status.allowed`) for `list` on every kind the audit reads (all namespaces), `get` on the
  `guestosinfo` subresource, and `get secrets`, which must answer `no`; plus the identity (`kubectl
  auth whoami`, when the server supports it) and the token expiry read from the token itself (JWT
  `exp`, the API server may shorten the requested duration). A `SelfSubjectAccessReview` is used
  instead of `kubectl auth can-i`: that command resolves the resource through API discovery, and on
  Kubernetes 1.36 it answers `no` for a subresource not itself listed there, such as
  `virtualmachineinstances/guestosinfo`, even when the right is granted. Exec (`pods/exec`, the
  form `create pods/exec` would check a pod named `exec`) is checked both ways: with
  `--guest-drivers`, `create` and `get` (`kubectl exec` negotiates either the classic SPDY
  transport or the newer WebSocket one, a `GET`) must both answer `yes` in each VM namespace;
  without it, the same check across all namespaces must answer `no` (a leftover RoleBinding from
  an earlier run shows as `TOO WIDE`, like a readable secret).
- `access remove --admin-kubeconfig FILE [--context C] [--namespace default] [--yes]`: deletes
  the exec RoleBindings in every namespace, the two ClusterRoles, the ClusterRoleBinding and the
  ServiceAccount (its tokens stop working), after the same plan and confirmation. Running it
  again is harmless. The hint printed after `access create` and by `setup` includes `--namespace`
  when it is not `default`, and `--context` when one was given.
- Exit codes: 0 done and every check passed; 1 an error, or a check failed (`create` still writes
  the kubeconfig and prints which right is missing); 2 a usage error, or the confirmation was
  refused (no terminal without `--yes`, or not answered `y`).

The administrator runner accepts only the calls these commands need: `kubectl apply` of the
embedded objects, `create token` for the audit ServiceAccount, `delete` of the objects listed
above, and reads. The library exposes the same steps as `access_create`, `access_check` and
`access_remove` in `harvester_reports.access` (structured results, `confirm` callback); they are
not part of the stable API yet.

### By hand

The same account without the tool, with the administrator kubeconfig as `KUBECONFIG`:

```bash
kubectl apply -f examples/rbac-readonly.yaml

TOKEN=$(kubectl create token harvester-reports -n default --duration=24h)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw --minify --flatten \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt

kubectl --kubeconfig ./audit.yaml config set-cluster cluster \
  --server="$SERVER" --certificate-authority=./ca.crt --embed-certs=true
kubectl --kubeconfig ./audit.yaml config set-credentials harvester-reports --token="$TOKEN"
kubectl --kubeconfig ./audit.yaml config set-context audit --cluster=cluster --user=harvester-reports
kubectl --kubeconfig ./audit.yaml config use-context audit
unset TOKEN; rm -f ca.crt; chmod 600 audit.yaml
```

## Live audit

```bash
harvester-reports audit --kubeconfig ./audit.yaml --cluster-name prod --out report-prod
```

`examples/rbac-readonly.yaml` grants `get`/`list` on VMs, VM instances, VM instance migrations,
the `KubeVirt` object, nodes, persistent volume claims, storage classes, network attachment
definitions, Harvester settings and VM backups, VLAN configs and cluster networks, Longhorn
volumes and settings, and pods; plus `get` on the guest OS info subresource. Since 0.13.0 it
also grants `get`/`list` on Harvester upgrades, add-ons, network filesystems and block devices,
upgrade plans, Cluster API machines and clusters, fleet clusters and bundles, custom resource
definitions, the Longhorn engines, replicas, volume attachments, backing images, instance
managers, orphans and backup targets, PCI device claims, resource quotas, Helm charts and ingress
classes: re-apply the role after upgrading. Each of these objects is trimmed when read to the
fields the rules use (a backup target keeps its URL scheme only, a CRD its name and Helm
ownership), and only their counts are written to `report.json`. Nothing else, and no verb other
than `get`/`list`.

Least privilege note on pods: the tool lists pods with the label selector
`kubevirt.io=virt-launcher` and keeps, in memory and in the report, only the scheduling fields of
the running launcher pod of each VM (name, node, `nodeSelector`, required node affinity, phase;
since 0.15.0 also the image and the volume mount paths of its compute container), never
environment variables or volumes. Since 0.13.0 it also lists the other pods
(`kubevirt.io!=virt-launcher`) and keeps those of the system namespaces only (`harvester-system`,
`longhorn-system`, `kube-system`, `cattle-*`, `fleet-*`), reduced to their node, phase, Ready
condition, container restarts and last termination, owner, creation time, uid and three labels.
Since 0.14.0 these pods are listed one system namespace at a time (`-n`, from the namespace names:
the role grants `get`/`list` on `namespaces`), so the pods of the other namespaces are never read;
with an older role the namespace list is forbidden and the tool falls back to one list over all
namespaces. The CRDs are read through kubectl's `jsonpath` output (name, Helm managed-by label and
release annotation), never their schemas. Since 0.15.0 the Jobs of `harvester-system` are listed
(`-n harvester-system` only) and reduced to their name, the Harvester upgrade labels, `spec.suspend`,
their conditions and start time, never their pod template. Kubernetes RBAC cannot restrict a `list` by
label, so the granted permission is wider than what is used: drop `pods` from the role if that is
not acceptable, and `VM-MIGRATION-TARGETS` becomes not evaluable. A middle ground: keep `pods` out
of the cluster-wide `ClusterRole` and instead grant it through a `Role` and `RoleBinding` in each
namespace that actually runs VMs, so the `list` permission (still wider than the label selector
needs) is scoped to those namespaces instead of the whole cluster. The Longhorn resources are
optional: on a cluster without Longhorn their absence is not an error, and the Longhorn rules are
not evaluable.

Add `--context NAME` to pick a context other than the kubeconfig's current one, and `--no-guest`
to skip the guest OS info subresource call (one extra request per running VM; faster on a large
fleet, at the cost of the guest OS name when the VMI status does not already carry it).

### Guest drivers

```bash
harvester-reports access create --admin-kubeconfig ./admin.yaml --guest-drivers
# or by hand: kubectl apply -f examples/rbac-guest-drivers.yaml, plus its RoleBinding per namespace
harvester-reports audit --kubeconfig ./audit.yaml --collect-guest-drivers --cluster-name prod --out report-prod
```

`--collect-guest-drivers` (live only; with `--bundle` it is an error) asks the QEMU guest agent of
each running Windows VM for its PCI device drivers (driver name, version and date, PCI vendor and
device ids), which feeds the guest drivers section of the report, `drivers.csv` and the
`DRIVER-MIX` / `DRIVER-OUTDATED` rules. For each running VM whose guest agent is connected, it
runs exactly this, with the same explicit kubeconfig, context and minimal environment as every
other call, no shell, a timeout per call and at most 8 calls in parallel:

```bash
kubectl exec -n <namespace> <virt-launcher pod> -c compute -- \
  virsh qemu-agent-command --timeout 10 <namespace>_<vm> '{"execute":"guest-get-devices"}'
```

(`virsh list --name` is run once per VM needing the fallback, when the KubeVirt `<namespace>_<vm>`
domain name is not found). `--timeout 10` is libvirt's own timeout on the guest agent call, so a
guest agent that never answers cannot hold the `virsh` process, and libvirt's agent lock on the
domain, open forever; the `kubectl exec` call itself has a shorter timeout than a normal `get` call
(30 s by default, a constant in `sources/live.py`, capped to the `--kubeconfig` read timeout if
that is smaller) for the same reason. `guest-get-devices` only reads the device list; no command
runs in the Windows guest (no `guest-exec`), and the code refuses any other `exec` command, and any
unexpected libvirt domain name coming back from the fallback listing, before it reaches `kubectl`.
A VM whose guest OS is unknown (not yet reported) is still queried; if it turns out to
be a Linux guest, the command is not implemented there and the VM is reported as
`guest_drivers_failed`, the same as any other guest agent command it does not support. A guest
already known to be Linux is skipped (the agent implements this command on Windows only).

While the guest agents are queried, the progress is shown on stderr (`guest drivers: 57/190`),
updated in place on a terminal and one line every 10 % otherwise (a log file or a CI job).

Why it needs more than the read-only role: the guest agent is reachable only through libvirt
inside the virt-launcher pod, and Kubernetes has no read-only API for it, so this needs `create`
(and `get`, for the WebSocket transport of recent `kubectl` against an older API server) on
`pods/exec`, granted separately by `examples/rbac-guest-drivers.yaml`. RBAC cannot restrict exec to
one command, so this permission is wider than what the tool uses: the example binds it with a
namespaced `RoleBinding` (repeat it in every namespace that runs VMs to audit), not cluster-wide;
remove the binding(s) after the audit. Without it, the first attempt in a namespace fails with
`exec_forbidden` and stops only that namespace (another namespace, for instance with its own
`RoleBinding`, is still tried), and the report says why driver data is missing for the VMs that
were skipped. Any other per-VM failure (agent not answering, command not supported, timeout) is a
partial error for that VM only.

Without `pods/exec`, collect the same inventory from the guests with
`scripts/collect-guest-drivers.ps1` and pass it with `--drivers-csv` (see
[Optional inputs](#optional-inputs)).

## Bundle audit

```bash
harvester-reports audit --bundle supportbundle_xxx.zip --cluster-name prod --out report-prod
```

A support bundle is a point-in-time snapshot of the VM instance status, so the guest OS name and
the guest agent connection state (as last reported by the agent) are available. It has no live
guest agent connection and no live metrics, so only the rules that need those (CPU throttling,
vCPU delay, RX drops) are reported as "not evaluable" instead of pass or finding. Guest drivers
cannot be queried from a bundle: the report says so, and `--drivers-csv` supplies them.

A bundle generated too soon after a cold boot can hold no `yamls/` directory at all: its collector
skips every resource when API discovery fails (a stale aggregated API, for instance) and says so in
`bundleGenerationError.log`. Such a bundle is audited in a degraded mode (0.14.0): the host files and
logs are read and the host checks run, every rule that needs cluster objects is "not evaluable", and
the VM list is empty. A banner above the tabs and the Collection tab say so, quote the first distinct
lines of `bundleGenerationError.log`, and advise generating a new bundle a few minutes later; the CLI
summary adds a "degraded mode" line, and `report.json` sets `cluster.bundle_incomplete`. The exit code
is the one of any audit that read no VM (1). The archive must still hold the `metadata.yaml` or
`bundleGenerationError.log` that every support bundle has: any other directory or zip without `yamls/`
fails with `bundle_no_yamls`. Library users: `audit(bundle=...)` on such a bundle returns a result
instead of raising `SourceError` (`bundle_no_yamls`, as before 0.14.0); test
`result.clusters[0].cluster.bundle_incomplete` to tell it from an audit of an empty cluster. For any bundle, the Collection tab lists the distinct
lines of `bundleGenerationError.log` (the first 20, each cut at 300 characters; lines about review
APIs are common and harmless), also in `report.json` (`cluster.bundle_generation_errors`, and
`cluster.bundle_generation_errors_total` for the number of distinct lines).

## Host analysis

Since 0.8.0 the audit also checks the hosts (rules with scope `host`, Hosts tab, `hosts.csv`).
Each host datum comes from one of three sources, and the report shows which one and when it was
captured:

- **Kubernetes API** (live or bundle): node capacity, allocatable and reserved resources, roles,
  versions, KubeVirt CPU model and feature labels, Longhorn nodes and disks, VLAN configs and
  statuses, and the VMs placed on each node.
- **Support bundle host files**: for each collected node, its supportconfig archive
  (`nodes/<host>/scc/scc_supportconfig_*.txz`: lscpu and NUMA, kernel command line, meminfo,
  transparent and static huge pages, swap, lsblk with model and scheduler, SMART health, iSCSI
  initiator, sessions and timeouts, `/etc/multipath.conf` merged with its
  `/etc/multipath/conf.d/*.conf` drop-ins in name order as multipathd does, cpupower governor,
  driver and idle states when present, timedatectl, Harvester release), the
  names of its OEM files (`configs/oem/*.yaml`, classified as multipath, udev, iSCSI, NVMe...),
  its kubelet reserved arguments and its kernel logs (`logs/kernel.log*`: machine checks, lockups,
  hung tasks, OOM kills, I/O errors, "beyond end of device", clocksource, link downs, NIC firmware). The archive is read in
  memory, never extracted: member names with an absolute path or `..` are refused, GNU long name
  and pax headers are applied, sizes are capped (a kept file above 96 MiB is skipped, an archive
  stops after 32 GiB decompressed, keeping what was read, with a `host_files_too_large` error),
  and only the files the rules need are kept. Since 0.9.0 the supportconfig also gives the system
  journal (`messages.txt`, 200 000 lines: multipathd path failures and reinstatements, "remaining
  active paths: 0", iSCSI connection errors, rejected logins and session recovery timeouts, kubelet
  eviction and node pressure lines, counted per kind with first and last time and per day; link
  down lines of the NIC drivers and of bonding), the filesystems of `basic-health-check.txt`
  (`df -hT` and `df -i`: space and inodes of the host filesystems, memory, overlay and pod volume
  mounts and the read-only OS image left out), the processes in D or Z state at capture (its `ps`
  filter), SMART details of the local disks (`fs-smartmon.txt`: health, wear, reallocated, pending
  and uncorrectable sectors, NVMe media errors and critical warning, temperature, power-on hours;
  SAN LUNs left out; a disk smartctl could not open in the supportconfig container is counted, not
  guessed) and the NIC firmware printed when the drivers probe the cards (dmesg of `boot.txt`, the
  journal and the kernel log). `messages.txt` and `boot.txt` are streamed in blocks and counted with
  byte searches, never held in memory; `boot.txt` (2.4 GB seen) is scanned in its first 16 MiB
  only, the rest skipped unread.
  Kernel logs are read up to the size recorded when the bundle was listed, only from regular files
  (a symlink, FIFO or device is skipped with `host_files_unsafe`), in blocks; a log above 512 MiB
  is skipped with `host_files_too_large`, and when the current `kernel.log` was not read the
  kernel log rules are not evaluable rather than passing on the rotated logs alone. Nodes are read
  by three worker threads (`HARVESTER_REPORTS_NODE_WORKERS` changes it), each holding one archive
  or nested node zip at a time. Node secrets (`harvester.config`, tokens) are never read; OEM
  files are reduced to their name and categories.
- **Prometheus node-exporter** (`--prometheus`): interface MTU, speed, carrier, error and drop
  rates, bond members, time synchronisation and offset, CPU frequency governor, swap, disk
  latency. A series is matched to a node by `node_uname_info`, a node label or the node IP. The
  offset is `node_timex_offset_seconds`, the kernel's pending clock adjustment (the `offset` of
  `adjtimex`): the correction the kernel is still slewing in, not the offset from the NTP server
  (`chronyc tracking` gives that). A large value still means the clock is far from where the
  time daemon wants it.

A bundle alone gives the API objects and the host files as captured; for the current state, give
it together with a live audit (the API and Prometheus for the current state, the bundle for the
host files):

```bash
harvester-reports audit --kubeconfig ./audit.yaml --bundle supportbundle_xxx.zip \
  --prometheus URL --prometheus-token-file token --cluster-name prod --out report-prod
```

A check whose data is missing for a host is "not evaluable", with the missing source named (no
bundle given, node not collected in the bundle, section absent from the supportconfig, no
node-exporter series); a host out of a rule's scope (no iSCSI, no SAN, no running VM, a witness
node without the `kubevirt.io/schedulable=true` label for `HOST-CPU-MISMATCH`) passes. A host of
the bundle that matches no node of the cluster (removed or renamed since the capture) is shown,
but left out of the rules that compare hosts (not evaluable there).
`HOST-RESERVED-LOW` reports Harvester's default rather than a local mistake: the installer reserves
CPU only, so allocatable memory equals capacity (harvester/harvester#12523, #12269); its fix
recommends lowering memory overcommit first. It compares capacity minus allocatable memory with the kube-reserved memory that
managed Kubernetes services size by tiers ([GKE](https://cloud.google.com/kubernetes-engine/docs/concepts/plan-node-sizes#memory_reservations),
AKS): 25 % of the first 4 GiB, 20 % of the next 4 GiB, 10 % of the next 8 GiB, 6 % of the next
112 GiB and 2 % above 128 GiB (about 27 GiB for 1 TiB; `host_reserved_tiers`,
`host_reserved_above_percent`, or a flat `host_reserved_min_percent`). `HOST-DISK-ERRORS` is
information for a few I/O error lines, a warning from `host_disk_io_error_lines_warn` lines (100)
or any "beyond end of device", critical for a failing SMART health; it names the device when the
kernel line does, and excludes a device lsblk reports as a Longhorn volume (model VIRTUAL-DISK).
`HOST-ISCSI-PATHS` excludes Longhorn's own per-volume iSCSI target and, when sessions cannot be
read, names the configured `iscsiadm -m node` records without grading them (they can outlive a
removed target). `HOST-CLOCKSOURCE` reports kvm-clock as information on a host whose CPU flags
include `hypervisor` (a nested or virtualized host), a warning elsewhere. `HOST-POWER-PROFILE` does
not report the powersave governor under `intel_pstate`, its normal mode.
Thresholds are configuration keys (`host_*` and `longhorn_disk_min_available_percentage` in
`examples/config.yaml`). `HOST-MULTIPATH-PROFILE` compares the multipath device section with the
published values of the storage vendor (first profile: Pure Storage / Everpure FlashArray, from
[Recommended DM-Multipath Settings](https://support.everpuredata.com/r/linux/recommended-dmmultipath-settings)
and [iSCSI on SUSE, Multipath Configuration](https://support.everpuredata.com/r/linux/suse-iscsi-best-practices-multipath-configuration):
`path_selector "service-time 0"`, `path_grouping_policy group_by_prio`, `prio alua`,
`hardware_handler "1 alua"`, `failback immediate`, `path_checker tur`, `fast_io_fail_tmo 10`,
`dev_loss_tmo 600`, `no_path_retry 0` or `fail`, `features "0"`), and the files between hosts; the
effective values are those of `multipath -t`. Existing rules keep their ids: `NODE-OVERCOMMIT` and
`CLUSTER-N1-HEADROOM` still report cluster-level load, `NET-MTU-CONSISTENCY` the configured MTUs,
and `NODE-HYGIENE` cordoned and maintenance nodes, while version differences moved to
`HOST-VERSION-SKEW`.

The 0.9.0 supportconfig rules: `HOST-STORAGE-PATH-EVENTS` is critical when the journal shows every
path of a LUN lost ("remaining active paths: 0") or an iSCSI session recovery timeout within the
last `host_storage_events_recent_days` (7) before the capture, a warning with its date when older;
a warning from `host_storage_path_events_warn` path down episodes and iSCSI error events (10)
within those days, information otherwise (and for kubelet eviction or node pressure lines). A path
down episode lasts from the first down line of a path (multipathd repeats it while the path stays
down, the kernel logs "Failing path" for the same failure; a major:minor of a SCSI disk is mapped
to its sdX name) until it is reported up or reinstated; the kernel and iscsid lines of one iSCSI
connection error count once; reinstated paths are not failures. Times and days are UTC, each kind
shows its age, and the detail states the journal window covered and the busiest day;
`HOST-LINK-FLAPS` warns from `host_link_flaps_warn` link downs of one interface (3; a qede driver
unload at shutdown and virtual interfaces are not counted; journal and kernel log overlap, and a
bond slave's flap is logged by its driver and by bonding, so per interface the source with the most
downs is kept); `HOST-NIC-FIRMWARE-SKEW` compares the firmware per NIC driver between hosts
(information; known only while the probe lines are still in the logs read, and taken from the last
boot only: `boot.txt` first, else the last boot in the journal, else in the kernel log);
`HOST-FS-FULL` warns from `host_fs_warn_percent` (85 %) of space or inodes used, critical from
`host_fs_critical_percent` (95 %); `HOST-DISK-HEALTH` reads the SMART details
(`host_disk_wear_warn_percent` 80, `host_disk_reallocated_warn` 100, `host_disk_temperature_warn_celsius`
65; an NVMe critical warning or an available spare below its threshold is critical; a failed
overall health stays with `HOST-DISK-ERRORS`; SAN LUNs and RAID logical volumes such as HPE
`LOGICAL VOLUME` are left out) and is not evaluable when smartctl could not open the disks, as in
supportconfigs collected without the needed privileges, or sees only RAID logical volumes; `HOST-STUCK-PROCESSES` warns from `host_stuck_processes_warn` processes in D
state at capture (3; fewer, and zombies, are information; supportconfig's own processes and their
children are left out; its `ps` gives no elapsed time, so the count decides) and is not evaluable
when `ps` produced no output in the supportconfig.

The 0.11.0 rules read `uptime`, `mpstat -P ALL`, `/proc/sys/kernel/tainted` and the CPU
vulnerabilities of `basic-health-check.txt`, `iostat -x` of `fs-diskio.txt`, the `modinfo` sections of
`modules.txt` and the package lists of `rpm.txt`. `HOST-LOAD-HIGH` compares the 15-minute load average
with the host threads: information above `host_load_per_thread_info` (1.0), a warning above
`host_load_per_thread_warn` (1.5); on a Harvester host the load counts runnable vCPU threads.
`mpstat` and `iostat` cover about 3 seconds of the collection: they are shown as a snapshot with its
time, and only extreme values raise a finding. `HOST-CPU-SNAPSHOT` (information) reports an %iowait
above `host_cpu_snapshot_iowait_percent` (20), a %steal above `host_cpu_snapshot_steal_percent` (5; a
bare-metal host has none) or one CPU at `host_cpu_snapshot_irq_percent` (100, rounded) of softirq or
hardware interrupts. `HOST-DISK-IO-SNAPSHOT` (information) skips the first iostat report (averages
since boot) and reports a device above `host_disk_io_snapshot_util_percent` (90) utilisation with an
await above `host_disk_io_snapshot_await_ms` (20 ms), naming the OS disk, Longhorn disks and Longhorn
volumes when the disk data tells them apart; iostat prints no time, so its detail says "during the
supportconfig collection". `HOST-KERNEL-TAINTED` decodes the taint bit by bit: D, L, M, B or W is a
warning, the module taints (P, O, E, C, X) and the other bits are information.
`HOST-MODULES-THIRD-PARTY` (information) lists the loaded modules that are out of tree (no
`intree: Y` line in `modinfo`: the kernel prints none for an out-of-tree module, even one signed by
SUSE), have no signer, or a signer that does not name SUSE. The taint table includes the SUSE bit 31
(`n`, unsupported module loaded). `CLUSTER-OS-IMAGE-SKEW` compares the kernel release and the package
versions of the nodes (the OS is an immutable image: install dates are the image build date, shown
per node, not a patch date): a warning on any difference, information when only the microcode
differs; `report.json` keeps per host the key versions (kernel, microcode, containerd, rke2), a digest
of the package list and the packages whose version differs from the other nodes, not the full list.
`HOST-CPU-VULNERABLE` (information) lists the vulnerabilities reported as `Vulnerable` without any
recommendation (mitigations are a security and performance trade-off), and `CLUSTER-MITIGATION-SKEW`
(information) compares the statuses of hosts of the same CPU model (hosts without a known model are
left out, not evaluable when no two hosts share a model). The skew rules pass on a single-node
cluster and are not evaluable with fewer than two readable nodes.

KSM (0.12.0) comes from the Harvester `Ksmtuned` object of each node
(`ksmtuneds.node.harvesterhci.io`, cluster scoped, present in support bundles under
`yamls/cluster/node.harvesterhci.io/v1beta1/ksmtuneds.yaml`): the run strategy (`stop`, `run`,
`prune`), the mode, the ksmd phase and its page counters. The Hosts tab shows the state and the
memory saved (`pages_sharing` x 4 KiB, in MiB), the host panel the counters.
`HOST-KSM-OFF-OVERCOMMIT` (information) reports a host where ksmtuned is not running while the
overcommit-config memory ratio is above 100 % or the guest memory of its running VMs exceeds its
allocatable memory; it is context, not a recommendation to enable KSM blindly (ksmd costs CPU while
it scans, and merged pages are a known side channel between guests of different tenants). It is not
evaluable without Ksmtuned data, nor when the overcommit-config or the guest memory of the host is
unknown and nothing known shows an overcommit (it passes only when both are known). **The live read needs a role update**: `get, list` on `ksmtuneds`
in `node.harvesterhci.io` was added to the role of `access create` and to
`examples/rbac-readonly.yaml`; after upgrading, re-run `access create` or re-apply the example. With
the older role the kind answers `Forbidden` (listed in the Collection tab) and the rule is not
evaluable; the rest of the audit is unchanged.

The Hosts tab also draws an event timeline (0.12.0): storage path and iSCSI failures from the
journal, link downs from the journal or the kernel log, kernel errors and OOM kills from the kernel
log, and failed migrations (on the VM's current node), one row per host and one lane per kind; a
lane whose source was not read for the host says so instead of staying empty. To
keep `report.json` bounded, each host keeps at most the 500 most recent times per kind
(`event_times`), in addition to the counts used by the rules.

## Host and VM rules

These rules read the kernel log, the containerd and kubelet logs and the supportconfig of a bundle, and the
0.13.0 kinds (PCI device claims, resource quotas, block devices). Each one is not evaluable when its data
was not read.

- `VM-QEMU-OOM` names the VM whose qemu the OOM killer chose: each `oom-kill:` summary line of the kernel log
  gives the pod of the killed task, traced to its VM through the current virt-launcher pods, else through
  the pod sandboxes of the containerd log (only the sandboxes of killed pods are kept). A memory cgroup kill
  means the VM outgrew its pod limit; a host-wide kill means the host ran out of memory, which
  `HOST-KERNEL-ERRORS` reports from the host side and now cross-links. Critical from `vm_qemu_oom_repeat`
  kills (2). A node frozen by memory exhaustion without any OOM killer line gives no finding. qemu kills are
  kept in a list of their own (the 200 most recent per host), so the frequent kills of another process cannot
  push them out; when even that cap dropped qemu kills on a host, the rule is not evaluable there besides its
  findings. Kills whose VM cannot be identified (a pod uid that matches no current launcher pod nor sandbox,
  or no pod uid) are grouped in one finding per host that lists the pod uids and their kill counts; the
  critical threshold still applies per pod.
- `HOST-KERNEL-ERRORS` also reports a filesystem the kernel turned read-only (ext4 remount, btrfs forced
  read-only, XFS shutdown, the device kept as named with the time of its last remount; loop devices, which
  hold the read-only root image, are left out) and read-only file system errors of containerd or the
  kubelet on the host's writable paths. Critical for an EROFS error, or for a host disk (one that holds a
  filesystem of the host's `df`) turned read-only within `host_fs_readonly_recent_days` (30) of the capture;
  an older remount, or one of a device holding no host filesystem (a Longhorn volume mounted for a pod), is a
  warning. `MIGRATION-FAILURE-HISTORY` explains a failure when the VMI's last migration ran without
  auto-converge and without post-copy.
- `HOST-KERNEL-ERRORS` (0.14.0) counts the OOM kills kept for a host (the 200 most recent, qemu left to
  `VM-QEMU-OOM`) per pod, the five top pods first: a system pod as namespace/name, a VM's virt-launcher pod
  by its VM, any other pod (another namespace, or a pod gone since) by its uid. The line count stays.
- `HOST-MULTIPATH-RISK` runs explicit checks (multipathd enabled with nothing to multipath, `multipath=off`
  with dm-multipath maps, `nompath` with SAN paths); the unit count against systemd's 131072 makes it
  critical from `host_systemd_units_critical_percent` (80) when the unit list was collected, which a
  support bundle cannot do (no system bus).
- `HOST-SYSTEMD-LEAK` needs both PID 1 above `host_pid1_rss_warn_mib` (2048) and a mount table of
  `host_mountinfo_lines_warn` lines (5000); critical above `host_pid1_rss_critical_percent` (20) of the host
  memory.
- `VMI-STATE-DESYNC` waits `vmi_desync_minutes` (10) before reporting a stuck VMI deletion or an orphan
  virt-launcher pod, so a VM stopping at capture time is not reported.
- `HOST-MGMT-BRIDGE-MAC-DRIFT` needs the host links with their MACs, which the supportconfig of a Harvester
  support bundle does not hold (no `network.txt`): on such a bundle it is not evaluable.

## Events and PodDisruptionBudgets

Since 0.9.0 the audit reads the Kubernetes Warning events (core `events`, listed live with the
field selector `type=Warning`; in a bundle `yamls/namespaced/<namespace>/v1/events.yaml`, the
`events.k8s.io` copies of the same objects are not read) and the PodDisruptionBudgets
(`poddisruptionbudgets.policy`). Each event keeps its reason, involved object, count, first and
last time, source component and the first 300 characters of its message. An event is attached to
its VM when it concerns the VM, its VMI, its virt-launcher pod or the volume claim (or data volume)
of one of its disks, and to its host when it concerns the Node: the VM and host side panels list
them under "Recent warnings". A support bundle holds the events of some namespaces only (the
Collection tab names them): a VM of another namespace shows that its events were not read, never
"no event", and a bundle without any events file leaves `EVENTS-WARNINGS` not evaluable. The
Collection tab also names the namespaces whose PodDisruptionBudgets were read: a bundle omits
empty lists, so a namespace it collected without a `poddisruptionbudgets.yaml` has none, unless its
`bundleGenerationError.log` says listing them failed.

- `EVENTS-WARNINGS` (cluster) aggregates the events by reason (FailedMigration,
  FailedAttachVolume, FailedMount, Evicted, NodeNotReady...), one finding per reason with the most
  repeated object; a reason whose event repeated `events_repeat_warn` times (10) is a warning,
  otherwise information.
- `PDB-BLOCKS-DRAIN` (cluster) reports each PodDisruptionBudget with no disruption allowed and at
  least one expected pod: draining a node that runs one of its pods (maintenance mode, upgrade)
  waits forever. Two kinds are expected and left out: the budgets KubeVirt creates for a VM during
  its live migration (owned by the VirtualMachineInstance, named `kubevirt-disruption-budget-*`),
  and Longhorn's instance manager budgets (`longhorn-system/instance-manager-*`), which Longhorn
  removes itself during a drain according to its node drain policy. It is not evaluable when the
  budgets of a VM namespace were not read, or when a budget has no status yet (a blocking budget
  that was read is still reported).

Both kinds are read-only additions to the role of `access create` and to
`examples/rbac-readonly.yaml` (get and list on `events` in the core group, never on the
`events.k8s.io` copies, and on `poddisruptionbudgets` in `policy`). Re-run `access create` (or
re-apply the example) to grant them; `access check` tests them; without them both rules are not
evaluable.

## Longhorn integrity

Since 0.13.0 ten rules (eleven in 0.14.0) check the Longhorn objects themselves (engines, replicas, volume attachments,
backing images, instance managers, orphans, backup targets, settings, and Harvester's RWX exports)
for states that are known upstream to stall a volume or a node drain. They are cluster-level rules:
each signal gives one finding whose detail names the first `longhorn_detail_max_volumes` (10) volumes
and counts the rest, so a cluster with hundreds of degraded volumes keeps a short report. A kind
that was not read leaves its rule not evaluable, never passed, and a report read back from JSON has
no Longhorn objects, so these rules are not evaluable on a merge of old reports. A bundle is one
point in time: the rules key on states that do not occur in a healthy transition (an inactive
migration engine, a rebuild in progress, a Disabled RWX export with no consumer and the Enabling
state are left out), and the rule texts say which transient state could still show.

- `LONGHORN-MULTIPLE-ACTIVE-ENGINES`, `LONGHORN-ORPHAN-INSTANCE`, `LONGHORN-STUCK-MIGRATION`,
  `LONGHORN-STALE-ATTACHMENT-TICKET`, `LONGHORN-BACKING-IMAGE-UNHEALTHY` and
  `LONGHORN-REBUILD-STALLED` are listed in the Upgrade tab: each can stall a drain or an upgrade.
- `LONGHORN-MULTIPLE-ACTIVE-ENGINES` also reports (0.15.0, target `longhorn/stray-engines`) a volume
  with more than one engine, one of them inactive, stopped and without a node, while the volume has no
  migration requested or running (`spec.migrationNodeID` and `status.currentMigrationNodeID` empty),
  not being deleted and older than `longhorn_stray_engine_min_minutes` (10; the end of a normal
  migration deletes the extra engine, and an engine without a creation time is not reported): a
  migration engine left behind, which makes the automatic engine upgrade and the migration wait on
  each other forever (longhorn/longhorn#14798). Critical when the volume `status.currentImage` differs
  from `spec.image`, a warning otherwise; not evaluable when such an engine exists and the volumes
  were not read. The engines and volumes keep their engine images for it, the engines their creation
  and deletion times.
- `LONGHORN-ORPHAN-INSTANCE` compares the processes each instance manager runs with the Engine and
  Replica objects (any Longhorn version) and reads the Orphan objects of type `engine-instance` and
  `replica-instance` (Longhorn 1.9 and later). Its critical variant is the instance manager
  PodDisruptionBudget that `PDB-BLOCKS-DRAIN` leaves out as expected: reported only on a cordoned
  node, and only when that node holds orphaned instances, a manual `longhorn-api` attachment, or an
  instance manager left from a previous Longhorn version.
- `LONGHORN-REBUILD-STALLED` separates a stalled rebuild from a queued one: a replica in ERR whose
  stopped replacement is younger than `longhorn_rebuild_stalled_hours` (6, from the replacement's
  creation or the ERR replica's `failedAt`) may only wait for a rebuild slot after a node reboot, and
  goes to a `longhorn/rebuild-queued` line one severity lower; so do all ERR rebuilds when deadlocked
  rebuilds exist, since those hold the rebuild slots. The deadlock line keeps its severity. The first
  line also counts the replicas stopped while desired running per node (the five top nodes, then how
  many more), the figure Longhorn engineering asks for.
- `LONGHORN-STORAGE-NETWORK-NOT-APPLIED` reads Longhorn `status.applied` of `storage-network` and of
  both names of the RWX network setting (`storage-network-for-rwx-volume-enabled`, renamed
  `endpoint-network-for-rwx-volume`), and the `configured` condition of the Harvester
  `storage-network` and `rwx-network` settings, with its age.
- `BACKUP-TARGET-UNAVAILABLE` shows the condition message without any URL (the scheme only), like the
  rest of the report.
- `LONGHORN-HOTPLUG-ORPHAN` (0.14.0) reads the KubeVirt hotplug attachment pods (`hp-volume-*`, label
  `kubevirt.io=hotplug-disk`) of the VM namespaces, from the pods files of a bundle, and live with one more
  `get pods` call filtered by that label (no new grant): a Running or Pending one whose owner virt-launcher
  pod is gone or not running (never garbage collected, its volumes stay attached to the node), one Pending for longer than `longhorn_hotplug_pending_minutes` (10) or
  Failed while its VM runs (the hotplugged volumes are not available to the guest), and a claim it mounts
  that no longer exists (in a namespace where some claim was read: none at all means its list failed). A finished pod of a gone VM is harmless and left out, and so is a pod being
  deleted. KubeVirt removes the attachment pod shortly after its owner stops (VM stop, source pod of a
  finished migration), so a stopped owner counts only once it has been stopped for longer than
  `longhorn_hotplug_pending_minutes`, from its container end time (else its Ready condition change), and
  a gone owner only for an attachment pod older than that delay; without these times the pod is not
  evaluable. Only the name, owner, node, claim names, phase, scheduling reason and deletion time of these
  pods are kept, plus the phase and stop time of an owner that is not running.
## Upgrade readiness rules

Since 0.13.0, ten cluster rules (eleven in 0.15.0) read the upgrade, Rancher, fleet and Longhorn objects to say whether
an upgrade can start, or why one in progress does not move. All are flagged `upgrade_blocker`, so
they are rows of the Upgrade tab, and all are not evaluable when the kind they read was not
collected (an older read-only role, or a report read back from JSON). Ages are measured from the
capture time of the data.

- `UPGRADE-STALLED`: the latest `upgrades.harvesterhci.io` is neither Succeeded nor Failed and no
  condition of it or of its upgrade plans changed for `upgrade_stall_hours` (6); while the nodes are
  upgraded one by one, `upgrade_stall_hours_per_node` (2) per node if that is longer. The finding
  names the phase, the nodes not done and the plans not complete (a plan without a `Complete`
  condition is judged by its `applying` list). An upgrade in progress held by nodes paused by the
  administrator (`Node-upgrade paused`) is critical whatever the pause age, even when only paused
  nodes are left: the finding names them and how long they have been paused at least, from the last
  write of the `harvesterhci.io/node-upgrade-pause-map` annotation in the bundle's managed fields
  ("pause age unknown" when absent, as in live mode). Since 0.15.0 a pre-drain Job of the upgrade
  suspended by hand (`spec.suspend: true`, read from the Jobs of `harvester-system`), not already
  complete or failed, is critical
  whatever its age too, and the finding says to unsuspend that same Job, never to delete it (it is
  not recreated).
- `CLUSTER-RECONCILE-PAUSED`: `spec.paused` on `clusters.cluster.x-k8s.io/local` or
  `clusters.fleet.cattle.io/local` in `fleet-local` (the official CAPI-Cluster-Pause pre-check);
  critical during an upgrade.
- `CERT-EXPIRY`: the expiry dates in the RKE2 `CertificateExpirationWarning` and
  `CACertificateExpirationWarning` node events (namespace `default`), and the certificate of the
  `ssl-certificates` setting; expired is critical, within `cert_expiry_warn_days` (30) a warning.
  Events live about an hour, so none seen is not evaluable rather than a pass.
- `MANAGEDCHART-NOT-READY`: the fleet bundle `mcc-harvester` not exactly ready 1 of 1, or a Helm
  bundle with `ready: 0` (the Harvester-Bundles and Helm-Bundles pre-checks; a bundle with no target,
  `desiredReady: 0`, is not counted); critical during an upgrade.
- `LONGHORN-EXPANSION-ERROR`: an engine with `status.lastExpansionError`, one finding per volume;
  critical when the requested size is below the current size or during an upgrade.
- `CRD-ORPHANED-KNOWN`: a CRD of a small built-in list (`volumeremotebackups` and
  `volumeremoterestores`, shipped from v1.8.0) present on an older version or without the
  `harvester-crd` Helm ownership; an upgrade in progress to that version is expected to create them.
- `HARVESTER-DEV-BUILD`: a `server-version` that is not a strict semantic version (a development
  build): Harvester refuses an upgrade from it to a release. A pre-release (`-rc`) is not one.
- `SYSTEM-PODS-UNHEALTHY`: pods of the system namespaces with Ready False for a reason other than
  PodCompleted (the Pod-Status pre-check), one finding per namespace with the first five pods;
  critical when a core component is among them (Longhorn instance manager, manager or CSI pods
  `csi-attacher`, `csi-provisioner`, `csi-resizer`, `csi-snapshotter`, `longhorn-csi-plugin`,
  `longhorn-driver-deployer`, Harvester, KubeVirt `virt-*`). A pod younger than
  `system_pods_min_age_minutes` (5) that never restarted is left out: it is being rolled out at
  capture time.
- `INGRESS-NGINX-LEFTOVER`: on Harvester 1.9.0 or later, the `rke2-ingress-nginx` HelmChart or the
  `nginx` ingress class still present next to Traefik; a warning while an upgrade is in progress.
  nginx alone (an upgrade-toolkit upgrade does not switch) is not reported.
- `UPGRADE-CLEANUP-PENDING`: the latest upgrade ended more than `upgrade_cleanup_grace_hours` (24)
  ago and its `harvesterhci.io/upgradeCleanup` label is still `Pending`; not evaluable when the label
  is absent (versions that predate it).
- `UPGRADE-PAUSE-NOT-APPLIED` (0.15.0): Harvester reads the `upgrade-config` setting once, when the
  Upgrade object is created (the nodes to pause go into the `harvesterhci.io/node-upgrade-pause-map`
  annotation in manual mode, for the listed nodes that exist, or all nodes when none is listed;
  `pauseNodes` is ignored in auto mode), and freezes `shutdownVMOnMigrationFailure` into the
  `harvesterhci.io/shutdown-vm-on-migration-failure` annotation when the nodes start. While an upgrade
  is in progress, a setting in manual mode (with no `pauseNodes`, or naming at least one existing
  node) on an upgrade without the pause map,
  or a `shutdownVMOnMigrationFailure` that differs from its annotation, is a warning: the change has
  no effect on this upgrade. The fix is to write the pause map annotation on the Upgrade object, for
  the nodes that have not reached their pre-drain yet.
- `VM-UEFI-FLASH-SIZE` (0.15.0, a VM rule listed in the Upgrade tab): a running VM with UEFI firmware
  without Secure Boot on a virt-launcher image listed in `launcher_images_uefi_2mb` (default: the
  SLE 15 SP7 images of Harvester 1.7.x and 1.8.x, `registry.suse.com/suse/sles/15.7/virt-launcher:`,
  matched by prefix against the VMI `launcherContainerImageVersion`, else the compute image of the
  running launcher pod) runs the 2 MiB OVMF build, and cannot live-migrate to the 4 MiB firmware of a
  Harvester 1.9 launcher (QEMU "Size mismatch: system.flash0", harvester/harvester#12313): a warning,
  critical while an upgrade to 1.9 is in progress. A launcher pod that mounts a volume on
  `/usr/share/OVMF` (the injected-firmware workaround) is noted, or is an info finding on a newer
  launcher, since the mount exists only in that pod. Before the upgrade a restart does not help: a stop
  and start on 1.8 gets the same 2 MiB launcher again, so plan a restart window or wait for the product
  fix. The workaround documented in harvester#12313: once the upgrade has deployed the 1.9 KubeVirt
  (after SystemServicesUpgraded), stop and start the VM from Harvester (a real power cycle, not a guest
  reboot); the new pod gets the 1.9 launcher and the pre-drain continues.

Not flagged `upgrade_blocker`, so not a row of the Upgrade tab, but tied to the same upgrade:
`VM-EFI-PERSISTENT-NVRAM` (0.15.0) reports a VM with `efi.persistent: true` running on one of those
launchers: it keeps EFI variables written for the 2 MiB firmware, libvirt keeps the existing file, and
after a stop and start on a 1.9 launcher the firmware does not boot while the VM shows Running. Once
the upgrade has deployed the 1.9 KubeVirt (before, the 1.8 launcher writes a 2 MiB NVRAM again), stop
the VM, delete its NVRAM file from the state volume, then start it. Not evaluable for a VM that is not
running; a VM already stuck runs on a 1.9 launcher and passes.

## Optional inputs

- `--drivers-csv FILE`: a CSV with columns `namespace,vm,driver_name,driver_version` and an
  optional `driver_date` (`YYYY-MM-DD`; also optional `vendor_id`, `device_id`, `signature`), see
  `examples/drivers.csv`. It can come from any existing guest inventory, from the `drivers.csv` of
  a previous report, or from `scripts/collect-guest-drivers.ps1`: a read-only PowerShell 5.1 script
  run in each Windows guest (Ansible, GPO, any remote tool) that lists the signed drivers of virtio
  devices and of SUSE or Red Hat drivers from `Win32_PnPSignedDriver` (`-Namespace`, `-VmName`,
  `-OutFile`, `-NoHeader` to concatenate files; Quickstart in its header). The script also
  writes the `signature` column: the signature type of each driver package's catalog, read with
  `Get-AuthenticodeSignature` (see `DRIVER-NOT-WHQL` below). It feeds the guest drivers section
  and the driver mix, outdated driver and WHQL rules. With `--collect-guest-drivers`
  too, the CSV wins for the VMs it lists (explicit operator input); each driver entry records its
  source (`agent` or `csv`). A CSV with a leading `cluster` column (as `drivers.csv` from a merged,
  multi-cluster report has) is filtered to that column's value when `--cluster-name` is given, so
  feeding a multi-cluster `drivers.csv` back to a single named audit does not apply another
  cluster's row to a same-named VM; without `--cluster-name` every row is used regardless of its
  `cluster` column, keyed by `namespace,vm` only.
- `--guest-nics-csv FILE` (0.10.0): the advanced settings of the guest network adapters, written
  by the same collector with `-NicOutFile FILE` (one row per adapter property, columns
  `namespace,vm,adapter,mac,model,driver_name,driver_version,keyword,display_name,value,default,min,max`).
  Neither Harvester nor the guest agent exposes them, and reading them live would mean running code
  in every guest, so the collector is the only source. It reads every physical adapter and every
  virtio, e1000, e1000e or rtl8139 adapter with `Get-NetAdapterAdvancedProperty -AllProperties` and
  keeps the receive and transmit buffers, link speed, RSS, RSS queues, offloads, NDIS poll mode,
  jumbo packet and MTU properties; `default`, `min` and `max` come from the driver itself, not from
  a table in the tool. The `cluster` column and `--cluster-name` filtering work as for
  `--drivers-csv`, and the report's `guest-nics.csv` can be given back; see `examples/guest-nics.csv`. Without it, every VM says
  "guest network settings come from the guest collector (--guest-nics-csv)"; a VM missing from the
  file says "no row for this VM in the guest NIC CSV". Rule `WIN-NIC-RX-BUFFERS` uses it.
- `--guest-software-csv FILE` (0.15.0): what a migration from VMware left in the Windows guests, written
  by the same collector with `-SoftwareOutFile FILE` (columns `namespace,vm,kind,name,version,state,detail`,
  one row per item found, after one row with an empty `kind` that says the VM was collected). It reads,
  without changing anything: the VMware Tools and cloudbase-init programs in the Uninstall registry keys
  (64 and 32 bit, `kind` `program`, `name` and `version`), the `VMTools` and `cloudbase-init` services
  (`service`, `state` the status, `detail` the start type), the `metadata_services` line of
  `cloudbase-init.conf` (`config`, `state` `set`, `not set` or `no file`, `detail` the value) and the
  non-present PnP devices of PCI vendor `15AD` (`ghost_device`, `name` the device name, `state` its class,
  `detail` its instance id). A source that cannot be read (no `Get-PnpDevice` before Windows Server 2016,
  a registry, service or file error) gives a row of `kind` `unavailable` (`name` the source, `detail` the
  reason), and the rule that needs it is not evaluable rather than a pass. A 32-bit PowerShell on 64-bit
  Windows runs the script again in the 64-bit one. Nothing runs through the guest agent. The `cluster` column and
  `--cluster-name` filtering work as for `--drivers-csv`; see `examples/guest-software.csv`. Without it,
  every VM says "guest software comes from the guest collector (--guest-software-csv)"; a VM missing from
  the file says "no row for this VM in the guest software CSV", and the rules `GUEST-VMWARE-TOOLS-LEFTOVER`,
  `GUEST-CLOUDBASE-INIT` and `GUEST-VMWARE-GHOST-DEVICES` are not evaluable for it. The VM side panel
  lists what was found (Guest software). Windows only; Linux guests (open-vm-tools, cloud-init) are not
  read.
- `--prometheus URL --prometheus-token-file FILE --window 24h`: reads CPU throttling, vCPU delay
  and RX drop counters from the Prometheus of Rancher Monitoring, and the node-exporter series of
  the host checks (see [Host analysis](#host-analysis)), as instant queries whose rate or
  increase is computed over the given window, with a bearer token read from `FILE`. Read-only
  queries only.
- `--config FILE`: overrides default thresholds (domain controller name patterns and minimum
  sizing, large VM thresholds, the host checks thresholds, the memory above which single-stream migration is reported, the
  minimum Windows shutdown grace period, latest known VMDP driver versions, the maximum backup
  age, snapshot age and count, the maximum age of a failed migration still counted, the lowest
  acceptable Longhorn minimal available storage percentage, metric warning thresholds, the number of
  volumes a Longhorn integrity finding names (`longhorn_detail_max_volumes`, 10), the window of
  `LONGHORN-IM-RESTARTS` (`longhorn_im_restart_recent_days`, 7), the age under which a system pod
  that never restarted is left out of `SYSTEM-PODS-UNHEALTHY` (`system_pods_min_age_minutes`, 5), the time
  after which a Pending hotplug pod is failing, or one whose owner stopped is orphaned
  (`longhorn_hotplug_pending_minutes`, 10), the virt-launcher images with the 2 MiB UEFI firmware
  (`launcher_images_uefi_2mb`), the age from which an extra Longhorn engine is stray
  (`longhorn_stray_engine_min_minutes`, 10) and the upgrade readiness thresholds); see
  `examples/config.yaml` and the `DEFAULTS` dictionary in `harvester_reports/config.py` for every
  key.

- `--known-issues FILE` (0.13.0): replaces the built-in known issues table with a YAML file of the
  same schema (a site table, or a newer copy, with no new release). Each entry ties an upstream issue
  to version ranges (Harvester, Longhorn, RKE2, kernel) and a condition from a closed vocabulary (a
  setting, an add-on, an object of a collected kind, a kernel module parameter, the node architecture,
  a count), and is evaluated like a rule with its `KI-` id: finding when the versions and the condition
  hold, pass when a known version is outside the range or the condition is known false, `na`
  otherwise. An invalid entry is skipped and reported (`known_issues_invalid`); the Collection tab and
  `report.json` (`cluster.known_issues`) name the table used. Schema, conditions and a Quickstart:
  [docs/known-issues.md](docs/known-issues.md).

- `--vm-annotation KEY` and `--vm-label KEY` (0.14.0, each repeatable, three keys in total at most):
  VM annotations or labels shown as columns, for example the owner or the team a site records on its
  VMs, to route follow-up. Each key gets a column headed `annotation: KEY` or `label: KEY` in the
  Virtual machines tab, the Problems tab and the affected-targets tables of Findings, and a column
  `annotation:KEY` or `label:KEY` appended at the end of `vms.csv` and `findings.csv` (annotation
  keys first, then label keys, in the order given); the cell is empty for a VM without the key and
  for a target that is not a VM. Only the chosen keys are kept, every other annotation and label
  stays out of the report. A key must be a Kubernetes qualified name (`[prefix/]name`, the name at
  most 63 characters, alphanumeric at both ends, with `-`, `_` and `.` inside; the prefix a lower
  case DNS subdomain, each label at most 63 characters), else the audit stops with a configuration
  error before reading anything. Keys that hold a whole object or guest user data are refused the same
  way: any key ending in `last-applied-configuration` (`kubectl.kubernetes.io/last-applied-configuration`
  carries the whole VM spec, inline cloud-init user data included), any ending in `volumeClaimTemplates`
  (`harvesterhci.io/volumeClaimTemplates`), and any whose name contains `userdata`, `user-data`,
  `cloud-init` or `cloudinit`. Each value is cut at read time at 256 characters followed by `…`
  (`VM_METADATA_VALUE_MAX` in `harvester_reports/config.py`), in `report.json`, the CSV files and the
  HTML alike.
  `report.json` records the keys per cluster (`cluster.vm_metadata_keys`, `["annotation:KEY",
  "label:KEY"]`) and the values per VM (`metadata_values`, a mapping of those keys, a key the VM does
  not carry is absent). A merged report shows the union of the keys of its clusters, in first-seen
  order, empty where a cluster was audited without a key. Nothing new is read: the VMs are already
  read in full. The `annotation:` and `label:` columns always come last in `vms.csv` and
  `findings.csv`: a fixed column added by a later release goes before them, so their position changes
  with the release and with the keys chosen. Read these files by header name, not by position.

```bash
harvester-reports audit --kubeconfig ./audit.yaml --cluster-name prod \
  --vm-label example.com/owner --vm-annotation example.com/cost-center --out report-prod
```

## Multi-cluster report

Audit each cluster into its own directory, then combine the `report.json` files into one report:

```bash
harvester-reports audit --kubeconfig ./prod.yaml --cluster-name prod --out report-prod
harvester-reports audit --bundle supportbundle_dr.zip --cluster-name dr --out report-dr
harvester-reports merge report-prod/report.json report-dr/report.json --out report-all
```

`report-all/` gets the same seven files (`report.html`, `report.json`, `vms.csv`, `findings.csv`,
`drivers.csv`, `hosts.csv`, `guest-nics.csv`). The HTML gets a cluster selector ("All clusters" by
default) that filters every tab, a per-cluster table in the Summary, and a cluster column in the
findings, VM and host tables; `vms.csv`, `findings.csv`, `hosts.csv`, `drivers.csv` and `guest-nics.csv` start
with a `cluster` column. Cluster names must
be unique. `merge` also reads the `report.json` files written by 0.1.0.

The HTML report is one self-contained file: no external script, stylesheet, font or image. It has
seven tabs:

- **Summary**: key figures (VMs, Windows VMs, running VMs, hosts, hosts with findings, findings
  per severity, checks not evaluable), collection status (with a link to Collection when it is partial) and the five rules
  that affect the most VMs.
- **Findings**: one row per rule with its severity, scope (`host` for the host rules), affected
  VMs and pass / finding / not evaluable counts; filters by severity, scope and text; a row expands to the rationale, the fix,
  whether a restart is needed, the references and the affected targets.
- **Virtual machines**: the VM table with the number of findings per severity; clicking a VM name
  opens a side panel with its hardware summary, its findings grouped by severity with their fix,
  and its guest drivers.
- **Hosts**: one row per node (roles, CPU, threads, memory, running VMs, vCPU and memory ratios,
  15-minute load per thread, kernel, bridge and bond MTUs, iSCSI sessions, findings per severity),
  sortable and filterable; clicking a host opens a side panel with its findings and its data grouped
  by topic (overview, CPU and memory, storage, network, load and CPU snapshot, disk I/O snapshot,
  kernel taint and third-party modules, CPU vulnerabilities, packages, versions, time and kernel
  log), each value followed by its source and capture date, and the availability of each source.
- **Guest drivers**: see below.
- **Cluster**: nodes (capacity, allocatable, OS image, kernel, labels of interest), the settings
  read, the networks (network attachment definitions, VLAN configs, cluster networks) and, with a
  support bundle, the OS image per node (kernel, microcode, image build date, packages that differ
  from the other nodes).
- **Collection**: per kind, whether it was read, forbidden, absent or failed, with the message;
  for a `Forbidden` the RBAC fix (`access create`, with `--guest-drivers` for exec, or by hand
  re-apply `examples/rbac-readonly.yaml` or the guest-drivers RoleBinding per namespace) and the
  command to check it (`access check`, or `kubectl auth can-i`); guest agent
  coverage, the guest driver collection errors per namespace, and per host which sources were
  available (API, support bundle, Prometheus) and why not.

Every table sorts by clicking a column header (numbers, quantities and versions compare as such,
so 2.6.1.51 comes after 2.6.1.9). The open tab, the cluster and the open VM or host are kept in
the address (`#tab=vms&vm=<namespace>/<name>`, `#tab=hosts&host=<node>`, prefixed with the cluster name in a merged report), so
a link can be shared and the back button works. With scripts disabled the page is a plain document:
every tab is shown stacked in order, with no control that would not work. Printing shows every tab
and expands every detail.

The **Guest drivers** section has, per driver name, the versions found and how many VMs run
each, the latest known version (the `vmdp_latest` threshold) highlighted, older versions marked,
and mixed versions flagged; then the drivers of each VM (namespace, VM, driver, version, date,
source) in a collapsed, filterable table; and how many VMs have no driver data, with the reason
(bundle mode, collection not enabled, VM not running, guest agent not connected, not a Windows
guest, exec forbidden, agent command failed). With signature data (from
`scripts/collect-guest-drivers.ps1`), each version also counts its VMs per signature type
(`whql`, `attestation`, `vendor:<name>`, `unsigned`), the per-VM table and the VM panel show the
signature, and a legend explains the values. `drivers.csv` has the columns `cluster, namespace,
vm, driver_name, driver_version, driver_date, vendor_id, device_id, source, signature` (the
`vms.csv` cell escaping applies), so it can be given back to `--drivers-csv`.

After the drivers, the **Network adapters** part (0.10.0, with `--guest-nics-csv`) counts the VMs
with adapter data (and the reasons for the others), the adapters per model, driver and version,
and for the receive buffers (`NumRcb` on SUSE VMDP, `*ReceiveBuffers`, `MaxRxBuffers` or
`Init.MaxRxBuffers` elsewhere, an unknown keyword is shown raw) how many adapters use each value
and how many are at the default and at the maximum; then one row per adapter (namespace, VM,
adapter, model, driver version, receive and transmit buffers as `value / max`, RSS, RSS queues and
whether the VM has multi-queue on), sortable and filterable. `guest-nics.csv` has the columns of
the collector's file with a leading `cluster` column, one row per adapter property, and the JSON
VM records carry `guest_nics`.

## Reading the report

The report opens on the **Problems** tab when there is at least one finding (the Summary tab
otherwise): every finding in one table, most severe first, then by rule and target, with every
column sortable, filters by severity, target kind (VM, host, cluster, fleet), theme (the rule's
scope) and text, counts that follow the filters, the VM or host side panel on a click on the
target, and the rule's fix on expanding a row. The Summary severity figures open it pre-filtered
(`#tab=problems&sev=critical`). The Findings tab lists the rules with findings first and collapses
the rules with nothing found behind "Show rules without findings (N)" (all are shown in print and
without JavaScript). `findings.csv` uses the same order as the Problems tab.

A **VM state** column (0.14.0), after Target, gives the state of the target VM (its
`printableStatus`: Running, Stopped, Paused, Migrating, ErrorUnschedulable...), empty for a host,
cluster or fleet line; it is in the Problems tab, in the affected-targets table of each rule in
Findings, and at the end of `findings.csv` (`vm_state`). The **Running VMs only** chip of the
Problems tab, off by default, keeps the findings whose VM state is Running, Migrating or Paused, together with the other
filters (without JavaScript the column is plain text and the chip is absent, as the other filters).

The **Upgrade** tab (0.13.0), after Summary, is a go / no-go checklist before a Harvester upgrade:
the rules whose failure stalls a node drain or takes a VM down during the upgrade (non-migratable
VMs, VMs without a migration target, eviction strategy, PodDisruptionBudgets, N-1 headroom, Longhorn
redundancy, failed migrations) and the known issues flagged `upgrade_blocker`. Each row has a state,
**blocker** (a critical finding), **to check** (a warning or info finding), **OK** (passed on every
target and part, nothing left unevaluated), **partly evaluated** (passed where it could be checked, but
some targets or parts were not evaluable: CERT-EXPIRY, for example, checks the custom UI certificate but
not the node certificates once their events are gone) or **not evaluable** (data missing, never a pass);
partly evaluated rows count with the not evaluable ones in the verdict. Each row also has its counts, a link to the rule and one to the Problems tab
filtered on it; the verdict above it says No-go, Check first, Not decided or Go. The top line gives
the current Harvester version and the latest upgrade (state, versions, node states) when the upgrades
were read. The tab reads the same without JavaScript.

Visual views (0.12.0) sit next to the tables they summarise, each with a table equivalent below it
("... as a table"); they are drawn when the report is written (SVG and HTML), so they are present
without JavaScript and in print, and the script only adds tooltips and clicks:

- Summary: findings by severity as a segmented bar and by theme as ranked bars (each opens the
  Problems tab filtered), and a cluster map: one bar per host, one segment per running VM sized by
  memory (or vCPU, with the switch above it) and coloured by its worst finding, a dashed mark at
  the host capacity (allocatable memory; threads x the overcommit-config cpu ratio for vCPU) and a
  label on a host above it. A click on a segment opens the VM panel; stopped VMs are listed under
  the map.
- Hosts: capacity meters per host (vCPU per thread, guest memory over allocatable, 15-minute load
  per thread, Longhorn storage used), each with a tick at its threshold and the warning colour only
  above it, and the event timeline.
- Findings: a rules x hosts heatmap, VMs affected per rule and host (a host rule counts once),
  reached from a link at the top of the tab and scrolling in its own box so the host row stays in
  view; a cell opens the Problems tab filtered on that rule and host
  (`#tab=problems&rule=R&on=HOST`, a link that can be shared).

On a narrow screen the charts keep a minimum width and scroll sideways.

Every rule id, column header, severity badge, stat tile, VM and host name has a tooltip (hover,
keyboard focus or touch; Escape closes it). The report follows the system's light or dark setting;
the button at the top right switches it and the browser remembers the choice. Print is always light.

Each rule is evaluated against every VM (or once against the whole fleet) and lands in one of
three states: **pass** (compliant, including when a VM is out of the rule's scope), **finding**
(not compliant), or **not evaluable** (the data needed to check it is missing). Findings carry a
severity, **critical**, **warning**, or **info**, and each rule states whether applying the fix
needs a guest or VM restart.

| ID | Title | Severity | Reference |
|----|-------|----------|-----------|
| `AGENT-MISSING` | Guest agent not connected | warning | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `BACKUP-COVERAGE` | VM disks without a recent backup | warning | [link](https://docs.harvesterhci.io/v1.8/vm/backup-restore) |
| `BACKUP-TARGET-UNAVAILABLE` | Backup target unavailable | warning | [link](https://docs.harvesterhci.io/v1.8/vm/backup-restore) |
| `CERT-EXPIRY` | Certificate expired or about to expire | critical | [link](https://github.com/harvester/harvester/issues/3863) |
| `CLUSTER-MITIGATION-SKEW` | CPU vulnerability status differs between hosts of the same CPU model | info | [link](https://docs.kernel.org/admin-guide/hw-vuln/index.html) |
| `CLUSTER-N1-HEADROOM` | Not enough room to absorb the loss of the busiest node | warning | [link](https://docs.harvesterhci.io/v1.8/host/) |
| `CLUSTER-OS-IMAGE-SKEW` | OS image differs between nodes | warning | [link](https://docs.harvesterhci.io/v1.8/upgrade/index) |
| `CLUSTER-RECONCILE-PAUSED` | Local cluster reconciliation paused | warning | [link](https://github.com/harvester/harvester/issues/10713) |
| `CLUSTER-RESILIENCE-SETTINGS` | Cluster settings that weaken recovery | info | [link](https://docs.harvesterhci.io/v1.8/advanced/index) |
| `CPU-LIMIT-EQ-VCPU` | CPU limit equal to the vCPU count | info | [link](https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/) |
| `CPU-MODEL-NOT-PORTABLE` | CPU model that limits live migration | warning | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `CRD-ORPHANED-KNOWN` | Known CRD present too early or without its Helm owner | warning | [link](https://github.com/harvester/harvester/pull/9925) |
| `DC-ANTIAFFINITY` | Domain controller pair without anti-affinity | warning | [link](https://kubevirt.io/user-guide/compute/node_assignment/) |
| `DC-RESTORE-ROLLBACK` | Domain controller restored from a VM snapshot or backup rolls back AD | info | [link](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/virtualized-domain-controllers-hyper-v) |
| `DC-SIZING` | Undersized domain controller | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |
| `DISK-CACHE-POLICY` | Disk cache or error policy deviating from the safe defaults | warning | [link](https://kubevirt.io/user-guide/storage/disks_and_volumes/) |
| `DISK-FILESYSTEM-MODE` | VM disk on a Filesystem-mode volume | info | [link](https://kubevirt.io/user-guide/storage/disks_and_volumes/) |
| `DRIVER-MIX` | Mixed guest driver versions | info | [link](https://github.com/SUSE/vmdp/releases) |
| `DRIVER-NOT-WHQL` | VMDP driver not WHQL signed | info | [link](https://www.suse.com/download/suse-vmdp/) |
| `DRIVER-OUTDATED` | Guest driver older than the latest known release | info | [link](https://github.com/SUSE/vmdp/releases) |
| `EVENTS-WARNINGS` | Kubernetes Warning events | info | [link](https://kubernetes.io/docs/reference/kubernetes-api/cluster-resources/event-v1/) |
| `EVICTION-STRATEGY-NONE` | VM shut down instead of migrated during node maintenance | warning | [link](https://kubevirt.io/user-guide/cluster_admin/node_maintenance/) |
| `GUEST-CLOUDBASE-INIT` | Windows guest with cloudbase-init not set up for Harvester | warning | [link](https://cloudbase-init.readthedocs.io/en/latest/services.html) |
| `GUEST-VMWARE-GHOST-DEVICES` | Windows guest keeps non-present VMware devices | info | [link](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax) |
| `GUEST-VMWARE-TOOLS-LEFTOVER` | Windows guest still has VMware Tools | warning | [link](https://docs.harvesterhci.io/v1.8/advanced/addons/vmimport) |
| `HARVESTER-DEV-BUILD` | Harvester development build | warning | [link](https://github.com/harvester/go-common/blob/main/version/version.go) |
| `HOST-BOND-DEGRADED` | Bond with inactive members | warning | [link](https://docs.harvesterhci.io/v1.8/networking/index) |
| `HOST-CLOCKSOURCE` | Host clocksource is not tsc | warning | [link](https://docs.kernel.org/timers/timekeeping.html) |
| `HOST-CPU-MISMATCH` | CPU model or features differ between hosts | warning | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `HOST-CPU-OVERCOMMIT` | Host vCPU overcommit above the configured ratio | warning | [link](https://kubevirt.io/user-guide/compute/node_overcommit/) |
| `HOST-CPU-SNAPSHOT` | CPU snapshot with I/O wait, steal or one CPU saturated by interrupts | info | [link](https://man7.org/linux/man-pages/man1/mpstat.1.html) |
| `HOST-CPU-VULNERABLE` | CPU vulnerability reported as not mitigated | info | [link](https://docs.kernel.org/admin-guide/hw-vuln/index.html) |
| `HOST-DISK-ERRORS` | Disk I/O errors in the kernel log or failing SMART health | warning | [link](https://docs.harvesterhci.io/v1.8/troubleshooting/harvester) |
| `HOST-DISK-HEALTH` | Local disk wear, bad sectors or temperature from SMART | warning | [link](https://www.smartmontools.org/wiki/FAQ) |
| `HOST-DISK-IO-SNAPSHOT` | Disk saturated with high latency in the I/O snapshot | info | [link](https://man7.org/linux/man-pages/man1/iostat.1.html) |
| `HOST-DISK-SCHEDULER` | I/O scheduler other than none or mq-deadline on flash devices | info | [link](https://docs.kernel.org/block/blk-mq.html) |
| `HOST-FS-FULL` | Host filesystem almost full | warning | [link](https://docs.harvesterhci.io/v1.8/troubleshooting/harvester) |
| `HOST-ISCSI-INITIATOR-DUP` | Same iSCSI initiator name on several hosts | critical | [link](https://github.com/open-iscsi/open-iscsi/blob/master/README) |
| `HOST-ISCSI-PATHS` | iSCSI paths per target differ between hosts or below the minimum | warning | [link](https://github.com/open-iscsi/open-iscsi/blob/master/README) |
| `HOST-KERNEL-ERRORS` | Hardware errors, lockups or OOM kills in the kernel log | warning | [link](https://docs.harvesterhci.io/v1.8/troubleshooting/harvester) |
| `HOST-KERNEL-TAINTED` | Kernel tainted | warning | [link](https://docs.kernel.org/admin-guide/tainted-kernels.html) |
| `HOST-KSM-OFF-OVERCOMMIT` | KSM not running on a host with memory overcommit | info | [link](https://docs.harvesterhci.io/v1.8/host/#ksmtuned-mode) |
| `HOST-LINK` | Uplink down or at a different speed | warning | [link](https://docs.harvesterhci.io/v1.8/networking/index) |
| `HOST-LINK-FLAPS` | Network interface link going down repeatedly | warning | [link](https://docs.harvesterhci.io/v1.8/networking/index) |
| `HOST-LOAD-HIGH` | Host load average above its thread count | warning | [link](https://docs.kernel.org/filesystems/proc.html) |
| `HOST-MEM-OVERCOMMIT` | Guest memory of running VMs above the host allocatable memory | warning | [link](https://kubevirt.io/user-guide/compute/node_overcommit/) |
| `HOST-MGMT-BRIDGE-MAC-DRIFT` | Management bridge MAC differs from its uplink | critical | [link](https://github.com/harvester/harvester/issues/11260) |
| `HOST-MODULES-THIRD-PARTY` | Kernel modules that are not SUSE in-tree | info | [link](https://docs.kernel.org/admin-guide/module-signing.html) |
| `HOST-MTU` | Interface MTU differs between hosts or below the cluster network | warning | [link](https://docs.harvesterhci.io/v1.8/networking/index) |
| `HOST-MULTIPATH-PROFILE` | Multipath settings differ from the storage vendor values | warning | [link](https://support.everpuredata.com/r/linux/recommended-dmmultipath-settings) |
| `HOST-MULTIPATH-RISK` | Multipath set-up that can break a host | warning | [link](https://docs.harvesterhci.io/v1.8/advanced/csidriver) |
| `HOST-NIC-ERRORS` | Interface errors or drops above the threshold | warning | [link](https://docs.harvesterhci.io/v1.8/networking/index) |
| `HOST-NIC-FIRMWARE-SKEW` | NIC firmware differs between hosts | info | [link](https://docs.harvesterhci.io/v1.8/host/) |
| `HOST-NTP` | Host clock not synchronised | warning | [link](https://chrony-project.org/doc/4.6/chrony.conf.html) |
| `HOST-NUMA-FIT` | Running VM larger than one NUMA node of its host | warning | [link](https://kubevirt.io/user-guide/compute/numa/) |
| `HOST-POWER-PROFILE` | CPU power saving favours energy over latency | info | [link](https://docs.kernel.org/admin-guide/pm/cpufreq.html) |
| `HOST-RESERVED-LOW` | Too little memory reserved for the host system | warning | [link](https://github.com/harvester/harvester/issues/12523) |
| `HOST-SLOW-DISK-ETCD` | Longhorn disk on rotational media | warning | [link](https://docs.harvesterhci.io/v1.8/install/requirements) |
| `HOST-STORAGE-PATH-EVENTS` | Storage path failures or node pressure in the system journal | warning | [link](https://documentation.suse.com/sles/15-SP7/html/SLES-all/cha-multipath.html) |
| `HOST-STUCK-PROCESSES` | Processes stuck in D state or zombies on a host | warning | [link](https://docs.kernel.org/filesystems/proc.html) |
| `HOST-SWAP` | Swap enabled on a host | warning | [link](https://kubernetes.io/docs/concepts/cluster-administration/swap-memory-management/) |
| `HOST-SYSTEMD-LEAK` | systemd memory grown with a piled-up mount table | warning | [link](https://github.com/systemd/systemd/issues/37939) |
| `HOST-THP-HUGEPAGES` | Huge pages reserved but unused | info | [link](https://docs.kernel.org/admin-guide/mm/transhuge.html) |
| `HOST-VENDOR-RULES-MISSING` | Storage or kernel OEM files present on some hosts only | warning | [link](https://docs.harvesterhci.io/v1.8/host/) |
| `HOST-VERSION-SKEW` | Kernel, OS, kubelet or Harvester version differs between hosts | info | [link](https://docs.harvesterhci.io/v1.8/host/) |
| `HW-EMULATED-DISK` | Emulated disk bus | critical | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `HW-EMULATED-NIC` | Emulated network card | critical | [link](https://kubevirt.io/user-guide/network/interfaces_and_networks/) |
| `INGRESS-NGINX-LEFTOVER` | ingress-nginx left next to Traefik | critical | [link](https://github.com/harvester/harvester/issues/10067) |
| `INVTSC-WINDOWS` | Invariant TSC required on a Windows VM | warning | [link](https://bugzilla.redhat.com/show_bug.cgi?id=2100054) |
| `KI-ADDON-VCLUSTER-DEPRECATED` | rancher-vcluster add-on deprecated | info | [link](https://github.com/harvester/harvester/issues/10650) |
| `KI-ARM-CPU-PINNING` | CPU pinning breaks VMs on arm64 nodes before Harvester 1.7.1 | info | [link](https://github.com/harvester/harvester/issues/9783) |
| `KI-CPU-HT-TOPOLOGY-1-9-0` | Live migrations fail with an ht CPU feature mismatch after the upgrade to 1.9.0 | warning | [link](https://github.com/harvester/harvester/issues/11615) |
| `KI-CVE-2024-21626-RUNC` | runc container escape (CVE-2024-21626) before Harvester 1.2.2 | critical | [link](https://github.com/rancher/rke2/releases/tag/v1.26.13%2Brke2r1) |
| `KI-CVE-2025-1974-INGRESS-NGINX` | ingress-nginx admission controller vulnerable to CVE-2025-1974 | critical | [link](https://github.com/harvester/harvester/issues/7941) |
| `KI-CVE-2026-53359-JANUSCAPE` | KVM shadow paging use-after-free (CVE-2026-53359) in the host kernel | critical | [link](https://github.com/harvester/harvester/issues/11209) |
| `KI-CVE-2026-98432` | IPv4 options use-after-free (CVE-2026-98432) in the host kernel | critical | [link](https://github.com/harvester/harvester/issues/12110) |
| `KI-CVE-2026-99999-PWNESCAPE` | IPv4 checksum guest-to-host escape (CVE-2026-99999) in the host kernel | critical | [link](https://github.com/harvester/harvester/issues/11998) |
| `KI-KUBECONFIG-ENDPOINT-REGRESSION` | Harvester kubeconfig endpoint refuses non-admin users on 1.7.2 and 1.8.1 | warning | [link](https://github.com/harvester/harvester/issues/11129) |
| `KI-KVM-NESTED-ENABLED` | Nested virtualization enabled in the KVM module | info | [link](https://github.com/harvester/harvesterhci.io/pull/113) |
| `KI-LH-PROXY-BACKING-IMAGE` | Backing image downloads fail with an HTTP proxy on Harvester 1.7 | critical | [link](https://github.com/longhorn/longhorn/issues/12779) |
| `KI-LONGHORN-V2-WORKQUEUE` | Kernel workqueue lockups with the Longhorn V2 data engine | warning | [link](https://github.com/harvester/harvester/issues/11030) |
| `KI-NIC-RENAME-1-7-0` | Upgrade from 1.6 to 1.7.0 can rename network interfaces | critical | [link](https://github.com/harvester/harvester/issues/9802) |
| `KI-NTP-SYNC-STATUS` | node-manager NTP sync status floods on 1.4.0 to 1.4.2 and 1.5.0 | info | [link](https://github.com/harvester/harvester/issues/7696) |
| `KI-PCIDEVICE-HOTPLUG-LIBVIRT55` | PCI passthrough VMs fail with a hotplugged volume on Harvester 1.7.0, 1.7.1 and 1.8.0 | warning | [link](https://github.com/harvester/harvester/issues/10505) |
| `KI-VM-DHCP-CONTROLLER-1-6` | vm-dhcp-controller 1.6 gives no address to new VMs | warning | [link](https://github.com/harvester/harvester/issues/9212) |
| `LARGE-VM-PLACEMENT` | Large VM without dedicated CPU placement | info | [link](https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/) |
| `LONGHORN-BACKING-IMAGE-UNHEALTHY` | Longhorn backing image without a ready copy | warning | [link](https://github.com/harvester/harvester/issues/10453) |
| `LONGHORN-DISK-PRESSURE` | Longhorn disk short of free space or not schedulable | warning | [link](https://longhorn.io/docs/1.9.0/references/settings/) |
| `LONGHORN-EXPANSION-ERROR` | Longhorn volume expansion error | warning | [link](https://github.com/longhorn/longhorn/issues/5513) |
| `LONGHORN-HOTPLUG-ORPHAN` | Hotplug volume attachment pod orphaned or failing | warning | [link](https://kubevirt.io/user-guide/storage/hotplug_volumes/) |
| `LONGHORN-IM-RESTARTS` | Longhorn instance manager restarts | warning | [link](https://github.com/longhorn/longhorn/issues/9851) |
| `LONGHORN-MULTIPLE-ACTIVE-ENGINES` | Longhorn volume with more than one active engine | critical | [link](https://github.com/longhorn/longhorn/issues/6642) |
| `LONGHORN-ORPHAN-INSTANCE` | Orphaned Longhorn engine or replica process | warning | [link](https://github.com/longhorn/longhorn/issues/6764) |
| `LONGHORN-REBUILD-STALLED` | Longhorn replica rebuild stalled | warning | [link](https://github.com/longhorn/longhorn/issues/13914) |
| `LONGHORN-REDUNDANCY` | Longhorn volume or setting with weak redundancy | warning | [link](https://longhorn.io/docs/latest/references/settings/) |
| `LONGHORN-SHAREMANAGER-UNHEALTHY` | RWX export wanted but not served | warning | [link](https://github.com/harvester/harvester/issues/12081) |
| `LONGHORN-STALE-ATTACHMENT-TICKET` | Manual Longhorn attachment on another node than the VM | warning | [link](https://github.com/harvester/harvester/issues/6264) |
| `LONGHORN-STORAGE-NETWORK-NOT-APPLIED` | Storage network setting not applied | warning | [link](https://longhorn.io/docs/1.10.0/advanced-resources/deploy/storage-network/) |
| `LONGHORN-STUCK-MIGRATION` | Longhorn volume stuck in a migration | critical | [link](https://github.com/longhorn/longhorn/issues/11479) |
| `MANAGEDCHART-NOT-READY` | Managed chart bundle not ready | warning | [link](https://github.com/harvester/harvester/issues/8655) |
| `MET-CPU-THROTTLE` | Compute container CPU throttling (measured) | warning | |
| `MET-RX-DROPS` | Packets dropped towards the guest (measured) | info | |
| `MET-VCPU-DELAY` | vCPU waiting for host CPU (measured) | warning | |
| `MIGRATION-BANDWIDTH` | Migration bandwidth not set | info | [link](https://github.com/harvester/harvester/issues/10482) |
| `MIGRATION-FAILURE-HISTORY` | VM with failed live migrations | warning | [link](https://kubevirt.io/user-guide/cluster_admin/migration_policies/) |
| `MIGRATION-NETWORK` | No dedicated VM migration network | info | [link](https://docs.harvesterhci.io/v1.8/advanced/vm-migration-network) |
| `MIGRATION-SINGLE-STREAM` | Large VM migrated over a single stream | info | [link](https://kubevirt.io/user-guide/compute/live_migration/) |
| `NAD-CONTAINER-IF` | Bridge network without disableContainerInterface | warning | [link](https://github.com/harvester/harvester/issues/10653) |
| `NET-MTU-CONSISTENCY` | Inconsistent MTU in a cluster network | warning | [link](https://docs.harvesterhci.io/v1.8/networking/index) |
| `NET-SINGLE-QUEUE` | Single network queue on a multi-vCPU VM | info | [link](https://kubevirt.io/user-guide/network/interfaces_and_networks/) |
| `NO-STORAGE-NETWORK` | Longhorn without a dedicated storage network | warning | [link](https://docs.harvesterhci.io/v1.8/advanced/storagenetwork) |
| `NODE-HYGIENE` | Node state differences | info | [link](https://docs.harvesterhci.io/v1.8/host/) |
| `NODE-OVERCOMMIT` | Host overcommit above thresholds | info | |
| `PANIC-DEVICE` | Hyper-V panic device on a Windows VM | warning | [link](https://www.qemu.org/docs/master/system/i386/hyperv.html) |
| `PCIDEVICE-CLAIM-ORPHANED` | PCI device claim left over or without a user | info | [link](https://github.com/harvester/harvester/issues/4796) |
| `PDB-BLOCKS-DRAIN` | PodDisruptionBudget that blocks node drains | warning | [link](https://kubernetes.io/docs/tasks/run-application/configure-pdb/) |
| `QUOTA-BLOCKS-MIGRATION` | Namespace quota that blocks live migration | warning | [link](https://github.com/harvester/harvester/issues/3124) |
| `RUNSTRATEGY-HA-GAP` | VM not restarted automatically after a failure | info | [link](https://kubevirt.io/user-guide/compute/run_strategies/) |
| `SNAPSHOT-ACCUMULATION` | Old or numerous VM snapshots | info | [link](https://docs.harvesterhci.io/v1.8/vm/backup-restore) |
| `SYSTEM-PODS-UNHEALTHY` | System pods not Ready | warning | [link](https://github.com/harvester/upgrade-helpers/blob/main/pre-check/v1.x/check.sh) |
| `UPGRADE-CLEANUP-PENDING` | Upgrade cleanup not finished | warning | [link](https://github.com/harvester/harvester/issues/8934) |
| `UPGRADE-MIGRATION-FAILURE-POLICY` | Upgrade policy for VMs that cannot be migrated | info | [link](https://docs.harvesterhci.io/v1.8/upgrade/index) |
| `UPGRADE-PAUSE-NOT-APPLIED` | Upgrade setting changed after the upgrade started | warning | [link](https://docs.harvesterhci.io/v1.9/upgrade/index) |
| `UPGRADE-STALLED` | Harvester upgrade stalled | critical | [link](https://docs.harvesterhci.io/v1.8/upgrade/index) |
| `VM-EFI-PERSISTENT-NVRAM` | UEFI VM with persistent EFI variables from the 2 MiB firmware | warning | [link](https://github.com/harvester/harvester/issues/12313) |
| `VM-MIGRATION-TARGETS` | Running VM with fewer than two migration targets | critical | [link](https://kubevirt.io/user-guide/compute/node_assignment/) |
| `VM-NOT-MIGRATABLE` | Running VM that cannot live migrate | critical | [link](https://kubevirt.io/user-guide/compute/live_migration/) |
| `VM-OVERCOMMIT-STALE` | VM requests computed from an older overcommit-config | info | [link](https://docs.harvesterhci.io/v1.8/advanced/index#overcommit-config) |
| `VM-QEMU-OOM` | VM killed by the out-of-memory killer | warning | [link](https://github.com/harvester/harvester/issues/2419) |
| `VM-RESTART-REQUIRED` | VM spec changes waiting for a restart | info | [link](https://kubevirt.io/user-guide/user_workloads/vm_rollout_strategies/) |
| `VM-UEFI-FLASH-SIZE` | UEFI VM that cannot live-migrate to a Harvester 1.9 launcher | warning | [link](https://github.com/harvester/harvester/issues/12313) |
| `VMI-OUTDATED-LAUNCHER` | VM still running an outdated virt-launcher image | warning | [link](https://kubevirt.io/user-guide/cluster_admin/updating_and_deletion/) |
| `VMI-PAUSED-OR-ERROR` | VM paused on I/O error or in an error state | critical | [link](https://kubevirt.io/user-guide/user_workloads/lifecycle/) |
| `VMI-STATE-DESYNC` | VM instance out of sync with KubeVirt | warning | [link](https://github.com/kubevirt/kubevirt/issues/16891) |
| `WIN-CLOCK-UTC` | Windows VM clock presented in UTC | warning | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/#clock) |
| `WIN-HYPERV` | Windows without the recommended Hyper-V enlightenments | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |
| `WIN-LEFTOVER-DEVICES` | Windows VM with leftover installation devices | info | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `WIN-MEMORY-HOTPLUG-NO-DRIVER` | Windows VM with memory hot-added without a guest driver | warning | [link](https://kubevirt.io/user-guide/compute/memory_hotplug/) |
| `WIN-NIC-RX-BUFFERS` | Windows guest NIC receive buffers below the adapter maximum | info | [link](https://github.com/SUSE/vmdp/releases) |
| `WIN-RESERVED-MEMORY` | Windows VM above 8 GiB with less than 256 MiB reserved memory | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |
| `WIN-SHUTDOWN-GRACE` | Windows VM shutdown grace period below the threshold | warning | [link](https://docs.harvesterhci.io/v1.8/advanced/index#default-vm-termination-grace-period-seconds) |
| `WIN-SQL-64LP-NUMA` | Windows VM above 64 vCPU in a single NUMA node | critical | [link](https://kubevirt.io/user-guide/compute/numa/) |
| `WIN-SQL-SOCKET-LIMIT` | Windows VM with more vCPU sockets than SQL Server Standard uses | warning | [link](https://learn.microsoft.com/en-us/sql/sql-server/compute-capacity-limits-by-edition-of-sql-server) |
| `WIN-TIMERS` | Windows clock timers not as recommended | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |
| `WIN-TPM-NOT-PERSISTENT` | Windows 11 / Server 2025 or later without persistent TPM or Secure Boot | info | [link](https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements) |
| `WIN-VBS-NESTED` | Windows 11 / Server 2025 guest may run VBS nested | warning | [link](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/) |

This table is generated from `all_rules()` in `harvester_reports/rules/base.py`; the HTML report
shows the same rules with their full rationale and fix text.

Where some rules get their data:

- `WIN-VBS-NESTED` needs the Windows version reported by the guest agent (build 22000 or later
  means Windows 11 or Server 2025; the build wins over the name, which the agent can report as
  "Windows 10" on Windows 11). A VM without a CPU model uses the `cpuModel` of the `KubeVirt`
  object, `host-model` when unset.
- `WIN-SHUTDOWN-GRACE` prefers `terminationGracePeriodSeconds` from the running VMI (the value
  actually in effect), then from the VM spec, then KubeVirt's own default (180 s); the Harvester
  `default-vm-termination-grace-period-seconds` setting (120 s by default) is only copied into a
  VM created or updated without one, so it never retroactively changes an existing VM and is only
  reported in the finding detail, not used to decide pass/fail.
- `WIN-RESERVED-MEMORY` computes the reserved memory as `limits.memory` minus guest memory (the
  webhook sets guest memory to the limit minus the `harvesterhci.io/reservedMemory` annotation;
  without it, minus 100 MiB); the annotation is used only when the guest memory is not in the
  spec. The `additional-guest-memory-overhead-ratio` setting multiplies KubeVirt's own computed
  memory overhead rather than adding a fixed amount; above 0 (Harvester's own default is 1.5 since
  1.4) it covers the same risk and the rule passes without checking the reserved memory, so on a
  current cluster this rule mainly matters when the setting has been set to 0 or on an older
  Harvester version. Not evaluable when the `Setting` kind was not read at all (distinct from the
  setting being read and simply absent or 0, which still runs the per-VM check above).
- `WIN-NIC-RX-BUFFERS` (0.10.0) needs `--guest-nics-csv` and looks only at virtio adapters: a
  receive buffer value below the maximum the adapter reports is info, a warning only when the VM
  is single-queue and its measured `rx_drops` (the `MET-RX-DROPS` metric) are above
  `metrics_rx_drops_warn`. With `networkInterfaceMultiqueue` on it never escalates and suggests
  comparing with 256 under load (a lab campaign saw more drops at 1024 with 8 queues). Emulated
  adapters are shown but not evaluated; not evaluable without data for the VM or when no virtio
  adapter reports its receive buffers with a maximum.
- `GUEST-VMWARE-TOOLS-LEFTOVER`, `GUEST-CLOUDBASE-INIT` and `GUEST-VMWARE-GHOST-DEVICES` (0.15.0) need
  `--guest-software-csv` (Windows VMs only, not evaluable for a VM without rows). VMware Tools: the
  program or the `VMTools` service. cloudbase-init (program or service): a finding when the VM has no
  `cloudInitNoCloud` or `cloudInitConfigDrive` volume, when `metadata_services` names a VMware or OVF
  service, or when it names no service that reads the VM's cloud-init disk (`NoCloudConfigDriveService`
  for NoCloud, `ConfigDriveService` for ConfigDrive). A file without the line uses cloudbase-init's
  default list, which has `ConfigDriveService` but no NoCloud service; not evaluable when the file was not
  read and nothing else is wrong. A source the collector could not read makes its rule not evaluable,
  unless another source already gives a finding. Ghost devices: every non-present VMware device, network adapters first (they can keep a
  static IP address), five named and the rest counted.
- `VM-OVERCOMMIT-STALE` (0.10.0) redoes the Harvester webhook's arithmetic on the exact quantities
  of the VM template: expected cpu request = `limits.cpu` in millicores x 100 / cpu ratio (integer
  division), expected memory request = `limits.memory` x 100 / memory ratio, rounded down to a MiB
  (4Gi at 150 % gives 2730Mi), with the ratios of the current `overcommit-config`. Dedicated CPU
  placement expects requests equal to limits, and host devices or GPUs a memory request equal to
  the guest memory (the webhook's own exceptions; with memory hotplug and host devices the request
  depends on the VM's history, so it is not evaluated). Tolerance 1 MiB and 1 millicore. Not
  evaluable without limits, without a readable `overcommit-config`, or when a resource with a limit
  cannot be compared (no request, no ratio), unless the other resource differs. A finding says which
  overcommit ratio the requests match. With two or more stale VMs a `fleet` line counts them per
  implied ratio.
- `VM-MIGRATION-TARGETS` evaluates the running virt-launcher pod's `nodeSelector` and required
  node affinity against the labels of the other Ready, schedulable nodes (the scheduler's own
  semantics, taints aside): no target is critical, one target is a warning, except on a cluster
  with only 2 such nodes, where a single target is structural (info). Only the selector keys a new
  migration target pod would get are used (those KubeVirt regenerates, such as CPU model and
  feature labels, plus the VM's own `nodeSelector`): a hostname pin left on the pod by a past
  "migrate to node" request is ignored. For a host-model VM, KubeVirt adds the
  `cpu-model-migration.node.kubevirt.io/<model>` and `host-model-required-features` constraints
  only to the next migration's target pod, never to the running source pod; they are derived
  instead from the source node's own `host-model-cpu`/`host-model-required-features` labels. The
  pod is matched to its VM by the VMI uid. A single-node cluster is out of scope (pass); without
  the launcher pod the VM is not evaluable.
- `CPU-MODEL-NOT-PORTABLE` uses the VM's CPU model, else the `KubeVirt` `cpuModel`, else
  `host-model`; host-model and host-passthrough are a warning, except the implicit host-model on a
  homogeneous cluster (every Ready node reports the same `host-model-cpu` and `cpu-feature`
  labels), which is only info (host-passthrough stays a warning there); critical when the nodes
  report different `host-model-cpu` or `cpu-feature` labels, or when a named model is missing on a
  node.
- `CLUSTER-N1-HEADROOM` compares the guest memory and CPU requests (vCPU when no request) of the
  running VMs on the busiest node with the free allocatable resources of the other nodes, in
  aggregate (it does not simulate per-VM placement).
- `UPGRADE-MIGRATION-FAILURE-POLICY` reads `restoreVM` in the `upgrade-config` setting (default
  false) and becomes a warning when running VMs already report `LiveMigratable=False`.
- `MIGRATION-FAILURE-HISTORY` ages each failed `VirtualMachineInstanceMigration` from its
  `creationTimestamp` (the running VM's own current failed migration state from the VMI's
  `migrationState.endTimestamp`, else `startTimestamp`), measured from the capture time; a failure
  older than `migration_failure_max_age_days` (default 7) is not reported, and a failed migration
  whose timestamp could not be read at all makes the VM not evaluable rather than silently
  ignored or always counted. Since 0.15.0 the older failed migration objects that are still present
  give one cluster-level warning (`cluster/virtualmachineinstancemigrations`, with the first VMs) when
  their `status.migrationState.completed` is not true and they are not being deleted: the Harvester
  webhook refuses a change of the `kubevirt-migration` setting while such an object exists. A timeout
  abort leaves `completed` unset; some failure paths set it true, and those objects do not count.
- `WIN-MEMORY-HOTPLUG-NO-DRIVER` reads the VMI memory status (`guestAtBoot`, `guestCurrent`, the
  `HotMemoryChange` condition) and `maxGuest` from the VMI spec, else the VM spec: memory actually
  hot-added (`guestCurrent` above `guestAtBoot`) or a `HotMemoryChange` condition is critical;
  merely being open to hotplug (`maxGuest` above the guest memory, true for almost every VM under
  the LiveUpdate rollout) is not reported. `WIN-TPM-NOT-PERSISTENT` is scoped to Windows 11 /
  Server 2025 and later (same detection as `WIN-VBS-NESTED`: build 22000 or later, or the name) and
  is not evaluable without a build or a name. `WIN-SQL-*` cannot see whether SQL Server is
  installed: they flag Windows VMs whose topology would limit or block it.
- `WIN-CLOCK-UTC`'s primary fix is `RealTimeIsUniversal=1` in the guest registry (a guest reboot
  applies it, verified in lab on Harvester 1.9.1 / Windows Server 2025); `spec.template.spec.domain
  .clock.timezone` is checked too, but is trusted only on a virt-launcher image known to ship time
  zone data. `config.yaml`'s `launcher_images_without_tzdata` (default: the Harvester 1.9.x
  sles/16.0 image, matched by registry/repository prefix against the VMI status
  `launcherContainerImageVersion`) turns a timezone set on a listed image into a finding instead of
  a pass, since that image silently falls back to UTC; an image outside the list, or unknown (VM
  not running, or the field not reported), is a plain pass. Absent a VM timezone, it compares
  against the guest's own time zone, which comes only from the live `guestosinfo` subresource (its
  `timezone.offset`, in seconds): not available from a bundle or when the guest agent never
  answered, in which case the VM is a finding rather than not evaluable, since
  `RealTimeIsUniversal` cannot be checked from here either.
- `DRIVER-MIX` and `DRIVER-OUTDATED` read the guest drivers (agent or CSV). SUSE VMDP drivers are
  recognised by name (`SUSE <kind> Driver for Windows`, for example `SUSE Block Driver for
  Windows`; Windows' `#2` instance suffix is ignored); another virtio driver (Red Hat name, or PCI
  vendor `0x1af4`) is a non-SUSE driver (QEMU platform devices of vendor `0x1b36`, such as PCI bridges and the USB controller, run Microsoft inbox drivers and are ignored); a driver of an emulated non-virtio device
  reported by the agent (for example an e1000 NIC) is not compared. `vmdp_latest` maps a driver
  name fragment to its latest known version, per driver (VMDP drivers have their own version
  numbers, not the VMDP release number).
- `DRIVER-NOT-WHQL` reads the `signature` column written by `scripts/collect-guest-drivers.ps1`.
  The VMDP Community ISO and the official (WHQL) SUSE VMDP package of the same release ship
  drivers with the same name, version and date, and on Server 2019 and later the same signer name;
  they differ by the catalog signature: the leaf certificate EKU `1.3.6.1.4.1.311.10.3.39` (Windows
  Hardware Driver Extended Verification) is `whql`, `1.3.6.1.4.1.311.10.3.5.1` (Attested
  Verification) is `attestation`, and a signer other than "Microsoft Windows Hardware
  Compatibility Publisher" is `vendor:<name>` (for example `vendor:SUSE LLC`, the Community ISO's
  Server 2016 drivers); `unsigned` when the catalog has no valid signature. A VMDP driver whose
  signature is known and is not `whql` is a finding; the guest agent cannot report the signature,
  so agent data, and a CSV without the column, are not evaluable.
- The storage rules follow each VM disk through its volume claim to the storage class and, for
  Longhorn, to the Longhorn volume (replica count, robustness); CD-ROMs are ignored.
  `BACKUP-COVERAGE` and `SNAPSHOT-ACCUMULATION` measure ages from the capture time (the time in
  the support bundle name, else `bundlecreatedat` in its `metadata.yaml`, or the time of the live
  read; shown in the Summary) using Harvester `VirtualMachineBackup`
  objects; a bundle without the backup file but with other `harvesterhci.io` files means no
  backup. Disks on a CSI driver other than Longhorn are reported once for the whole fleet (how
  many VMs, which drivers), not per VM, under the target `fleet/external-storage`. Longhorn's own
  per-volume snapshot limit (`snapshot-max-count`) is not checked and not collected: it would need
  each Longhorn volume's own snapshot count, which this tool does not read. A single replica on a
  single-node cluster is info, not critical or warning: there is no second node to host another
  one. The Longhorn rule is not evaluable when the Longhorn resources were not collected, and a
  Longhorn-provisioned disk whose volume and storage class both carry no replica count is not
  evaluable either (not assumed to pass).
- `CLUSTER-RESILIENCE-SETTINGS` treats an absent setting as Harvester's default
  (`vm-force-reset-policy` enabled, `auto-rotate-rke2-certs` disabled, no NTP server).
  `NODE-HYGIENE` reports cordoned or maintenance nodes, nodes with the KubeVirt
  `obsolete-host-model` label, and fewer than two CPU manager nodes when VMs use dedicated CPUs;
  since 0.8.0 kernel and OS image differences are reported per host by `HOST-VERSION-SKEW`.
- Some findings carry a severity different from their rule's (for example one migration target
  is a warning under a critical rule): the finding severity is the one counted in the KPIs.

## Library API

Other tools can run the audit in-process instead of calling the CLI. Install the wheel attached
to a release (or `pip install .` from a clone); the only dependency is PyYAML, needed for bundles
and YAML configuration files.

```python
from harvester_reports import audit, merge, render_html, render_csv, render_json

# one cluster, live: an explicit kubeconfig path is required (KUBECONFIG and ~/.kube are ignored)
prod = audit(kubeconfig="./prod.yaml", cluster_name="prod", timeout=60,
             progress=lambda step, message: print(step, message))
# one cluster from a support bundle, with threshold overrides given as a dict
dr = audit(bundle="supportbundle_dr.zip", cluster_name="dr", config={"dc_min_vcpu": 2})
# live, with the host files of a recent support bundle for the host checks (0.8.0)
prod = audit(kubeconfig="./prod.yaml", bundle="supportbundle_prod.zip", cluster_name="prod")

both = merge([prod, dr])
html = render_html(both)          # str
csvs = render_csv(both)           # {"vms.csv", ..., "guest-nics.csv"}: str each
text = render_json(both)          # str, json.dumps(both.to_dict()), compact
```

- `audit(kubeconfig=None, bundle=None, cluster_name=None, config=None, context=None, guest=True,
  drivers_csv=None, prometheus_url=None, prometheus_token=None, window="24h", progress=None,
  timeout=60, collect_guest_drivers=False, guest_nics_csv=None, known_issues=None, vm_annotations=None,
  vm_labels=None, guest_software_csv=None) -> AuditResult`: `kubeconfig`, `bundle`, or both
  (since 0.8.0: the live state from the API, only the host files from the bundle; at least one is
  required, `ConfigError` otherwise); `collect_guest_drivers=True` (needs `kubeconfig`,
  `ConfigError` with a bundle alone) queries the guest
  agents as described in [Guest drivers](#guest-drivers). Each VM's `drivers` is a list of
  `{"name", "version", "date", "vendor_id", "device_id", "source", "signature"}` and `drivers_reason`
  says why it is empty; entries of a report written before 0.6.0 get `""`/`None` defaults and source
  `csv`, and before 0.7.0 an empty `signature`. `guest_nics_csv` (0.10.0) gives each VM
  `guest_nics`, a list of `{"adapter", "mac", "model", "driver_name", "driver_version",
  "properties": {keyword: {"display_name", "value", "default", "min", "max"}}}` (`None` when not
  collected, `guest_nics_reason` says why; `None` in a report written before 0.10.0). `vm_annotations`
  and `vm_labels` (0.14.0) are lists of keys (three in total at most, `ConfigError` for an invalid key
  or a fourth one), as `--vm-annotation` and `--vm-label` in [Optional inputs](#optional-inputs): each
  VM gets `metadata_values` and the cluster `vm_metadata_keys`. `guest_software_csv` (0.15.0) gives each
  VM `guest_software`, a list of `{"kind", "name", "version", "state", "detail"}` (an empty list when the
  VM was collected and nothing was found, `None` when not collected with `guest_software_reason` saying
  why, `None` in a report written before 0.15.0). `config` is `None`
  (defaults), a dict merged over the defaults, or the path of a YAML file. `progress(step,
  message)` is called with the steps `read`, `drivers` (only with `collect_guest_drivers`, once per
  VM queried, message `guest drivers: <done>/<total>`), `model`, `metrics` (only with
  `prometheus_url`), `rules` and `done`; an exception raised by it stops the audit. `timeout` (seconds) applies to
  each kubectl call and to each Prometheus query. In live mode, `kubectl` is always run with a
  minimal environment (only `PATH` and a private temporary `HOME`) and an explicit
  `--kubeconfig <path>`: a kubeconfig whose `exec` credential plugin needs other environment
  variables (cloud provider CLIs, `GOOGLE_APPLICATION_CREDENTIALS`, custom auth plugins), or a
  cluster reachable only through `HTTPS_PROXY`/`NO_PROXY`, is **not supported in 0.2.0** (the
  `kubectl` call will fail with that kubeconfig; use a static token/certificate kubeconfig, or a
  support bundle, instead).
- `AuditResult`: `tool_version`, `generated_at` (UTC, `YYYY-MM-DDTHH:MM:SSZ`), `rules` (dicts with
  `id`, `severity`, `title`, `scope`, `restart`, `references`, plus `rationale` and `fix`),
  `clusters`. `to_dict()` returns a JSON-safe dict with `"schema_version": 1` (a missing or
  non-finite number is written as `null`); `AuditResult.from_dict(d)` rebuilds it exactly, also
  accepts a 0.1.0 `report.json`, and refuses a newer major `schema_version` with `ConfigError`.
- `ClusterAudit`: `name`, `source` (`live` or `bundle`), `harvester_version`, `vms`, `cluster`,
  `findings`, `counts` (rule id to `pass`/`finding`/`na` counts), `errors`, and (0.8.0) `hosts`,
  the `HostRecord` list also found in `cluster.hosts` (JSON: `clusters[].cluster.hosts`): node
  data with `data_sources` (field to `[source, captured_at]`, source `api`, `bundle` or
  `prometheus`) and `sources` (per source `{"status", "detail", "captured_at"}`); `None` means
  unknown. A report written before 0.8.0 loads with no hosts.
- `merge(results) -> AuditResult`: concatenates the clusters, refuses duplicate cluster names
  with `ConfigError`, keeps the newest `generated_at`.
- `render_html(result)`: one self-contained HTML page with the seven tabs described in
  [Multi-cluster report](#multi-cluster-report) (Summary, Findings, Virtual machines, Hosts, Guest
  drivers, Cluster, Collection). For several clusters (after a `merge`) a cluster selector filters
  every tab, and the findings and VM tables get a leading `cluster` column instead of being
  repeated per cluster.

Exceptions all derive from `HarvesterReportsError` and carry an optional `code`:
`SourceError` when the source cannot be read at all (`kubectl` missing, bundle missing or not a
support bundle, every resource failing in live mode) and `ConfigError` for invalid arguments,
configuration or input files. Messages never contain kubeconfig content, tokens or file
contents.

Partial errors (the audit goes on, the affected rules become "not evaluable") are listed in
`ClusterAudit.errors` as dicts `{"code", "message"}` with optional `kind` (resource kind) and
`target` (`namespace/name`). The codes are stable:

| Code | Meaning |
|------|---------|
| `kubectl_missing` | `kubectl` is not installed (raised as `SourceError`) |
| `read_failed` | a resource list could not be read |
| `read_timeout` | a kubectl call timed out |
| `guest_info_failed` | the guest OS information of one VM could not be read |
| `bundle_no_yamls` | the bundle path is missing, or has no `yamls/` directory and no `metadata.yaml` nor `bundleGenerationError.log` (raised as `SourceError`; a bundle with these files but no `yamls/` is audited in a degraded mode since 0.14.0) |
| `bundle_file_unreadable` | one bundle file could not be read or parsed |
| `vm_parse_failed` | one VM object could not be normalised |
| `metrics_failed` | a Prometheus query failed |
| `metrics_timeout` | a Prometheus query timed out |
| `guest_drivers_failed` | the guest agent of one VM did not return its device drivers (`collect_guest_drivers`) |
| `exec_forbidden` | `pods/exec` is not granted: guest driver collection stopped after the first attempt |
| `host_files_unreadable` | a node archive, supportconfig archive or kernel log of the bundle could not be read (target: the host) |
| `host_files_unsafe` | an archive member with an absolute path or `..` was refused, or a host file of a bundle directory is not a regular file (symlink, FIFO, device) |
| `host_files_too_large` | a node archive or file above its size cap was skipped, or a supportconfig archive stopped at its member count or decompressed-size budget (what was read is kept) |
| `host_files_no_match` | with a kubeconfig and a bundle, no node of the cluster matches a host of the bundle |
| `known_issues_invalid` | an entry of the known issues table is invalid or duplicated and was skipped (the message names it), or PyYAML is missing and the table was not loaded |

Stability: the names and signatures above, the `to_dict` layout and the error codes follow
semantic versioning from 0.2.0. Everything else in the package is internal.

## Versions and releases

`harvester-reports` follows [Semantic Versioning](https://semver.org/): MAJOR for incompatible
CLI or output format changes (CSV columns, JSON keys), MINOR for new rules or options, PATCH for
fixes. `harvester-reports --version` prints the running version, which also appears in every
report's header and in `report.json` `tool_version`.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each release. Each tagged release (`vX.Y.Z`)
has `harvester-reports-X.Y.Z.zip` (single download), `dist/harvester-reports.pyz` and its wheel
attached as GitHub release assets; `scripts/release.sh` builds them from a clean, tested checkout
(the zip with `scripts/build-bundle.sh`).

## License

Apache-2.0, see [LICENSE](LICENSE).
