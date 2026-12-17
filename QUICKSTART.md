# Quickstart

Six steps to a first report. Steps 3 and 6 need an administrator kubeconfig of the cluster (to
create and remove a dedicated read-only account, with `harvester-reports setup` or
`harvester-reports access`); the audit itself runs with that account and changes nothing.

## 1. Check the prerequisites

```bash
python3 --version        # 3.9 or newer
kubectl version --client # only needed for a live audit
```

PyYAML is only needed for `--bundle` and `--config` (see [README.md](README.md#requirements)).
On SLES 15 the system `python3` is 3.6, too old: install a newer one next to it
(`zypper install python311`, Python 3 module) and run the tool with `python3.11` (with an old
Python the tool stops with a message saying so).
The machine must reach the cluster API (`https://<cluster VIP>:6443`); otherwise audit a support
bundle (step 4d).

## 2. Download the tool

Download `harvester-reports-X.Y.Z.zip` from the release you want and unzip it: one folder with
the tool (`harvester-reports.pyz`, a single file, no installation), this guide, the RBAC and
configuration examples (`examples/`), the guest driver collector
(`scripts/collect-guest-drivers.ps1`) and `SHA256SUMS`. The commands below are run from that
folder.

```bash
unzip harvester-reports-X.Y.Z.zip && cd harvester-reports-X.Y.Z && sha256sum -c SHA256SUMS
```

The release also lists `harvester-reports.pyz` and the Python wheel on their own, for tools that
pin them. From a clone, `scripts/build-pyz.sh` writes `dist/harvester-reports.pyz`.

## 3. Set up access with the assistant (recommended)

```bash
python3 harvester-reports.pyz setup
```

An interactive assistant in five steps: it checks the prerequisites (Python, kubectl, PyYAML),
asks for the administrator kubeconfig (or, without one, an audit kubeconfig: read-only mode),
shows the API server and tests it (a Rancher proxy URL is replaced by the direct address
`https://<cluster VIP>:6443`, connection errors are explained with their fix), shows the plan of
the audit account and applies it only after an explicit `y`, checks every right (and offers to
fix a missing one), then offers to run a first audit. Every question has a safe default (Enter
never changes the cluster); Ctrl-C stops with a summary of what was already changed and how to
undo it. It needs a terminal; for a script, use the commands below.

![setup: the five steps of a first run](docs/images/setup.png)

### 3a. With separate commands (scriptable)

One command, with the administrator kubeconfig (it is read only by this command and never used
by the audit):

```bash
python3 harvester-reports.pyz access create --admin-kubeconfig ./admin.yaml
```

It shows the API server and the plan (ServiceAccount, read-only ClusterRole and its binding,
created or updated), asks for confirmation (`--yes` to skip it in a script; without a terminal
and without `--yes` it refuses), applies the same objects as `examples/rbac-readonly.yaml`,
writes `audit.yaml` (mode 0600, a 24-hour token, never printed) and checks every right the audit
needs (each kind it reads, the guest OS info, and `get secrets`, which must be `no`). Exit code 0
when every check passes. Options: `--duration 8h`, `--namespace` for the ServiceAccount,
`--out FILE`, `--context`.

If the administrator kubeconfig goes through Rancher (`.../k8s/clusters/...`), the command stops:
the Rancher proxy authenticates Rancher users and may refuse the ServiceAccount token. Give the
cluster API instead, with its CA if it differs from the one of the administrator kubeconfig
(`certificate-authority-data` in `/etc/rancher/rke2/rke2.yaml` on a control-plane node):

```bash
python3 harvester-reports.pyz access create --admin-kubeconfig ./admin.yaml \
  --server https://<cluster VIP>:6443 --certificate-authority ./ca.crt
```

Check an existing audit kubeconfig at any time (read-only, also prints when its token expires):

```bash
python3 harvester-reports.pyz access check --kubeconfig ./audit.yaml
```

After upgrading the tool, run `access create` again: new versions may read new kinds (0.4.0
added migrations, PVCs, StorageClasses, backups, VLAN configs, Longhorn and the virt-launcher
pods, 0.12.0 the per-node KSM objects `ksmtuneds.node.harvesterhci.io`), and an older role
answers `Forbidden` for them; `access check` shows which.

A missing permission does not stop the audit: the rules that need it are reported as "not
evaluable" and the report's Collection tab lists what could not be read.

### 3b. Alternative: by hand with kubectl

Run this with the administrator kubeconfig (`export KUBECONFIG=./admin.yaml`).
`examples/rbac-readonly.yaml` can be applied as-is (get and list only, no Secrets, no
ConfigMaps); only change the ServiceAccount namespace (`default`) if your policy requires another
one, and then use it everywhere below.

```bash
kubectl apply -f examples/rbac-readonly.yaml

TOKEN=$(kubectl create token harvester-reports -n default --duration=24h)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
echo "$SERVER"   # must be the cluster API itself, e.g. https://<cluster VIP>:6443
kubectl config view --raw --minify \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt

kubectl --kubeconfig ./audit.yaml config set-cluster cluster \
  --server="$SERVER" --certificate-authority=./ca.crt --embed-certs=true
kubectl --kubeconfig ./audit.yaml config set-credentials harvester-reports --token="$TOKEN"
kubectl --kubeconfig ./audit.yaml config set-context audit --cluster=cluster --user=harvester-reports
kubectl --kubeconfig ./audit.yaml config use-context audit
unset TOKEN; rm -f ca.crt; chmod 600 audit.yaml
```

If `SERVER` is a Rancher URL, use `SERVER=https://<cluster VIP>:6443` with the CA from
`/etc/rancher/rke2/rke2.yaml` as explained above. Check the account (every line should say
`yes`, the last one `no`), or run `access check`:

```bash
for r in virtualmachines.kubevirt.io virtualmachineinstances.kubevirt.io nodes pods \
         persistentvolumeclaims storageclasses.storage.k8s.io settings.harvesterhci.io; do
  printf '%-40s %s\n' "$r" "$(kubectl --kubeconfig ./audit.yaml auth can-i list "$r" -A)"
done
kubectl --kubeconfig ./audit.yaml auth can-i get secrets -A   # no: the account reads no secret
kubectl --kubeconfig ./audit.yaml auth can-i create pods --subresource=exec -A   # no: not --guest-drivers
```

After upgrading the tool, apply `examples/rbac-readonly.yaml` again.

## 4. Run the audit

### 4a. Configuration audit

```bash
python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --cluster-name prod --out report-prod
```

### 4b. With the driver versions of the Windows guests (optional)

`--collect-guest-drivers` asks the guest agent of each running Windows VM for its driver list
(see [README.md](README.md#guest-drivers)). It needs exec in the namespaces of the VMs, on top of
the read-only role. `access create --guest-drivers` adds it: the exec ClusterRole of
`examples/rbac-guest-drivers.yaml` and one RoleBinding in each namespace that has VMs (listed in
the plan), then checks exec in each of them:

```bash
python3 harvester-reports.pyz access create --admin-kubeconfig ./admin.yaml --guest-drivers

python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --collect-guest-drivers \
  --cluster-name prod --out report-prod
```

VMs created later in a new namespace: run `access create --guest-drivers` again (it only adds
what is missing). Without the binding the audit still runs: one warning per namespace without
exec, no driver data there.

By hand instead (administrator kubeconfig):

```bash
kubectl apply -f examples/rbac-guest-drivers.yaml
kubectl get clusterrole harvester-reports-guest-drivers   # must exist before the loop
for ns in $(kubectl get vm -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort -u); do
  kubectl -n "$ns" create rolebinding harvester-reports-guest-drivers \
    --clusterrole=harvester-reports-guest-drivers --serviceaccount=default:harvester-reports \
    --dry-run=client -o yaml | kubectl apply -f -
done
kubectl --kubeconfig ./audit.yaml auth can-i create pods --subresource=exec -n <a VM namespace>   # yes
kubectl --kubeconfig ./audit.yaml auth can-i get pods --subresource=exec -n <a VM namespace>      # yes
```

If `auth can-i` answers `no - RBAC: clusterrole ... "harvester-reports-guest-drivers" not found`,
the RoleBindings exist but the role does not: run the `kubectl apply` above with the
administrator kubeconfig; the existing RoleBindings then work without being recreated. Note:
`auth can-i create pods/exec` checks a pod *named* `exec` and always answers `no` here; the
exec permission is checked with `--subresource=exec` as above. Both verbs matter: `kubectl exec`
negotiates either the classic SPDY transport (a `create`) or the newer WebSocket one (a `get`).

`access create --guest-drivers` removes the RoleBinding of a namespace that no longer has a VM on
its own; `access create` without `--guest-drivers` removes every exec RoleBinding, for when the
driver collection is no longer needed at all.

### 4c. Driver versions from inside the guests (VMs without guest agent, or no exec allowed)

Run the read-only collector in each Windows VM (Ansible, GPO...), always with `-OutFile`
(Windows PowerShell 5.1 redirection writes UTF-16, which the tool cannot read), concatenate the
files, and pass them to the audit:

```powershell
powershell -ExecutionPolicy Bypass -File collect-guest-drivers.ps1 -Namespace <namespace> -VmName <vm name> -OutFile <vm>.csv
```

```bash
python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --drivers-csv all-drivers.csv \
  --cluster-name prod --out report-prod
```

The collector also records the signature type of each driver package (`whql` for the official
SUSE VMDP package, `attestation` or `vendor:SUSE LLC` for the Community ISO), which the guest
agent cannot report: rule `DRIVER-NOT-WHQL` uses it.

Network adapter settings (receive buffers, RSS, for rule `WIN-NIC-RX-BUFFERS`): add
`-NicOutFile <vm>-nics.csv` to the same command, concatenate those files the same way, and add
`--guest-nics-csv all-nics.csv` to the audit. Nothing else reads them.

Software left after a migration from VMware (VMware Tools, cloudbase-init, non-present VMware
devices, for the `GUEST-*` rules): add `-SoftwareOutFile <vm>-software.csv`, concatenate those files
the same way, and add `--guest-software-csv all-software.csv` to the audit.

### 4d. Offline, from a support bundle (no cluster access, no driver data)

```bash
python3 harvester-reports.pyz audit --bundle supportbundle_xxx.zip --cluster-name prod --out report-prod
```

### 4e. Host checks (optional): add a support bundle and Prometheus

The host checks (CPU, NUMA, iSCSI and multipath, disks, kernel errors, swap, clocksource) read the
host files of a support bundle (Harvester UI, Support page, Generate a support bundle), the network
and time checks read node-exporter. Give a recent bundle together with the live audit; without
them those checks are "not evaluable":

```bash
python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --bundle supportbundle_xxx.zip \
  --prometheus https://<rancher>/k8s/clusters/<id>/api/v1/namespaces/cattle-monitoring-system/services/http:rancher-monitoring-prometheus:9090/proxy \
  --prometheus-token-file ./token --cluster-name prod --out report-prod
```

## 5. Read the report

Open `report-prod/report.html` in a browser. It opens on the Problems tab: every finding, the
critical ones first, sortable and filterable; click a VM or host to open its panel, expand a row
for the fix. The Findings tab groups them by rule with why each matters. The guest drivers
section shows which driver versions run on how many VMs, the Hosts tab one row per node (click a
host for its data, each value with its source and capture date). `vms.csv`, `findings.csv`,
`hosts.csv`, `drivers.csv` and `guest-nics.csv` are the same data in tabular form, `report.json` is for scripting.

Audited several clusters? `python3 harvester-reports.pyz merge report-prod/report.json report-dr/report.json --out report-all` combines them into one report.

## 6. Clean up

With the administrator kubeconfig, once the audits are done:

```bash
python3 harvester-reports.pyz access remove --admin-kubeconfig ./admin.yaml
rm -f audit.yaml
```

It lists what it will delete (the exec RoleBindings in every namespace, the two ClusterRoles,
the ClusterRoleBinding and the ServiceAccount, whose deletion invalidates its tokens), asks for
confirmation (`--yes` in a script) and can be run again safely. The token also expires by itself
(24 hours by default).

By hand instead:

```bash
for ns in $(kubectl get rolebinding -A --field-selector metadata.name=harvester-reports-guest-drivers \
            -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}'); do
  kubectl -n "$ns" delete rolebinding harvester-reports-guest-drivers
done
kubectl delete -f examples/rbac-guest-drivers.yaml -f examples/rbac-readonly.yaml --ignore-not-found
rm -f audit.yaml
```
