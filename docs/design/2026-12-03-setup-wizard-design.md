# harvester-reports 0.7.0: interactive `setup` assistant, design

Date: 2026-12-03. Status: approved (1 name `setup`, 2 five steps, 3 explain then offer a retry,
4 read-only mode without an admin kubeconfig, 5 safeguards, 6 shipped with 0.7.0).

## Why

The first customer run hit, one after the other: Python 3.6 (SLES 15 system Python), a read-only
role older than 0.4.0, RoleBindings without their ClusterRole, a wrong exec check
(`auth can-i create pods/exec`), and the risk of a Rancher proxy kubeconfig refusing the
ServiceAccount token. An interactive assistant should detect each of these before the audit and
say exactly how to fix it.

## Command

`harvester-reports setup [--admin-kubeconfig FILE] [--kubeconfig FILE] [--out audit.yaml]`
Interactive only (refuses without a TTY and points to `access create` / `access check` for
automation). Built on the `access` functions (create, check) and the `audit` API; no new
permission logic of its own.

Steps (numbered [n/5] headers, plain text, works without colour, colour only on a TTY that
supports it and when NO_COLOR is unset):
1. Prerequisites: Python version (the pyz guard already stops below 3.9; here report it),
   kubectl present and its client version, PyYAML present or not (only needed for --bundle and
   --config), the tool version.
2. Cluster: ask for an administrator kubeconfig (default ~/.kube/config if it exists) or choose
   "I only have a kubeconfig for auditing" (read-only mode, step 3 skipped); show the API server,
   detect a Rancher proxy URL and ask for the direct API address (`https://<VIP>:6443`), test it
   is reachable (`kubectl version` / `/version`) with the CA, explain failures (TLS, timeout,
   401/403) with the fix.
3. Audit account (admin mode): ask whether to collect guest drivers (exec), token lifetime (24h),
   ServiceAccount namespace (default); show the plan from `access create` and apply only on an
   explicit `y` (default No); write the kubeconfig 0600.
4. Checks: `access check` table (read kinds, guestosinfo, exec per VM namespace with the
   --subresource form, secrets must be no, token expiry, whoami); on a failure, explain the cause
   and the exact command (for example re-apply the role, create the missing ClusterRole) and offer
   to fix it (admin mode) or retry.
5. Test audit: offer to run a first audit now (default Yes) with progress, then print the report
   path, the command line for next time and the cleanup command (`access remove`).

## Rules

- Nothing is changed in the cluster without an explicit `y`; every question has a safe default.
- No secret printed (token, kubeconfig content); errors redacted.
- Ctrl-C at any step exits cleanly with a summary of what was already changed and how to undo it.
- Library: the step functions are testable without a terminal (injectable input/output).

## Testing

- Unit tests with scripted answers (injected input function) and mocked kubectl: happy path in
  admin mode, read-only mode, Rancher URL detection and replacement, unreachable API, missing
  ClusterRole detected and fixed on `y`, refusal on default answers changes nothing, Ctrl-C
  summary, no TTY refusal, token never in output.
- README and QUICKSTART: `setup` becomes the recommended first step; the manual and `access`
  paths stay documented. A terminal-style screenshot of a setup session for the README.
