# harvester-reports 0.7.0: `access` assistant, design

Date: 2026-12-03. Status: approved (decisions 1 A subcommand, 2 create + check + remove, 3 defaults
24 h / default namespace / exec only with --guest-drivers, 4 audit stays read-only and access
writes only with an explicit admin kubeconfig after confirmation, 5 shipped with 0.7.0).

## Why

Field feedback (first customer run): the operator had to download and adapt the RBAC examples,
the namespace loop for exec was missed (RoleBindings created without their ClusterRole), the
documented exec check (`auth can-i create pods/exec`) is wrong (it names a pod), a role applied
before 0.4.0 answered Forbidden for every kind added since, and a kubeconfig through the Rancher
proxy may not accept a ServiceAccount token. One command should set up a working, least-privilege
audit kubeconfig and prove it works.

## Commands

`harvester-reports access create --admin-kubeconfig FILE [--context C] [--namespace default]
[--duration 24h] [--guest-drivers] [--server URL] [--out audit.yaml] [--yes]`
1. Read the admin kubeconfig (explicit path only, same env isolation as the live source). Show
   the API server; if it looks like a Rancher proxy URL (`/k8s/clusters/`), warn and require
   `--server https://<VIP>:6443` (the CA is then taken from the admin kubeconfig if it matches, or
   `--certificate-authority FILE`).
2. Print the plan (objects to create or update, namespaces for exec bindings) and ask for
   confirmation unless `--yes` (non-interactive without --yes and without a TTY: refuse).
3. Apply the embedded manifests (the same content as examples/rbac-readonly.yaml and
   examples/rbac-guest-drivers.yaml: generated from or tested against those files so they never
   drift) with `kubectl apply -f -`; with --guest-drivers, create or update one RoleBinding per
   namespace that has VMs. Report created / configured / unchanged per object.
4. Create a token (`kubectl create token <sa> -n <ns> --duration`), build the kubeconfig (server,
   embedded CA, token), write it with mode 0600 atomically; never print the token, never put it
   on a command line visible in `ps` (pass it via a temporary file or stdin to the kubeconfig
   writer: build the YAML in Python).
5. Run the check (below) with the new kubeconfig and print the summary and the next `audit`
   command line. Exit code non-zero if a required right is missing.

`harvester-reports access check --kubeconfig audit.yaml [--guest-drivers]`
- `kubectl auth can-i` for every kind the audit reads (list, all namespaces; guestosinfo with
  `--subresource`), exec per VM namespace with `create pods --subresource=exec`, and `get
  secrets` that must be `no`; token expiry if decodable (JWT exp, no signature check needed);
  `auth whoami`. Table output; exit code 0 / 1. Read-only.

`harvester-reports access remove --admin-kubeconfig FILE [--namespace default] [--yes]`
- Delete the exec RoleBindings in every namespace (by name), the two ClusterRoles, the
  ClusterRoleBinding and the ServiceAccount (which also invalidates all its tokens). Plan +
  confirmation like create. Idempotent.

## Rules

- `audit` and `merge` stay strictly read-only; only `access create` / `access remove` write, and
  only with `--admin-kubeconfig` given explicitly.
- No secret in output, logs, errors or exceptions (redact the token in any kubectl stderr).
- kubectl invoked with an argument list (no shell), explicit --kubeconfig / --context, minimal env,
  timeouts; same runner style as sources/live.py.
- Library API: optional functions `access_create`, `access_check`, `access_remove` returning
  structured results (for the console), raising the existing typed errors.

## Testing

- Unit tests with mocked kubectl: plan computation, Rancher URL detection, manifests identical to
  the examples, RoleBinding per namespace, token never in argv / output, kubeconfig mode 0600,
  can-i arguments (subresource form), exit codes, idempotent remove, refusal without --yes when
  not interactive.
- A live test on the lab when available (documented manual procedure in the README until then).
- README: section "Setting up access" and QUICKSTART step 3 replaced by `access create` (manual
  steps kept as an alternative).
