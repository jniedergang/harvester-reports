#!/usr/bin/env python3
"""A fake `kubectl` for the access tests: install() copies it as <dir>/kubectl with a state.json
next to it (the tool runs kubectl with a minimal environment, so the state cannot come from an
environment variable). Every call is logged to calls.jsonl (argv and the stdin text, if any)."""
import json
import os
import re
import shutil
import stat
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "state.json")
GROUPS = {"serviceaccount": "serviceaccount", "clusterrole": "clusterrole.rbac.authorization.k8s.io",
          "clusterrolebinding": "clusterrolebinding.rbac.authorization.k8s.io",
          "rolebinding": "rolebinding.rbac.authorization.k8s.io"}


def install(directory, **state):
    """Write the fake kubectl and its state into directory; returns the state path."""
    os.makedirs(directory, exist_ok=True)
    target = os.path.join(directory, "kubectl")
    shutil.copy(os.path.abspath(__file__), target)
    os.chmod(target, os.stat(target).st_mode | stat.S_IXUSR)
    base = {"server": "https://172.16.3.100:6443", "ca": "Q0EgREFUQQ==", "vm_namespaces": [], "existing": [],
            "token": "", "user": "system:serviceaccount:default:harvester-reports", "deny": [], "allow": [],
            # realistic: the access review follows the roles that exist; version_error: stderr of `get --raw /version`;
            # objects: resource name -> items returned by `get <resource> -A -o json` (the audit)
            "realistic": False, "version_error": "", "objects": {}}
    base.update(state)
    devices = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "guest-get-devices-ws2025.json")
    if os.path.exists(devices):
        shutil.copy(devices, os.path.join(directory, "guest-get-devices.json"))
    path = os.path.join(directory, "state.json")
    with open(path, "w") as fh:
        json.dump(base, fh)
    return path


def _opt(args, name):
    return args[args.index(name) + 1] if name in args else None


def main(argv):
    with open(STATE) as fh:
        state = json.load(fh)
    stdin = sys.stdin.read() if "-f" in argv else ""
    with open(os.path.join(HERE, "calls.jsonl"), "a") as fh:
        fh.write(json.dumps({"argv": argv, "stdin": stdin, "env": sorted(os.environ)}) + "\n")
    kubeconfig = _opt(argv, "--kubeconfig")
    args = list(argv)
    for flag in ("--kubeconfig", "--context", "--cache-dir"):
        while flag in args:
            i = args.index(flag)
            del args[i:i + 2]
    ns = _opt(args, "-n")
    out = sys.stdout.write
    if args[:2] == ["version", "--client"]:
        out('{"clientVersion": {"gitVersion": "v1.33.5"}}')
        return 0
    if args[:3] == ["get", "--raw", "/version"]:
        if state["version_error"]:
            sys.stderr.write(state["version_error"] + "\n")
            return 1
        out('{"gitVersion": "v1.33.5+rke2r1"}')
        return 0
    if args[:2] == ["get", "--raw"]:
        out("{}")
        return 0
    if args[0] == "get" and "-o" in args and _opt(args, "-o") == "json":
        out(json.dumps({"items": state["objects"].get(args[1], [])}))
        return 0
    if args[0] == "get" and args[1].startswith("customresourcedefinitions") and \
            str(_opt(args, "-o")).startswith("jsonpath="):  # 0.14.0: name and ownership keys, tab-separated
        for c in state["objects"].get(args[1], []):
            meta = c.get("metadata") or {}
            out("%s\t%s\t%s\n" % (meta.get("name", ""), (meta.get("labels") or {}).get("app.kubernetes.io/managed-by", ""),
                                  (meta.get("annotations") or {}).get("meta.helm.sh/release-name", "")))
        return 0
    if args[:2] == ["config", "view"]:
        if any(a.startswith("jsonpath={.users[0].user.token}") for a in args):
            m = re.search(r'token: "([^"]*)"', open(kubeconfig).read())
            out(m.group(1) if m else "")
            return 0
        out(json.dumps({"clusters": [{"name": "c", "cluster": {"server": state["server"],
                                                                "certificate-authority-data": state["ca"]}}],
                        "users": [{"name": "admin", "user": {"token": "ADMIN-SECRET"}}]}))
        return 0
    if args[:2] == ["get", "virtualmachines.kubevirt.io"]:
        out("".join(n + "\n" for n in state["vm_namespaces"]))
        return 0
    if args[:2] == ["get", "rolebindings.rbac.authorization.k8s.io"]:
        out("".join(e.split("/")[1] + "\n" for e in state["existing"] if e.startswith("rolebinding/")))
        return 0
    if args[0] == "get":
        key = "%s/%s/%s" % (args[1], ns or "", args[2])
        if key in state["existing"]:
            out("%s/%s\n" % (GROUPS.get(args[1], args[1]), args[2]))
        return 0
    if args[:3] == ["apply", "-f", "-"]:
        for item in json.loads(stdin)["items"]:
            kind = item["kind"].lower()
            key = "%s/%s/%s" % (kind, item["metadata"].get("namespace", ""), item["metadata"]["name"])
            status = "unchanged" if key in state["existing"] else "created"
            if key not in state["existing"]:
                state["existing"].append(key)
            out("%s/%s %s\n" % (GROUPS[kind], item["metadata"]["name"], status))
    elif args[0] == "exec" and "guest-get-devices" in args[-1]:
        with open(os.path.join(HERE, "guest-get-devices.json")) as fh:
            out(fh.read())
    elif args[:2] == ["create", "token"]:
        out(state["token"] + "\n")
    elif args[:2] == ["auth", "whoami"]:
        out(state["user"])
    elif args[0] == "create" and "--validate=false" in args:
        # a SelfSubjectAccessReview (access_check): kubectl create always returns 0 when the review
        # itself was created, whatever status.allowed says
        attrs = json.loads(stdin)["spec"]["resourceAttributes"]
        verb, resource, group = attrs.get("verb", ""), attrs.get("resource", ""), attrs.get("group", "")
        subresource, sar_ns = attrs.get("subresource", ""), attrs.get("namespace", "")
        full = resource + ("." + group if group else "")
        what = "%s %s%s" % (verb, full, " --subresource=" + subresource if subresource else "")
        existing = state["existing"]
        # the blanket check (no namespace) is the one access_check sends without --guest-drivers: like
        # secrets, it must default to refused unless explicitly allowed (a stale RoleBinding is the
        # only realistic way it would be granted, and "realistic" below already covers that)
        blanket_exec = not sar_ns and subresource == "exec"
        allowed = True
        if state["realistic"] and "secrets" not in what and (
                "clusterrole//harvester-reports-readonly" not in existing if subresource != "exec"
                else ("clusterrole//harvester-reports-guest-drivers" not in existing
                      or "rolebinding/%s/harvester-reports-guest-drivers" % sar_ns not in existing)):
            allowed = False
        if any(d in what for d in state["deny"]) or (
                ("secrets" in what or blanket_exec) and not any(a in what for a in state["allow"])):
            allowed = False
        out(json.dumps({"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                        "status": {"allowed": allowed}}))
    elif args[0] == "delete":
        key = "%s/%s/%s" % (args[1], ns or "", args[2])
        if key in state["existing"]:
            state["existing"].remove(key)
            out('%s "%s" deleted\n' % (GROUPS[args[1]], args[2]))
    else:
        sys.stderr.write("fake kubectl: unexpected %s\n" % args)
        return 2
    with open(STATE, "w") as fh:
        json.dump(state, fh)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
