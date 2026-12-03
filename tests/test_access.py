"""access create | check | remove, against a fake kubectl (tests/fake_kubectl.py)."""
import base64
import io
import json
import os
import stat

import pytest

from harvester_reports import access
from harvester_reports.access import (GUEST_ROLE, READONLY_ROLE, SA_NAME, access_check, access_create, check_admin_args,
                                      exec_rolebinding, guest_drivers_role, kubeconfig_text, readonly_manifests,
                                      token_expiry)
from harvester_reports.cli import main
from harvester_reports.errors import ConfigError
from harvester_reports.sources.live import RESOURCES, KubectlError

import fake_kubectl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXP = 1796378400  # 2026-12-04T10:00:00Z


def jwt(exp=EXP):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return "%s.%s.%s" % (b64({"alg": "RS256"}), b64({"exp": exp, "sub": "system:serviceaccount:default:x"}), "c2ln")


TOKEN = jwt()


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _example(name):
    import yaml
    with open(os.path.join(ROOT, "examples", name), encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if d]


# --- manifests ---------------------------------------------------------------------------------

def test_embedded_readonly_manifests_are_the_example_file():
    assert readonly_manifests("default") == _example("rbac-readonly.yaml")


def test_embedded_guest_driver_manifests_are_the_example_file():
    role, binding = _example("rbac-guest-drivers.yaml")
    assert guest_drivers_role() == role
    assert exec_rolebinding("default", "default") == binding


def test_service_account_namespace_is_used_in_every_subject():
    docs = readonly_manifests("audit") + [exec_rolebinding("prod", "audit")]
    assert docs[0]["metadata"]["namespace"] == "audit"
    assert [s["namespace"] for d in docs if "subjects" in d for s in d["subjects"]] == ["audit", "audit"]
    assert docs[-1]["metadata"]["namespace"] == "prod"


# --- helpers -----------------------------------------------------------------------------------

def test_token_expiry_reads_the_jwt_exp_claim():
    assert token_expiry(TOKEN) == "2026-12-04T10:00:00Z"
    for bad in ("", "abc", "a.b.c", "a.%s.c" % base64.urlsafe_b64encode(b'{"exp":"x"}').decode()):
        assert token_expiry(bad) is None


def test_admin_runner_refuses_anything_but_its_own_objects():
    check_admin_args(["create", "token", SA_NAME, "-n", "default", "--duration", "24h"])
    check_admin_args(["delete", "clusterrole", GUEST_ROLE, "--ignore-not-found"])
    check_admin_args(["delete", "rolebinding", GUEST_ROLE, "--ignore-not-found", "-n", "prod"])
    for bad in (["create", "namespace", "x"], ["create", "token", "default", "-n", "kube-system", "--duration", "1h"],
                ["delete", "clusterrole", "cluster-admin"], ["delete", "namespace", "default"],
                ["exec", "-n", "x", "pod"], ["patch", "node", "n1"], ["auth", "reconcile"]):
        with pytest.raises(KubectlError):
            check_admin_args(bad)


def test_kubeconfig_text_is_valid_yaml():
    import yaml
    doc = yaml.safe_load(kubeconfig_text("https://10.0.0.1:6443", 'to"ken', "Q0E="))
    assert doc["clusters"][0]["cluster"] == {"server": "https://10.0.0.1:6443", "certificate-authority-data": "Q0E="}
    assert doc["users"][0]["user"]["token"] == 'to"ken'
    assert doc["current-context"] == "audit"


def test_kubeconfig_is_written_0600_atomically(tmp_path):
    path = tmp_path / "audit.yaml"
    path.write_text("old")
    os.chmod(path, 0o644)
    access.write_private(str(path), "new")
    assert path.read_text() == "new"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["audit.yaml"]  # no temporary file left


# --- fake kubectl, end to end --------------------------------------------------------------------

@pytest.fixture
def kube(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"

    def setup(**state):
        state.setdefault("token", TOKEN)
        fake_kubectl.install(str(bindir), **state)
        monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
        admin = tmp_path / "admin.yaml"
        admin.write_text("not read by the fake kubectl")
        monkeypatch.chdir(tmp_path)
        return admin

    def calls():
        with open(bindir / "calls.jsonl") as fh:
            return [json.loads(line) for line in fh]

    def state():
        with open(bindir / "state.json") as fh:
            return json.load(fh)

    setup.calls, setup.state = calls, state
    return setup


def test_create_end_to_end_without_leaking_the_token(kube, capsys):
    admin = kube(vm_namespaces=["prod", "test"])
    rc = main(["access", "create", "--admin-kubeconfig", str(admin), "--guest-drivers", "--yes"])
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    # the token is in the kubeconfig only: never in a command line, nor in the output
    assert TOKEN not in out + err
    assert all(TOKEN not in " ".join(c["argv"]) for c in kube.calls())
    assert "ADMIN-SECRET" not in out + err
    mode = stat.S_IMODE(os.stat("audit.yaml").st_mode)
    assert mode == 0o600
    import yaml
    doc = yaml.safe_load(_read("audit.yaml"))
    assert doc["users"][0]["user"]["token"] == TOKEN
    assert doc["clusters"][0]["cluster"]["server"] == "https://172.16.3.100:6443"
    assert "expires 2026-12-04T10:00:00Z" in out
    # one exec RoleBinding per VM namespace, then the check
    existing = kube.state()["existing"]
    assert "rolebinding/prod/%s" % GUEST_ROLE in existing and "rolebinding/test/%s" % GUEST_ROLE in existing
    assert "All " in out and "checks passed" in out
    assert "harvester-reports audit --kubeconfig audit.yaml --collect-guest-drivers" in out


def test_undo_hint_mentions_a_non_default_namespace_and_context(kube, capsys):
    admin = kube()
    rc = main(["access", "create", "--admin-kubeconfig", str(admin), "--namespace", "custom-ns",
              "--context", "my-ctx", "--yes"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert ("harvester-reports access remove --admin-kubeconfig %s --namespace custom-ns --context my-ctx"
            % admin) in out


def test_undo_hint_omits_the_default_namespace(kube, capsys):
    admin = kube()
    rc = main(["access", "create", "--admin-kubeconfig", str(admin), "--yes"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert ("harvester-reports access remove --admin-kubeconfig %s" % admin) in out
    assert "--namespace" not in out.split("Afterwards:")[1]


def test_kubectl_runs_with_a_minimal_environment(kube, capsys, monkeypatch):
    admin = kube()
    monkeypatch.setenv("KUBECONFIG", "/should/not/leak")
    assert main(["access", "create", "--admin-kubeconfig", str(admin), "--yes"]) == 0
    for c in kube.calls():
        assert set(c["env"]) <= {"PATH", "HOME", "PWD", "SHLVL", "_", "LC_CTYPE"}, c["env"]
        assert c["argv"][:2] == ["--kubeconfig", str(admin)] or c["argv"][:2] == ["--kubeconfig", "audit.yaml"]


def test_plan_says_create_or_update(kube):
    admin = kube(existing=["serviceaccount/default/%s" % SA_NAME, "clusterrole//%s" % READONLY_ROLE])
    plans = []
    result = access_create(str(admin), confirm=lambda p: plans.append(p) or False)
    assert not result.done and not os.path.exists("audit.yaml")
    actions = {(a["kind"], a["name"]): a["action"] for a in plans[0].actions}
    assert actions[("ServiceAccount", SA_NAME)] == "update"
    assert actions[("ClusterRole", READONLY_ROLE)] == "update"
    assert actions[("ClusterRoleBinding", READONLY_ROLE)] == "create"
    assert actions[("kubeconfig", "audit.yaml")] == "write"
    assert not any(c["argv"][4] in ("apply", "create", "delete") for c in kube.calls())


def test_apply_reports_created_and_unchanged(kube):
    admin = kube(existing=["serviceaccount/default/%s" % SA_NAME])
    result = access_create(str(admin))
    assert [(a["kind"], a["status"]) for a in result.applied] == [
        ("ServiceAccount", "unchanged"), ("ClusterRole", "created"), ("ClusterRoleBinding", "created")]
    applies = [c for c in kube.calls() if c["argv"][4] == "apply"]
    assert len(applies) == 1 and applies[0]["stdin"]


def test_create_without_guest_drivers_removes_a_stale_exec_rolebinding(kube):
    admin = kube(existing=["serviceaccount/default/%s" % SA_NAME, "clusterrole//%s" % READONLY_ROLE,
                          "clusterrolebinding//%s" % READONLY_ROLE, "clusterrole//%s" % GUEST_ROLE,
                          "rolebinding/demo/%s" % GUEST_ROLE])
    plans = []
    result = access_create(str(admin), confirm=lambda p: plans.append(p) or True)
    assert result.done
    assert {"action": "delete", "kind": "RoleBinding", "namespace": "demo", "name": GUEST_ROLE} in plans[0].actions
    assert ("RoleBinding", "demo", GUEST_ROLE, "deleted") in [
        (a["kind"], a["namespace"], a["name"], a["status"]) for a in result.applied]
    assert "rolebinding/demo/%s" % GUEST_ROLE not in kube.state()["existing"]
    deletes = [c["argv"][4:] for c in kube.calls() if c["argv"][4] == "delete"]
    assert ["delete", "rolebinding", GUEST_ROLE, "-n", "demo", "--ignore-not-found"] in deletes


def test_create_with_guest_drivers_removes_rolebindings_of_namespaces_without_vms(kube):
    admin = kube(vm_namespaces=["prod"], existing=["rolebinding/old-ns/%s" % GUEST_ROLE])
    plans = []
    result = access_create(str(admin), guest_drivers=True, confirm=lambda p: plans.append(p) or True)
    assert result.done
    actions = plans[0].actions
    assert {"action": "delete", "kind": "RoleBinding", "namespace": "old-ns", "name": GUEST_ROLE} in actions
    assert {"action": "create", "kind": "RoleBinding", "namespace": "prod", "name": GUEST_ROLE} in actions
    existing = kube.state()["existing"]
    assert "rolebinding/old-ns/%s" % GUEST_ROLE not in existing
    assert "rolebinding/prod/%s" % GUEST_ROLE in existing


def test_create_records_progress_even_if_a_stale_deletion_is_interrupted_midway(kube, tmp_path):
    """The stale RoleBinding deletions sit in the same try as _apply and the token: an interrupt
    partway through must not make it look like nothing (not even the earlier deletions) happened."""
    admin = kube(existing=["rolebinding/a/%s" % GUEST_ROLE, "rolebinding/b/%s" % GUEST_ROLE])
    cache_dir = str(tmp_path / "cache")
    os.makedirs(cache_dir)
    real = access.make_kubectl(str(admin), None, cache_dir, 30, verbs=access.ADMIN_VERBS)
    seen = {"deletes": 0}

    def flaky(args, stdin=None):
        if args[:2] == ["delete", "rolebinding"]:
            seen["deletes"] += 1
            if seen["deletes"] == 2:
                raise KeyboardInterrupt
        return real(args, stdin)

    changes = []
    with pytest.raises(KeyboardInterrupt):
        access_create(str(admin), runner=flaky, confirm=lambda p: True, changes=changes)
    assert any("RoleBinding" in c for c in changes)
    existing = kube.state()["existing"]
    assert "rolebinding/a/%s" % GUEST_ROLE not in existing  # deleted before the interrupt
    assert "rolebinding/b/%s" % GUEST_ROLE in existing  # the interrupted one: untouched


def test_rancher_proxy_url_needs_server(kube, capsys):
    admin = kube(server="https://rancher.example.test/k8s/clusters/c-m-abc")
    assert main(["access", "create", "--admin-kubeconfig", str(admin), "--yes"]) == 1
    err = capsys.readouterr().err
    assert "Rancher proxy" in err and "--server https://<cluster VIP>:6443" in err
    assert not os.path.exists("audit.yaml")
    assert main(["access", "create", "--admin-kubeconfig", str(admin), "--yes",
                 "--server", "https://10.0.0.5:6443"]) == 0
    assert "server: \"https://10.0.0.5:6443\"" in _read("audit.yaml")


def test_certificate_authority_file_is_embedded(kube, tmp_path):
    admin = kube()
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"-----BEGIN CERTIFICATE-----\n")
    access_create(str(admin), server="https://10.0.0.5:6443", certificate_authority=str(ca))
    assert base64.b64encode(ca.read_bytes()).decode() in _read("audit.yaml")


def test_refuses_without_terminal_and_without_yes(kube, capsys, monkeypatch):
    admin = kube()
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["access", "create", "--admin-kubeconfig", str(admin)]) == 2
    assert "--yes" in capsys.readouterr().err
    assert not os.path.exists("audit.yaml")
    assert not any(c["argv"][4] in ("apply", "create") for c in kube.calls())


def test_answer_no_changes_nothing(kube, capsys, monkeypatch):
    admin = kube()

    class Tty(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdin", Tty("n\n"))
    assert main(["access", "create", "--admin-kubeconfig", str(admin)]) == 2
    assert "Cancelled" in capsys.readouterr().out
    assert not os.path.exists("audit.yaml")


def test_confirm_prompt_interrupted_exits_cleanly_with_nothing_applied(kube, capsys, monkeypatch):
    admin = kube()

    class Tty:
        def isatty(self):
            return True

        def readline(self):
            raise KeyboardInterrupt

    monkeypatch.setattr("sys.stdin", Tty())
    assert main(["access", "create", "--admin-kubeconfig", str(admin)]) == 2
    out, err = capsys.readouterr()
    assert "Traceback" not in out and "Traceback" not in err
    assert not os.path.exists("audit.yaml")
    assert not any(c["argv"][4] in ("apply", "create", "delete") for c in kube.calls())


def test_confirm_prompt_eof_declines_without_crashing(kube, capsys, monkeypatch):
    admin = kube()

    class Tty(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdin", Tty(""))  # closed stdin: readline() returns "" (EOF)
    assert main(["access", "create", "--admin-kubeconfig", str(admin)]) == 2
    out, err = capsys.readouterr()
    assert "Traceback" not in out and "Traceback" not in err
    assert "Cancelled" in out
    assert not os.path.exists("audit.yaml")


def test_invalid_duration_and_missing_kubeconfig(kube, tmp_path):
    admin = kube()
    with pytest.raises(ConfigError, match="duration"):
        access_create(str(admin), duration="1 day")
    with pytest.raises(ConfigError, match="not found"):
        access_create(str(tmp_path / "missing.yaml"))


def test_kubectl_error_message_is_redacted_when_it_mentions_a_token():
    def runner(args, stdin=None):
        return 1, "", "error: invalid bearer token " + TOKEN

    with pytest.raises(KubectlError) as info:
        access._ok(runner, ["auth", "whoami"])
    assert TOKEN not in str(info.value) and "redacted" in str(info.value)


# --- SelfSubjectAccessReview ---------------------------------------------------------------------

def test_ssar_splits_the_dotted_resource_into_group_and_resource():
    assert access._ssar("list", "virtualmachines.kubevirt.io") == {
        "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
        "spec": {"resourceAttributes": {"group": "kubevirt.io", "resource": "virtualmachines", "verb": "list"}}}


def test_ssar_for_a_core_group_resource_has_an_empty_group_and_no_namespace():
    attrs = access._ssar("get", "secrets")["spec"]["resourceAttributes"]
    assert attrs == {"group": "", "resource": "secrets", "verb": "get"}
    assert "namespace" not in attrs


def test_ssar_for_guestosinfo_names_the_group_resource_and_subresource():
    """The bug this works around: `kubectl auth can-i get
    virtualmachineinstances.subresources.kubevirt.io --subresource=guestosinfo` resolves the
    resource through API discovery and answers "no" (the group only lists the subresource form),
    even when the SelfSubjectAccessReview below, which names group/resource/subresource explicitly,
    answers allowed=true."""
    attrs = access._ssar("get", "virtualmachineinstances.subresources.kubevirt.io", "guestosinfo")["spec"][
        "resourceAttributes"]
    assert attrs == {"group": "subresources.kubevirt.io", "resource": "virtualmachineinstances",
                     "subresource": "guestosinfo", "verb": "get"}


def test_ssar_for_exec_is_built_per_namespace_for_both_verbs():
    for verb in ("create", "get"):
        attrs = access._ssar(verb, "pods", "exec", "prod")["spec"]["resourceAttributes"]
        assert attrs == {"group": "", "resource": "pods", "subresource": "exec", "verb": verb,
                         "namespace": "prod"}


def test_ssar_for_a_cluster_scope_list_has_no_namespace_key():
    assert "namespace" not in access._ssar("list", "nodes")["spec"]["resourceAttributes"]


def test_can_i_sends_the_documented_create_args_and_stdin():
    seen = {}

    def runner(args, stdin=None):
        seen["args"], seen["doc"] = args, json.loads(stdin)
        return 0, json.dumps({"status": {"allowed": True}}), ""

    access._can_i(runner, "get", "virtualmachineinstances.subresources.kubevirt.io", "guestosinfo", "prod")
    assert seen["args"] == ["create", "--validate=false", "-f", "-", "-o", "json"]
    assert seen["doc"]["spec"]["resourceAttributes"] == {
        "group": "subresources.kubevirt.io", "resource": "virtualmachineinstances",
        "subresource": "guestosinfo", "verb": "get", "namespace": "prod"}


def test_can_i_parses_allowed_true_and_false():
    def runner(args, stdin=None):
        allowed = json.loads(stdin)["spec"]["resourceAttributes"]["verb"] == "list"
        return 0, json.dumps({"status": {"allowed": allowed}}), ""

    assert access._can_i(runner, "list", "nodes") == "yes"
    assert access._can_i(runner, "get", "secrets") == "no"


def test_can_i_raises_on_a_kubectl_error():
    def runner(args, stdin=None):
        return 1, "", "Unable to connect to the server: x509: certificate signed by unknown authority"

    with pytest.raises(KubectlError, match="x509"):
        access._can_i(runner, "list", "nodes")


def test_can_i_raises_when_the_reply_has_no_boolean_allowed():
    for out in ("{}", "not json", '{"status": {}}', '{"status": {"allowed": "yes"}}'):
        def runner(args, stdin=None, out=out):
            return 0, out, ""

        with pytest.raises(KubectlError):
            access._can_i(runner, "list", "nodes")


# --- check -------------------------------------------------------------------------------------

def _ssar_requests(calls):
    """The resourceAttributes of every SelfSubjectAccessReview sent, in call order."""
    return [json.loads(c["stdin"])["spec"]["resourceAttributes"] for c in calls
            if "--validate=false" in c["argv"]]


def test_check_asks_every_kind_with_a_self_subject_access_review(kube, capsys, tmp_path):
    kube(vm_namespaces=["prod"])
    audit = tmp_path / "audit.yaml"
    audit.write_text(kubeconfig_text("https://10.0.0.1:6443", TOKEN))
    assert main(["access", "check", "--kubeconfig", str(audit), "--guest-drivers"]) == 0
    sent = _ssar_requests(kube.calls())
    for resource in set(RESOURCES.values()):
        name, _, group = resource.partition(".")
        assert {"group": group, "resource": name, "verb": "list"} in sent
    assert {"group": "subresources.kubevirt.io", "resource": "virtualmachineinstances",
            "subresource": "guestosinfo", "verb": "get"} in sent
    assert {"group": "", "resource": "pods", "subresource": "exec", "verb": "create",
            "namespace": "prod"} in sent
    assert {"group": "", "resource": "secrets", "verb": "get"} in sent
    out = capsys.readouterr().out
    assert TOKEN not in out and "expires 2026-12-04T10:00:00Z" in out
    assert "system:serviceaccount:default:harvester-reports" in out
    # check is read-only: "create" here only ever creates a SelfSubjectAccessReview, never a
    # persistent object (checked above: every one of them is in SSAR_ARGS form)
    assert {c["argv"][4] for c in kube.calls()} <= {"config", "get", "auth", "create"}


def test_check_with_guest_drivers_also_checks_the_websocket_exec_path(kube, capsys, tmp_path):
    """kubectl exec may negotiate SPDY (a POST, checked as the create verb) or the newer WebSocket
    protocol (a GET): the ClusterRole already grants both (verbs: create, get), the check must too."""
    kube(vm_namespaces=["prod"])
    audit = tmp_path / "audit.yaml"
    audit.write_text(kubeconfig_text("https://10.0.0.1:6443", TOKEN))
    assert main(["access", "check", "--kubeconfig", str(audit), "--guest-drivers"]) == 0
    sent = _ssar_requests(kube.calls())
    assert {"group": "", "resource": "pods", "subresource": "exec", "verb": "create",
            "namespace": "prod"} in sent
    assert {"group": "", "resource": "pods", "subresource": "exec", "verb": "get",
            "namespace": "prod"} in sent


def test_check_without_guest_drivers_also_checks_exec_is_refused(kube, capsys, tmp_path):
    kube()
    audit = tmp_path / "audit.yaml"
    audit.write_text(kubeconfig_text("https://10.0.0.1:6443", TOKEN))
    assert main(["access", "check", "--kubeconfig", str(audit)]) == 0
    sent = _ssar_requests(kube.calls())
    assert {"group": "", "resource": "pods", "subresource": "exec", "verb": "create"} in sent
    assert all("namespace" not in r for r in sent if r.get("subresource") == "exec")


def test_check_without_guest_drivers_flags_a_leftover_exec_right_as_too_wide(tmp_path):
    audit = tmp_path / "audit.yaml"
    audit.write_text(kubeconfig_text("https://10.0.0.1:6443", TOKEN))

    def runner(args, stdin=None):
        if args[:2] == ["create", "--validate=false"]:
            allowed = json.loads(stdin)["spec"]["resourceAttributes"].get("subresource") == "exec"
            return 0, json.dumps({"status": {"allowed": allowed}}), ""
        return 1, "", ""

    check = access_check(str(audit), runner=runner)
    item = next(i for i in check.items if i["subresource"] == "exec")
    assert item == {"verb": "create", "resource": "pods", "subresource": "exec", "namespace": "",
                    "expected": "no", "answer": "yes", "ok": False}
    assert not check.ok


def test_check_fails_on_a_missing_right_or_a_secret_read(kube, capsys, tmp_path):
    audit = tmp_path / "audit.yaml"
    audit.write_text(kubeconfig_text("https://10.0.0.1:6443", TOKEN))
    kube(deny=["volumes.longhorn.io"])
    assert main(["access", "check", "--kubeconfig", str(audit)]) == 1
    assert "MISSING" in capsys.readouterr().out
    kube(allow=["secrets"])
    assert main(["access", "check", "--kubeconfig", str(audit)]) == 1
    assert "TOO WIDE" in capsys.readouterr().out


def test_check_records_a_kubectl_error_instead_of_a_no():
    def runner(args, stdin=None):
        if args[:2] == ["create", "--validate=false"]:
            return 1, "", "Unable to connect to the server: x509: certificate signed by unknown authority"
        return 1, "", ""

    check = access_check("unused", runner=runner)
    assert not check.ok and "x509" in check.errors[0]
    assert len(check.items) == 2  # stops after the second identical error


def test_check_exit_code_follows_the_result(kube, tmp_path):
    kube()
    audit = tmp_path / "audit.yaml"
    audit.write_text(kubeconfig_text("https://10.0.0.1:6443", "not-a-jwt"))
    assert main(["access", "check", "--kubeconfig", str(audit)]) == 0


# --- remove ------------------------------------------------------------------------------------

def test_remove_deletes_everything_then_is_idempotent(kube, capsys):
    admin = kube()
    assert main(["access", "create", "--admin-kubeconfig", str(admin), "--yes"]) == 0
    st = kube.state()
    st["existing"].append("rolebinding/prod/%s" % GUEST_ROLE)
    with open(os.path.join("bin", "state.json"), "w") as fh:
        json.dump(st, fh)
    capsys.readouterr()
    assert main(["access", "remove", "--admin-kubeconfig", str(admin), "--yes"]) == 0
    assert kube.state()["existing"] == []
    deletes = [c["argv"][4:7] for c in kube.calls() if c["argv"][4] == "delete"]
    assert deletes[0] == ["delete", "rolebinding", GUEST_ROLE]
    assert deletes[-1] == ["delete", "serviceaccount", SA_NAME]
    assert main(["access", "remove", "--admin-kubeconfig", str(admin), "--yes"]) == 0
    assert "Nothing to remove" in capsys.readouterr().out


def test_remove_refuses_without_terminal(kube, capsys, monkeypatch):
    admin = kube(existing=["serviceaccount/default/%s" % SA_NAME])
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["access", "remove", "--admin-kubeconfig", str(admin)]) == 2
    assert kube.state()["existing"] == ["serviceaccount/default/%s" % SA_NAME]


def test_audit_never_imports_the_access_module(tmp_path):
    import subprocess
    import sys
    code = ("import sys; from harvester_reports.cli import main; "
            "main(['audit','--bundle','tests/fixtures/bundle','--out',%r]); "
            "print('harvester_reports.access' in sys.modules)" % str(tmp_path))
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True).stdout
    assert out.strip().splitlines()[-1] == "False"
