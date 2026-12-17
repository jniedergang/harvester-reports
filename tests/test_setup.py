"""harvester-reports setup: scripted answers against the fake kubectl (tests/fake_kubectl.py)."""
import io
import json
import os
import stat

import pytest

from harvester_reports.access import GUEST_ROLE, READONLY_ROLE, SA_NAME
from harvester_reports.setup import Wizard, explain, run_setup
from harvester_reports.sources.bundle import load_bundle
from harvester_reports.sources.live import RESOURCES

import fake_kubectl
from test_access import TOKEN, jwt

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")

# 0.13.0: one more list check per new resource of the read-only role (pods was already listed)
NEW_0130_RESOURCES = 21 + 1 + 1  # 0.14.0: namespaces; 0.15.0: jobs.batch


def objects():
    snap = load_bundle(FIXTURE)
    return {RESOURCES[k]: v for k, v in snap.objects.items() if k in RESOURCES}


@pytest.fixture
def env(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"

    def setup(**state):
        state.setdefault("token", TOKEN)
        state.setdefault("vm_namespaces", ["demo"])
        state.setdefault("realistic", True)
        state.setdefault("objects", objects())
        fake_kubectl.install(str(bindir), **state)
        monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
        monkeypatch.chdir(tmp_path)
        (tmp_path / "admin.yaml").write_text("fake")
        return tmp_path / "admin.yaml"

    def state():
        with open(bindir / "state.json") as fh:
            return json.load(fh)

    def calls():
        with open(bindir / "calls.jsonl") as fh:
            return [json.loads(line) for line in fh]

    setup.state, setup.calls = state, calls
    return setup


def scripted(answers, **kw):
    """A wizard fed by answers (None = press Enter); returns (wizard, output buffer, prompts)."""
    out, prompts, queue = io.StringIO(), [], list(answers)

    def ask(prompt):
        prompts.append(prompt)
        if not queue:
            raise AssertionError("unexpected question: " + prompt)
        answer = queue.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer or ""

    return Wizard(ask, out.write, **kw), out, prompts


def _verb(argv):
    args = list(argv)
    for flag in ("--kubeconfig", "--context", "--cache-dir"):
        if flag in args:
            i = args.index(flag)
            del args[i:i + 2]
    return args[0]


def changing_calls(calls):
    # a SelfSubjectAccessReview is also sent as "create", but it persists nothing (access_check)
    return [c for c in calls if _verb(c["argv"]) in ("apply", "create", "delete")
            and "--validate=false" not in c["argv"]]


def test_happy_path_in_admin_mode(env):
    admin = env()
    # admin? (Enter=yes), path, guest drivers y, lifetime, namespace, apply y, first audit (Enter), name, out dir,
    # support bundle (Enter: none)
    wiz, out, prompts = scripted([None, str(admin), "y", None, None, "y", None, "demo", None, None])
    assert wiz.run() == 0, out.getvalue()
    text = out.getvalue()
    for n in range(1, 6):
        assert "[%d/5]" % n in text
    assert "API server reachable" in text and "All %d checks passed" % (24 + NEW_0130_RESOURCES) in text
    assert stat.S_IMODE(os.stat("audit.yaml").st_mode) == 0o600
    assert os.path.isfile("report-demo/report.html")
    assert "5 VMs" in text and "access remove --admin-kubeconfig" in text
    assert TOKEN not in text and all(TOKEN not in " ".join(c["argv"]) for c in env.calls())
    assert "rolebinding/demo/%s" % GUEST_ROLE in env.state()["existing"]


def test_first_audit_offers_to_combine_a_support_bundle(env):
    admin = env()
    bundle = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "bundle")
    wiz, out, prompts = scripted([None, str(admin), None, None, None, "y", None, "demo", None, "/no/such/bundle",
                                  bundle])
    assert wiz.run() == 0, out.getvalue()
    text = out.getvalue()
    assert "support bundle (Harvester UI, Support page" in text and "Not found: /no/such/bundle" in text
    assert "--bundle %s" % bundle in text
    assert sum("Support bundle to combine" in p for p in prompts) == 2


def test_undo_hints_include_a_non_default_namespace(env):
    admin = env()
    # admin? (Enter=yes), path, guest drivers N, lifetime Enter, namespace custom-ns, apply y, first audit n
    wiz, out, _ = scripted([None, str(admin), None, None, "custom-ns", "y", "n"])
    assert wiz.run() == 0, out.getvalue()
    text = out.getvalue()
    assert ("access remove --admin-kubeconfig %s --namespace custom-ns" % admin) in text


def test_default_answers_change_nothing(env):
    admin = env()
    # every question answered with Enter: admin yes (default), path, no guest drivers, 24h, default, apply No
    wiz, out, _ = scripted([None, str(admin), None, None, None, None])
    assert wiz.run() == 2
    assert "Nothing changed" in out.getvalue()
    assert changing_calls(env.calls()) == [] and not os.path.exists("audit.yaml")


def test_read_only_mode_skips_the_account(env, tmp_path):
    env(existing=["clusterrole//%s" % READONLY_ROLE])
    from harvester_reports.access import kubeconfig_text
    (tmp_path / "audit.yaml").write_text(kubeconfig_text("https://10.0.0.1:6443", jwt()))
    # admin? n, audit kubeconfig (default audit.yaml), guest drivers N, first audit n
    wiz, out, _ = scripted(["n", None, None, "n"])
    assert wiz.run() == 0, out.getvalue()
    assert "Read-only mode" in out.getvalue() and "All %d checks passed" % (23 + NEW_0130_RESOURCES) in out.getvalue()
    assert changing_calls(env.calls()) == []


def test_rancher_url_is_replaced_by_the_direct_address(env):
    admin = env(server="https://rancher.example.test/k8s/clusters/c-m-x")
    wiz, out, _ = scripted([None, str(admin), "https://10.0.0.5:6443", None, None, None, None, "y", "n"])
    assert wiz.run() == 0, out.getvalue()
    assert "Rancher proxy" in out.getvalue()
    with open("audit.yaml") as fh:
        assert 'server: "https://10.0.0.5:6443"' in fh.read()


def test_unreachable_api_explains_and_offers_a_retry(env):
    admin = env(version_error="Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout")
    wiz, out, _ = scripted([None, str(admin), "n"])
    assert wiz.run() == 1
    text = out.getvalue()
    assert "no answer from the API server" in text and "port 6443" in text
    assert "nothing was changed" in text


def test_missing_cluster_role_is_detected_and_fixed_on_y(env, tmp_path):
    from harvester_reports.access import kubeconfig_text
    admin = env(existing=["serviceaccount/default/%s" % SA_NAME, "clusterrole//%s" % READONLY_ROLE,
                          "clusterrolebinding//%s" % READONLY_ROLE, "rolebinding/demo/%s" % GUEST_ROLE])
    (tmp_path / "audit.yaml").write_text(kubeconfig_text("https://10.0.0.1:6443", jwt()))
    # admin, path, guest drivers y, check existing (Enter=yes), fix y, apply y, first audit n
    wiz, out, _ = scripted([None, str(admin), "y", None, "y", "y", "n"])
    assert wiz.run() == 0, out.getvalue()
    text = out.getvalue()
    assert "MISSING" in text and "The ClusterRole %s does not exist" % GUEST_ROLE in text
    assert "clusterrole//%s" % GUEST_ROLE in env.state()["existing"]
    assert "All %d checks passed" % (24 + NEW_0130_RESOURCES) in text


def test_ctrl_c_prints_what_was_changed(env):
    admin = env()
    wiz, out, _ = scripted([None, str(admin), None, None, None, "y", KeyboardInterrupt()])
    assert wiz.run() == 130
    text = out.getvalue()
    assert "Interrupted" in text and "wrote audit.yaml" in text
    assert "To undo: harvester-reports access remove --admin-kubeconfig" in text


def test_ctrl_c_before_any_change(env):
    env()
    wiz, out, _ = scripted([KeyboardInterrupt()])
    assert wiz.run() == 130
    assert "Nothing was changed in the cluster" in out.getvalue()


def test_ctrl_c_during_account_creation_keeps_the_partial_progress(env, monkeypatch):
    """access_create applies roles and writes audit.yaml before its own final check: an interrupt
    during that check must not make the summary claim nothing happened (it already did)."""
    import harvester_reports.access as access

    admin = env()
    real_run = access.subprocess.run

    def flaky(argv, **kw):
        if "--validate=false" in argv:
            raise KeyboardInterrupt
        return real_run(argv, **kw)

    monkeypatch.setattr(access.subprocess, "run", flaky)
    # admin? (Enter=yes), path, guest drivers (Enter=no), lifetime, namespace, apply y
    wiz, out, _ = scripted([None, str(admin), None, None, None, "y"])
    assert wiz.run() == 130
    text = out.getvalue()
    assert "Interrupted" in text
    assert "roles and ServiceAccount applied" in text and "wrote audit.yaml" in text
    assert "To undo: harvester-reports access remove --admin-kubeconfig" in text
    assert os.path.exists("audit.yaml")


def test_ctrl_c_during_a_later_check_keeps_the_earlier_changes(env, monkeypatch):
    """A second, standalone access_check (triggered by "check again?") is interrupted: the account
    was already created in this same run, the summary must still say so."""
    import harvester_reports.access as access

    admin = env(deny=["volumes.longhorn.io"])  # one MISSING item: the embedded check fails
    real_run = access.subprocess.run
    total = len(access.check_items(False, []))
    seen = {"n": 0}

    def flaky(argv, **kw):
        if "--validate=false" in argv:
            seen["n"] += 1
            if seen["n"] == total + 1:  # first call of the second round
                raise KeyboardInterrupt
        return real_run(argv, **kw)

    monkeypatch.setattr(access.subprocess, "run", flaky)
    # admin? (Enter=yes), path, guest drivers (Enter=no), lifetime, namespace, apply y,
    # fix it now? n, check again? y -> the fresh check is interrupted
    wiz, out, _ = scripted([None, str(admin), None, None, None, "y", "n", "y"])
    assert wiz.run() == 130
    text = out.getvalue()
    assert "Interrupted" in text
    assert "wrote audit.yaml" in text
    assert "To undo: harvester-reports access remove --admin-kubeconfig" in text


def test_checks_step_reports_an_error_instead_of_crashing(monkeypatch):
    """access_check can raise (e.g. the kubeconfig vanished between steps): the wizard must report
    it like any other failure, not crash with a traceback."""
    import harvester_reports.access as access
    from harvester_reports.errors import ConfigError

    def boom(*a, **kw):
        raise ConfigError("kubeconfig vanished")

    monkeypatch.setattr(access, "access_check", boom)
    out = io.StringIO()
    wiz = Wizard(lambda p: "", out.write)
    wiz.admin, wiz.kubeconfig = "admin.yaml", "audit.yaml"
    assert wiz.checks() is False
    assert "Failed: kubeconfig vanished" in out.getvalue()


def test_refuses_without_a_terminal(capsys):
    assert run_setup(stdin=io.StringIO(""), stdout=io.StringIO()) == 2
    assert "access create --yes" in capsys.readouterr().err


def test_kubectl_missing_stops_at_step_one(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    wiz, out, _ = scripted([])
    assert wiz.run() == 1
    assert "kubectl: NOT FOUND" in out.getvalue()


def test_explain_check_does_not_blame_secrets_for_a_stale_exec_right():
    """A leftover guest-drivers RoleBinding (expected=no, like the secrets check) must not be
    reported as "the account can read secrets": that is misleading and points to the wrong fix."""
    from harvester_reports.access import AccessCheck

    check = AccessCheck(items=[
        {"verb": "create", "resource": "pods", "subresource": "exec", "namespace": "", "expected": "no",
         "answer": "yes", "ok": False},
        {"verb": "get", "resource": "secrets", "subresource": "", "namespace": "", "expected": "no",
         "answer": "no", "ok": True},
    ])
    out = io.StringIO()
    Wizard(lambda p: "", out.write)._explain_check(check)
    text = out.getvalue()
    assert "exec" in text and "RoleBinding" in text
    assert "can read secrets" not in text


def test_connection_errors_are_explained():
    assert "CA" in explain("x509: certificate signed by unknown authority")[1]
    assert "6443" in explain("dial tcp: connect: connection refused")[1]
    assert explain("error: You must be logged in to the server (Unauthorized)")[0].startswith("the credentials")
    assert explain("something else") is None
