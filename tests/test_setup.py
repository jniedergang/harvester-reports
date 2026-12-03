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
    return [c for c in calls if _verb(c["argv"]) in ("apply", "create", "delete")]


def test_happy_path_in_admin_mode(env):
    admin = env()
    # admin? (Enter=yes), path, guest drivers y, lifetime, namespace, apply y, first audit (Enter), name, out dir
    wiz, out, prompts = scripted([None, str(admin), "y", None, None, "y", None, "demo", None])
    assert wiz.run() == 0, out.getvalue()
    text = out.getvalue()
    for n in range(1, 6):
        assert "[%d/5]" % n in text
    assert "API server reachable" in text and "All 18 checks passed" in text
    assert stat.S_IMODE(os.stat("audit.yaml").st_mode) == 0o600
    assert os.path.isfile("report-demo/report.html")
    assert "5 VMs" in text and "access remove --admin-kubeconfig" in text
    assert TOKEN not in text and all(TOKEN not in " ".join(c["argv"]) for c in env.calls())
    assert "rolebinding/demo/%s" % GUEST_ROLE in env.state()["existing"]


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
    assert "Read-only mode" in out.getvalue() and "All 17 checks passed" in out.getvalue()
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
    assert "All 18 checks passed" in text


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


def test_refuses_without_a_terminal(capsys):
    assert run_setup(stdin=io.StringIO(""), stdout=io.StringIO()) == 2
    assert "access create --yes" in capsys.readouterr().err


def test_kubectl_missing_stops_at_step_one(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    wiz, out, _ = scripted([])
    assert wiz.run() == 1
    assert "kubectl: NOT FOUND" in out.getvalue()


def test_connection_errors_are_explained():
    assert "CA" in explain("x509: certificate signed by unknown authority")[1]
    assert "6443" in explain("dial tcp: connect: connection refused")[1]
    assert explain("error: You must be logged in to the server (Unauthorized)")[0].startswith("the credentials")
    assert explain("something else") is None
