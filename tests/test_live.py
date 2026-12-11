import json
import os
import subprocess

import pytest

from harvester_reports.errors import ConfigError, SourceError
from harvester_reports.sources.live import KUBECTL_NOT_FOUND, KubectlError, load_live, make_runner, RESOURCES


def fake_runner_factory(responses, calls):
    def runner(args):
        calls.append(args)
        key = " ".join(args)
        for prefix, value in responses.items():
            if key.startswith(prefix):
                if isinstance(value, Exception):
                    raise value
                return value if isinstance(value, str) else json.dumps(value)  # str: a jsonpath output
        raise KubectlError("NotFound: " + key)
    return runner


def test_live_reads_resources_and_guest_info():
    vm = {"metadata": {"name": "vm1", "namespace": "ns1"}}
    vmi = {"metadata": {"name": "vm1", "namespace": "ns1"},
           "status": {"conditions": [{"type": "AgentConnected", "status": "True"}]}}
    responses = {
        "get virtualmachines.kubevirt.io": {"items": [vm]},
        "get virtualmachineinstances.kubevirt.io": {"items": [vmi]},
        "get --raw /apis/subresources.kubevirt.io/v1/namespaces/ns1/virtualmachineinstances/vm1/guestosinfo":
            {"os": {"id": "mswindows"}},
    }
    calls = []
    snap = load_live(runner=fake_runner_factory(responses, calls))
    assert snap.source == "live"
    assert snap.objects["VirtualMachine"] == [vm]
    assert snap.guest[("ns1", "vm1")]["osinfo"] == {"os": {"id": "mswindows"}}
    # every call is read-only
    assert all(c[0] == "get" for c in calls)
    # secrets and configmaps are never requested
    assert not any("secret" in " ".join(c).lower() or "configmap" in " ".join(c).lower() for c in calls)


def test_live_records_errors_and_continues():
    calls = []
    responses = {"get virtualmachines.kubevirt.io": KubectlError("Forbidden"),
                 "get nodes": {"items": []}}
    snap = load_live(guest=False, runner=fake_runner_factory(responses, calls))
    errs = [e for e in snap.errors if e.get("kind") == "VirtualMachine"]
    assert errs[0]["code"] == "read_failed" and "Forbidden" in errs[0]["message"]
    # 0.14.0: the system pods take two calls here (namespace names unreadable, then one list over all namespaces)
    assert len(calls) == len(RESOURCES) + 1


def test_guest_info_failure_is_a_structured_error():
    vmi = {"metadata": {"name": "vm1", "namespace": "ns1"},
           "status": {"conditions": [{"type": "AgentConnected", "status": "True"}]}}
    responses = {"get virtualmachineinstances.kubevirt.io": {"items": [vmi]}}
    snap = load_live(runner=fake_runner_factory(responses, []))
    errs = [e for e in snap.errors if e["code"] == "guest_info_failed"]
    assert errs == [{"code": "guest_info_failed", "message": errs[0]["message"],
                     "kind": "VirtualMachineInstance", "target": "ns1/vm1"}]


def test_every_resource_failing_raises_source_error_with_the_first_error():
    with pytest.raises(SourceError, match="Forbidden") as info:
        load_live(guest=False, runner=fake_runner_factory({"get": KubectlError("Forbidden")}, []))
    assert info.value.code == "read_failed"


def test_timeout_becomes_a_partial_error():
    responses = {"get virtualmachines.kubevirt.io": KubectlError("kubectl timed out", code="read_timeout"),
                 "get nodes": {"items": []}}
    snap = load_live(guest=False, runner=fake_runner_factory(responses, []))
    assert [e["code"] for e in snap.errors if e.get("kind") == "VirtualMachine"] == ["read_timeout"]


def _ok_proc(cmd):
    return subprocess.CompletedProcess(cmd, 0, stdout='{"items": []}', stderr="")


def test_runner_raises_source_error_when_kubectl_is_not_installed(monkeypatch, tmp_path):
    def fake_run(*args, **kwargs):
        raise FileNotFoundError("[Errno 2] No such file or directory: 'kubectl'")

    monkeypatch.setattr(subprocess, "run", fake_run)
    run = make_runner("kc", None, str(tmp_path))
    with pytest.raises(SourceError) as info:
        run(["get", "pods"])
    assert str(info.value) == KUBECTL_NOT_FOUND and info.value.code == "kubectl_missing"


def test_load_live_with_missing_kubectl_raises_source_error(monkeypatch):
    def fake_run(*args, **kwargs):
        raise FileNotFoundError("kubectl")
    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(SourceError):
        load_live("kc", guest=False)


def test_runner_timeout_raises_read_timeout(monkeypatch, tmp_path):
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
    monkeypatch.setattr(subprocess, "run", fake_run)
    run = make_runner("kc", None, str(tmp_path), timeout=3)
    with pytest.raises(KubectlError) as info:
        run(["get", "nodes"])
    assert info.value.code == "read_timeout" and "3" in str(info.value)


def test_load_live_command_line_and_environment(monkeypatch):
    monkeypatch.setenv("KUBECONFIG", "/elsewhere/config")
    monkeypatch.setenv("SOME_SECRET", "value")
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append((cmd, kwargs))
        return _ok_proc(cmd)
    monkeypatch.setattr(subprocess, "run", fake_run)
    load_live("/path/to/kc", context="ctx", guest=False, timeout=9)
    assert len(seen) == len(RESOURCES)
    cache_dirs = set()
    for cmd, kwargs in seen:
        assert cmd[0] == "kubectl"
        assert cmd[cmd.index("--kubeconfig") + 1] == "/path/to/kc"
        assert cmd[cmd.index("--context") + 1] == "ctx"
        cache = cmd[cmd.index("--cache-dir") + 1]
        cache_dirs.add(cache)
        assert set(kwargs["env"]) == {"PATH", "HOME"}
        assert kwargs["env"]["HOME"] == cache
        assert kwargs["timeout"] == 9
        assert "get" in cmd
    assert len(cache_dirs) == 1
    assert not os.path.exists(cache_dirs.pop()), "the private temp dir must be removed after the run"


def test_load_live_requires_a_kubeconfig_path():
    with pytest.raises(ConfigError):
        load_live(None, guest=False)


def test_stderr_lines_with_token_or_authorization_are_redacted(monkeypatch, tmp_path):
    stderr = ("error: You must be logged in\n"
              "Using token abc.def.ghi from file\n"
              "header Authorization: Bearer xyz\n")

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=stderr)
    monkeypatch.setattr(subprocess, "run", fake_run)
    run = make_runner("kc", None, str(tmp_path))
    with pytest.raises(KubectlError) as info:
        run(["get", "nodes"])
    msg = str(info.value)
    assert "You must be logged in" in msg
    assert "abc.def.ghi" not in msg and "xyz" not in msg
    assert "token" not in msg.lower() and "authorization" not in msg.lower()
    assert info.value.code == "read_failed"


def test_stderr_lines_with_password_bearer_secret_are_redacted(monkeypatch, tmp_path):
    stderr = ("error: You must be logged in\n"
              "password=hunter2\n"
              "Bearer xyz.abc\n"
              "client secret: s3cr3t\n")

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=stderr)
    monkeypatch.setattr(subprocess, "run", fake_run)
    run = make_runner("kc", None, str(tmp_path))
    with pytest.raises(KubectlError) as info:
        run(["get", "nodes"])
    msg = str(info.value)
    assert "You must be logged in" in msg
    assert "hunter2" not in msg and "xyz.abc" not in msg and "s3cr3t" not in msg
    for word in ("password", "bearer", "secret"):
        assert word not in msg.lower()


def test_host_analysis_kinds_are_read_and_optional():
    lh_node = {"metadata": {"name": "n1"}, "spec": {"disks": {}}}
    responses = {"get nodes.longhorn.io": {"items": [lh_node]},
                 "get vlanstatuses.network.harvesterhci.io": KubectlError(
                     'error: the server doesn\'t have a resource type "vlanstatuses"'),
                 "get nodes": {"items": []}}
    snap = load_live(guest=False, runner=fake_runner_factory(responses, []))
    assert snap.objects["LonghornNode"] == [lh_node]
    assert "VlanStatus" not in snap.collected and not [e for e in snap.errors if e.get("kind") == "VlanStatus"]
