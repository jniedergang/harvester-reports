"""Progress of the guest driver collection: library callback and CLI output on stderr."""
import io

from harvester_reports import audit
from harvester_reports.cli import DriverProgress
from harvester_reports.sources.live import KubectlError, load_live
from test_live_drivers import FIXTURE, FORBIDDEN, FakeKubectl, _pod, _reply, _vmi


def _fake(n, ns_of=lambda i: "ns", on_exec=None):
    vmis = [_vmi("w%d" % i, ns=ns_of(i)) for i in range(n)]
    pods = [_pod("w%d" % i, ns=ns_of(i)) for i in range(n)]
    return FakeKubectl(vmis, pods, on_exec or (lambda args: _reply()))


def test_collection_reports_each_vm_done_out_of_the_total():
    seen = []
    load_live(guest=False, runner=_fake(5), collect_drivers=True, progress=lambda done, total: seen.append((done, total)))
    assert seen == [(i, 5) for i in range(1, 6)]


def test_a_forbidden_namespace_counts_its_vms_as_done():
    seen = []

    def on_exec(args):
        return KubectlError(FORBIDDEN) if args[2] == "a" else _reply()
    fake = _fake(4, ns_of=lambda i: "a" if i < 3 else "b", on_exec=on_exec)
    load_live(guest=False, runner=fake, collect_drivers=True, progress=lambda done, total: seen.append((done, total)))
    assert seen[-1] == (4, 4) and [d for d, _ in seen] == sorted(d for d, _ in seen)


def test_no_windows_vm_to_query_means_no_progress():
    seen = []
    fake = FakeKubectl([_vmi("l", os_id="sles")], [_pod("l")], lambda args: _reply())
    load_live(guest=False, runner=fake, collect_drivers=True, progress=lambda *a: seen.append(a))
    assert seen == []


def test_audit_forwards_driver_progress_to_its_callback(tmp_path, monkeypatch):
    fake = _fake(2)
    monkeypatch.setattr("harvester_reports.sources.live.make_runner", lambda *a, **k: fake)
    kubeconfig = tmp_path / "kc"
    kubeconfig.write_text("", encoding="utf-8")
    steps = []
    audit(kubeconfig=str(kubeconfig), guest=False, collect_guest_drivers=True,
          progress=lambda step, message: steps.append((step, message)))
    assert ("drivers", "guest drivers: 1/2") in steps and ("drivers", "guest drivers: 2/2") in steps


def test_cli_progress_on_a_terminal_updates_one_line_in_place():
    out = io.StringIO()
    p = DriverProgress(out, tty=True)
    p("read", "reading")
    for i in range(1, 4):
        p("drivers", "guest drivers: %d/3" % i)
    assert out.getvalue() == "\rguest drivers: 1/3\rguest drivers: 2/3\rguest drivers: 3/3\n"


def test_cli_progress_in_a_log_prints_one_line_every_ten_percent():
    out = io.StringIO()
    p = DriverProgress(out, tty=False)
    for i in range(1, 191):
        p("drivers", "guest drivers: %d/190" % i)
    lines = out.getvalue().splitlines()
    assert lines[0] == "guest drivers: 19/190" and lines[-1] == "guest drivers: 190/190"
    assert len(lines) == 10


def test_cli_progress_ignores_other_steps():
    out = io.StringIO()
    DriverProgress(out, tty=False)("rules", "running the rules on 3 VMs")
    assert out.getvalue() == ""


def test_cli_passes_a_progress_callback(monkeypatch, tmp_path):
    import harvester_reports.cli as cli
    seen = {}

    def fake_audit(**kw):
        seen.update(kw)
        return audit(bundle=FIXTURE)
    monkeypatch.setattr(cli, "audit", fake_audit)
    assert cli.main(["audit", "--kubeconfig", "kc", "--collect-guest-drivers", "--out", str(tmp_path / "o")]) == 0
    assert isinstance(seen["progress"], DriverProgress)
