import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(REPO_ROOT, "scripts", "pyz_main.py")


def _run_with_version(version):
    # Execute the pyz entry point as an older interpreter would see it, without needing one.
    code = ("import sys; sys.version_info = %r; sys.argv = ['harvester-reports.pyz', '--version']; "
            "exec(compile(open(%r).read(), 'pyz_main', 'exec'), {'__name__': '__main__'})") % (version, MAIN)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=REPO_ROOT)


def test_old_python_gets_a_clear_message_instead_of_a_traceback():
    r = _run_with_version((3, 6, 15))
    assert r.returncode == 2
    assert "Traceback" not in r.stderr
    assert "Python 3.9 or newer" in r.stderr and "3.6.15" in r.stderr
    assert "python3.11" in r.stderr  # how to run it with a newer interpreter


def test_supported_python_runs_the_cli():
    r = _run_with_version(tuple(sys.version_info[:3]))
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("harvester-reports ")


def test_entry_point_parses_on_python_3_6_syntax():
    # the guard must be readable by the old interpreter it is meant to reject
    with open(MAIN, encoding="utf-8") as fh:
        src = fh.read()
    assert "f\"" not in src and "f'" not in src and ":=" not in src
