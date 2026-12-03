"""Run a PowerShell script in the tests: pwsh if installed, else pwsh in a container when podman
already has the image (never pulled by the tests); PWSH is None when neither is available."""
import shutil
import subprocess

IMAGE = "mcr.microsoft.com/powershell:latest"


def pwsh_command():
    if shutil.which("pwsh"):
        return lambda path: ["pwsh", "-NoProfile", "-NonInteractive", "-File", path]
    podman = shutil.which("podman")
    if podman and subprocess.run([podman, "image", "exists", IMAGE], capture_output=True).returncode == 0:
        return lambda path: [podman, "run", "--rm", "--network=none", "-v", "%s:/w/s.ps1:ro,Z" % path, IMAGE,
                             "pwsh", "-NoProfile", "-NonInteractive", "-File", "/w/s.ps1"]
    return None


PWSH = pwsh_command()
SKIP_REASON = "neither pwsh nor the %s image is available" % IMAGE
