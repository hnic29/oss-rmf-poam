"""Run a Trivy misconfiguration scan with whatever is available: native trivy, Docker, or a WSL distro.

Order: trivy on PATH -> docker -> WSL. With no Docker on Windows, a small dedicated WSL distro
('poam-scanner', Alpine + Trivy, both checksum-pinned) is created on first use and reused after.
Remove it any time with:  wsl --unregister poam-scanner
"""
import hashlib
import os
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

TRIVY_VERSION = "0.77.0"
TRIVY_SHA256 = "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"  # trivy_0.77.0_Linux-64bit.tar.gz
TRIVY_URL = f"https://github.com/aquasecurity/trivy/releases/download/v{TRIVY_VERSION}/trivy_{TRIVY_VERSION}_Linux-64bit.tar.gz"
IMAGE = f"ghcr.io/aquasecurity/trivy:{TRIVY_VERSION}"
# shortcut: x86-64 only, on ARM Windows install trivy natively instead.
ALPINE_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.3-x86_64.tar.gz"
ALPINE_SHA256 = "1a694899e406ce55d32334c47ac0b2efb6c06d7e878102d1840892ad44cd5239"
DISTRO = "poam-scanner"
ARGS = ["config", "--format", "sarif", "--quiet"]


def pick_runner():
    """'native', 'docker' or 'wsl'. Docker counts only if its daemon answers, not just if the CLI exists."""
    if shutil.which("trivy"):
        return "native"
    if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        return "docker"
    if os.name == "nt" and shutil.which("wsl"):
        return "wsl"
    raise OSError("No way to run Trivy: install trivy, start Docker, or (on Windows) install WSL with 'wsl --install'.")


def wsl_path(path):
    """C:\\src\\infra -> /mnt/c/src/infra"""
    p = Path(path).resolve()
    if not p.drive or not p.drive.endswith(":"):
        raise OSError(f"{p}: only local drive paths can be scanned through WSL")
    return f"/mnt/{p.drive[0].lower()}{p.as_posix()[2:]}"


def _wsl(*cmd, **kw):
    env = dict(os.environ, WSL_UTF8="1")  # without this wsl.exe prints UTF-16
    return subprocess.run(["wsl", *cmd], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, **kw)


def ensure_wsl_distro():
    """Create the dedicated distro and install Trivy in it, unless both are already there."""
    if DISTRO not in _wsl("--list", "--quiet").stdout.split():
        home = Path.home() / ".poam-scanner"
        home.mkdir(exist_ok=True)
        rootfs = home / "alpine-rootfs.tar.gz"
        print(f"Docker not found: creating WSL distro '{DISTRO}' in {home} (one time, about 60 MB download)", flush=True)
        urllib.request.urlretrieve(ALPINE_URL, rootfs)
        if hashlib.sha256(rootfs.read_bytes()).hexdigest() != ALPINE_SHA256:
            rootfs.unlink()
            raise OSError("Alpine download does not match its pinned checksum, nothing was installed")
        r = _wsl("--import", DISTRO, str(home / "disk"), str(rootfs), "--version", "2")
        rootfs.unlink()
        if r.returncode:
            raise OSError(f"wsl --import failed: {r.stdout}{r.stderr}".strip())
    if _wsl("-d", DISTRO, "-u", "root", "--", "test", "-x", "/usr/local/bin/trivy").returncode:
        install = (f"set -e; cd /tmp; wget -q -O trivy.tgz '{TRIVY_URL}'; "
                   f"echo '{TRIVY_SHA256}  trivy.tgz' | sha256sum -c - >/dev/null; "
                   "tar -xzf trivy.tgz -C /usr/local/bin trivy; rm trivy.tgz")
        r = _wsl("-d", DISTRO, "-u", "root", "--", "sh", "-c", install)
        if r.returncode:  # includes a checksum mismatch: sha256sum -c fails and set -e stops before tar
            raise OSError(f"could not install Trivy {TRIVY_VERSION} in WSL: {r.stdout}{r.stderr}".strip())


def run(target):
    """Scan a folder; return (sarif_path, runner). File paths in the result are relative to the folder
    for every runner, so POAM identity does not change when the runner does."""
    target = Path(target).resolve()
    out = Path(tempfile.mkdtemp(prefix="poam-trivy-"))
    sarif = out / "trivy.sarif"
    runner = pick_runner()
    if runner == "native":
        r = subprocess.run(["trivy", *ARGS, "--output", str(sarif), "."], cwd=target, capture_output=True, text=True)
    elif runner == "docker":
        r = subprocess.run(["docker", "run", "--rm", "-v", f"{target}:/src:ro", "-v", f"{out}:/out", "-w", "/src",
                            IMAGE, *ARGS, "--output", "/out/trivy.sarif", "."], capture_output=True, text=True)
    else:
        ensure_wsl_distro()
        r = _wsl("-d", DISTRO, "-u", "root", "--cd", str(target), "--",
                 "trivy", *ARGS, "--output", f"{wsl_path(out)}/trivy.sarif", ".")
    if r.returncode or not sarif.exists():  # never let a failed scan look like a clean one
        raise OSError(f"Trivy ({runner}) failed: {(r.stderr or r.stdout).strip()[-500:]}")
    return sarif, runner
