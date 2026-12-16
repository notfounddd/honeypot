import json
import os
import subprocess
import tempfile
from pathlib import Path

from .config import DEFAULT_PATH, validate_tunnel

DIRECTORY = DEFAULT_PATH.parent / "ssh"
IDENTITY = DIRECTORY / "id_ed25519"
KNOWN_HOSTS = DIRECTORY / "known_hosts"
APPLIED = DIRECTORY / "tunnel.json"
SERVICE = "honeypot-lab-tunnel.service"
ACCOUNT = "honeypot-lab-tunnel"


def _account():
    import pwd

    return pwd.getpwnam(ACCOUNT)


def _install(path, data, uid, gid, mode):
    with tempfile.NamedTemporaryFile(dir=DIRECTORY, prefix=".tunnel-", delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.fchown(file.fileno(), uid, gid)
            os.fchmod(file.fileno(), mode)
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def keygen():
    if os.geteuid() != 0:
        raise PermissionError("Run sudo honeypot-lab tunnel-keygen")
    if not DIRECTORY.is_dir():
        raise FileNotFoundError("Run deploy/install.sh to install the tunnel service first")
    account = _account()
    public = IDENTITY.with_suffix(".pub")
    if not IDENTITY.exists():
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as staging:
            generated = Path(staging) / IDENTITY.name
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", ACCOUNT,
                            "-f", str(generated)], check=True)
            _install(IDENTITY, generated.read_bytes(), account.pw_uid, account.pw_gid, 0o600)
            _install(public, generated.with_suffix(".pub").read_bytes(), 0, account.pw_gid, 0o644)
    if not KNOWN_HOSTS.exists():
        _install(KNOWN_HOSTS, b"", 0, account.pw_gid, 0o640)
    if not public.exists():
        derived = subprocess.check_output(["ssh-keygen", "-y", "-f", str(IDENTITY)])
        _install(public, derived, 0, account.pw_gid, 0o644)
    print(public.read_text(encoding="ascii").strip())


def _known_host(settings):
    host, port = settings["host"], settings["port"]
    return host if port == 22 else f"[{host}]:{port}"


def _preflight(settings):
    if not IDENTITY.is_file():
        raise FileNotFoundError("Generate the SSH identity with sudo honeypot-lab tunnel-keygen")
    if not KNOWN_HOSTS.is_file() or subprocess.run(
        ["ssh-keygen", "-F", _known_host(settings), "-f", str(KNOWN_HOSTS)],
        stdout=subprocess.DEVNULL, check=False,
    ).returncode != 0:
        raise ValueError(f"Add the verified host key for {_known_host(settings)} to {KNOWN_HOSTS}")


def _systemctl(*args, check=True):
    return subprocess.run(["systemctl", *args, SERVICE], check=check).returncode


def stop():
    if APPLIED.exists() or _systemctl("is-enabled", "--quiet", check=False) == 0:
        _systemctl("disable", "--now")
        APPLIED.unlink(missing_ok=True)


def start(settings):
    _preflight(settings)
    account = _account()
    previous = APPLIED.read_bytes() if APPLIED.exists() else None
    data = (json.dumps(settings, indent=2) + "\n").encode()
    _install(APPLIED, data, 0, account.pw_gid, 0o640)
    try:
        _systemctl("enable")
        _systemctl("restart")
    except subprocess.CalledProcessError:
        if previous is None:
            _systemctl("disable", "--now", check=False)
            APPLIED.unlink(missing_ok=True)
        else:
            _install(APPLIED, previous, 0, account.pw_gid, 0o640)
            _systemctl("restart", check=False)
        raise
    return previous


def restore(previous):
    if previous is None:
        stop()
    else:
        account = _account()
        _install(APPLIED, previous, 0, account.pw_gid, 0o640)
        _systemctl("restart")


def ssh_command(settings):
    target = settings["remote_host"]
    if ":" in target:
        target = f"[{target}]"
    forwarding = f"127.0.0.1:{settings['local_port']}:{target}:{settings['remote_port']}"
    return [
        "/usr/bin/ssh", "-F", "/dev/null", "-N", "-T",
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "PreferredAuthentications=publickey",
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "UpdateHostKeys=no",
        "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
        "-i", str(IDENTITY), "-p", str(settings["port"]), "-l", settings["user"],
        "-L", forwarding, "--", settings["host"],
    ]


def run():
    settings = validate_tunnel(json.loads(APPLIED.read_text(encoding="utf-8")))
    if settings is None:
        raise ValueError("No applied SSH tunnel settings")
    command = ssh_command(settings)
    os.execv(command[0], command)
