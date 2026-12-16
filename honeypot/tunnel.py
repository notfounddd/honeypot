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
SERVICE = "honeypot-tunnel.service"
ACCOUNT = "honeypot-tunnel"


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


def keygen(*, show=True):
    if os.geteuid() != 0:
        raise PermissionError("Run sudo honeypot tunnel-keygen")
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
    key = public.read_text(encoding="ascii").strip()
    if show:
        print(key)
    return key


def _known_host(settings):
    host, port = settings["host"], settings["port"]
    return host if port == 22 else f"[{host}]:{port}"


def pin_host_key(settings, line):
    host = _known_host(settings)
    fields = line.split()
    if len(fields) < 3 or fields[:2] != [host, "ssh-ed25519"]:
        raise ValueError(f"Expected the line '{host} ssh-ed25519 <key>' from the monitoring server")
    key = " ".join(fields[1:3])
    if not key.isascii() or subprocess.run(
        ["ssh-keygen", "-lf", "-"], input=key + "\n", text=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode != 0:
        raise ValueError("Invalid Ed25519 host key")
    installed = subprocess.run(
        ["ssh-keygen", "-F", host, "-f", str(KNOWN_HOSTS)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if installed.returncode not in (0, 1) or installed.stderr:
        raise ValueError(f"Cannot read existing SSH host keys in {KNOWN_HOSTS}: {installed.stderr.strip()}")
    if installed.returncode == 0:
        if any(entry.split()[1:3] == fields[1:3] and not entry.startswith(("#", "@"))
               for entry in installed.stdout.splitlines()):
            return
        raise ValueError(f"The key for {host} differs from the existing entry in {KNOWN_HOSTS}. "
                         "Verify any SSH host key change on the server before editing that file.")
    current = KNOWN_HOSTS.read_bytes()
    separator = b"\n" if current and not current.endswith(b"\n") else b""
    account = _account()
    _install(KNOWN_HOSTS, current + separator + f"{host} {key}\n".encode("ascii"),
             0, account.pw_gid, 0o640)


def _preflight(settings):
    if not IDENTITY.is_file():
        raise FileNotFoundError("Generate the SSH identity with sudo honeypot tunnel-keygen")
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
