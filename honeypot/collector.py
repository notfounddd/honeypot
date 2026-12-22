import json
import os
import subprocess
import tempfile
from importlib.resources import files
from pathlib import Path

from .config import DEFAULT_LOKI_URL, loki_push_url, validate_tunnel

ALLOY_CONFIG = Path("/etc/alloy/config.alloy")
LOCK = Path("/run/lock/honeypot-alloy.lock")
DELIVERY_LOCK = Path("/run/lock/honeypot-delivery.lock")
BEGIN = "// BEGIN HONEYPOT"
END = "// END HONEYPOT"
TOKEN = "__HONEYPOT_LOKI_URL__"
MARKERS = {BEGIN: END, "// BEGIN HONEYPOT LAB": "// END HONEYPOT LAB"}


def render(loki_url):
    template = files("honeypot").joinpath("alloy.alloy").read_text(encoding="utf-8")
    return template.replace(TOKEN, json.dumps(loki_push_url(loki_url)))


def with_honeypot_block(current, fragment):
    block = f"{BEGIN}\n{fragment.rstrip()}\n{END}\n"
    lines = current.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.rstrip("\r\n") in MARKERS]
    ends = [i for i, line in enumerate(lines) if line.rstrip("\r\n") in MARKERS.values()]
    if not starts and not ends:
        separator = "" if not current else "\n" if current.endswith("\n") else "\n\n"
        return current + separator + block
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError("Alloy config has mismatched Honeypot markers")
    if MARKERS[lines[starts[0]].rstrip("\r\n")] != lines[ends[0]].rstrip("\r\n"):
        raise ValueError("Alloy config has mismatched Honeypot markers")
    return "".join(lines[:starts[0]]) + block + "".join(lines[ends[0] + 1:])


def _replace(path, content, metadata, *, validate=False):
    fd, temporary = tempfile.mkstemp(prefix=".honeypot-", suffix=".alloy", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(content)
            os.fchown(file.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(file.fileno(), metadata.st_mode & 0o777)
            file.flush()
            os.fsync(file.fileno())
        if validate:
            subprocess.run(["alloy", "validate", temporary], check=True)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def apply(loki_url=DEFAULT_LOKI_URL):
    import fcntl

    if os.geteuid() != 0:
        raise PermissionError("Run collector-apply or the TUI with sudo to configure Alloy")
    if not ALLOY_CONFIG.is_file():
        raise FileNotFoundError(f"Install Grafana Alloy on the sensor first ({ALLOY_CONFIG} is missing)")
    path = ALLOY_CONFIG.resolve(strict=True)
    with LOCK.open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = path.read_bytes()
        metadata = path.stat()
        updated = with_honeypot_block(previous.decode("utf-8"), render(loki_url)).encode("utf-8")
        # The APT package runs Alloy as the 'alloy' user.
        subprocess.run(["usermod", "-aG", "systemd-journal", "alloy"], check=True)
        changed = updated != previous
        if changed:
            _replace(path, updated, metadata, validate=True)
        try:
            subprocess.run(["systemctl", "restart", "alloy"], check=True)
            subprocess.run(["systemctl", "is-active", "--quiet", "alloy"], check=True)
        except subprocess.CalledProcessError:
            if changed:
                _replace(path, previous, metadata)
                subprocess.run(["systemctl", "restart", "alloy"], check=True)
            raise
    print(f"Alloy configured to send to {loki_push_url(loki_url)}")


def apply_delivery(config):
    import fcntl

    if os.geteuid() != 0:
        raise PermissionError("Run collector-apply or the TUI with sudo to configure delivery")
    with DELIVERY_LOCK.open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _apply_delivery(config)
        Path("/etc/honeypot/sensor-only").unlink(missing_ok=True)


def _apply_delivery(config):
    from . import tunnel

    settings = validate_tunnel(config.get("ssh_tunnel", {}))
    if settings is None:
        apply(config.get("loki_url", DEFAULT_LOKI_URL))
        tunnel.stop()
        return
    if not ALLOY_CONFIG.is_file():
        raise FileNotFoundError(f"Install Grafana Alloy on the sensor first ({ALLOY_CONFIG} is missing)")
    previous = tunnel.start(settings)
    try:
        apply(f"http://127.0.0.1:{settings['local_port']}")
    except (OSError, ValueError, subprocess.SubprocessError):
        tunnel.restore(previous)
        raise
    print("SSH tunnel enabled for boot. Check status with systemctl status honeypot-tunnel.")
