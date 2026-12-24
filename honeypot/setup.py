import os
import shlex
import subprocess
import time
import urllib.request

from . import tunnel
from .collector import apply_delivery
from .config import DEFAULT_LOKI_URL, DEFAULT_PATH, load, save, validate, validate_tunnel


def _prompt(label, default=""):
    suffix = f" [{default}]" if default else ""
    return input(f"{label}{suffix}: ").strip() or default


def _remote_settings(previous):
    host = _prompt("Адрес Linux B / Linux B address", previous.get("host", ""))
    user = _prompt("Пользователь SSH на B / SSH user on B", previous.get("user", ""))
    port = _prompt("Порт SSH / SSH port", str(previous.get("port", 22)))
    if not port.isascii() or not port.isdecimal():
        raise ValueError("SSH port must be an integer from 1 to 65535")
    settings = validate_tunnel({
        "enabled": True,
        "host": host,
        "user": user,
        "port": int(port),
        "local_port": previous.get("local_port", 13100),
    })
    public_key = " ".join(tunnel.keygen(show=False).split()[:2])
    command = shlex.join([
        "python3", "./authorize-sensor.py", "--host", settings["host"],
        "--port", str(settings["port"]), "--user", settings["user"], public_key,
    ])
    print(
        "\nНа Linux B откройте каталог мониторинга с файлом authorize-sensor.py.\n"
        "On Linux B, open the monitoring directory containing authorize-sensor.py.\n"
        "Для установки Grafana и Loki / To install Grafana and Loki: sudo sh install.sh\n"
        f"В консоли B от имени {user}, без sudo / On the console of B as {user}, without sudo:\n\n"
        f"    {command}\n"
    )
    line = _prompt("Строка known_hosts из доверенной консоли B / known_hosts line from the trusted console of B")
    tunnel.pin_host_key(settings, line)
    return settings


def _wait_ready(url):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 30
    while True:
        try:
            with client.open(url, timeout=2) as response:
                if response.status == 200 and response.read(32).strip() == b"ready":
                    return True
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)


def configure(path, *, remote):
    mode = "remote" if remote else "local"
    if os.geteuid() != 0:
        raise PermissionError(f"Run sudo honeypot setup-{mode}")
    if path != DEFAULT_PATH:
        raise ValueError(f"Setup configures the system services using {DEFAULT_PATH}")
    config = load(path)
    restart_for_id = False
    if remote:
        from .runtime import sensor_identity
        old_id = sensor_identity(config)
        config["sensor_id"] = _prompt("Уникальное имя датчика / Unique sensor ID", sensor_identity(config))
        validate(config)
        restart_for_id = config["sensor_id"] != old_id and subprocess.run(
            ["systemctl", "is-active", "--quiet", "honeypot"], check=False
        ).returncode == 0
        settings = _remote_settings(config.get("ssh_tunnel", {}))
        endpoint = f"http://127.0.0.1:{settings['local_port']}/ready"
    else:
        settings = {**config.get("ssh_tunnel", {}), "enabled": False}
        config["loki_url"] = DEFAULT_LOKI_URL
        endpoint = DEFAULT_LOKI_URL + "/ready"
        if not _wait_ready(endpoint):
            raise RuntimeError(f"Loki did not respond at {endpoint}. "
                               "Install local monitoring with sudo sh deploy/monitoring/install.sh.")
    config["ssh_tunnel"] = settings
    apply_delivery(config)
    save(path, config)
    subprocess.run(["systemctl", "enable", "--now", "alloy", "honeypot"], check=True)
    if restart_for_id:
        subprocess.run(["systemctl", "restart", "honeypot"], check=True)
    if remote and not _wait_ready(endpoint):
        raise RuntimeError(f"Loki did not respond at {endpoint}. The tunnel will retry automatically. "
                           "Check: sudo journalctl -u honeypot-tunnel -u alloy -n 50 --no-pager. "
                           "Then run sudo honeypot setup-remote to check again.")
    print(f"Loki ready: {endpoint}")
    print(f"Check: curl -fsS --max-time 5 {endpoint}")
