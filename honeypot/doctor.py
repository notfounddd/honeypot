"""Read-only checks for a running Honeypot installation."""

import http.client
import json
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import collector, tunnel
from .config import DEFAULT_LOKI_URL, LOKI_PUSH_PATH, load, loki_push_url, validate_tunnel


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _check(name, status, detail, *, required=True):
    return {"name": name, "status": status, "detail": detail, "required": required}


def _service(name, *, required=True):
    try:
        result = subprocess.run(
            ["systemctl", "is-active", name], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return _check(name, "unknown", "Cannot query systemd service state", required=required)
    state = result.stdout.strip()
    if result.returncode == 0 and state == "active":
        return _check(name, "healthy", "Service is active", required=required)
    known_states = {"inactive", "failed", "activating", "deactivating", "reloading", "unknown"}
    detail = f"Service state: {state}" if state in known_states else "Service is not active"
    return _check(name, "unhealthy", detail, required=required)


def _ready_url(config, settings):
    if settings:
        return f"http://127.0.0.1:{settings['local_port']}/ready"
    push = urlsplit(loki_push_url(config.get("loki_url", DEFAULT_LOKI_URL)))
    base_path = push.path[:-len(LOKI_PUSH_PATH)]
    return urlunsplit((push.scheme, push.netloc, base_path + "/ready", "", ""))


def _get(url, limit):
    # Ignore proxy environment variables and reject redirects so checks stay on the configured endpoint.
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with client.open(url, timeout=3) as response:
            return response.status, response.read(limit)
    except urllib.error.HTTPError as error:
        error.close()
        raise


def _loki_ready(config, settings):
    try:
        status, body = _get(_ready_url(config, settings), 128)
    except (OSError, ValueError, http.client.HTTPException):
        return _check("loki", "unhealthy", "Loki readiness endpoint did not respond successfully")
    if status != 200 or body.strip() != b"ready":
        return _check("loki", "unhealthy", "Loki readiness endpoint did not return ready")
    return _check("loki", "healthy", "Loki readiness endpoint returned ready")


def _alloy_delivery(url):
    try:
        content = collector.ALLOY_CONFIG.read_text(encoding="utf-8")
        expected = collector.with_honeypot_block(content, collector.render(url))
    except FileNotFoundError:
        return _check("alloy_config", "unhealthy", "Alloy configuration or Honeypot template is missing")
    except (OSError, UnicodeError):
        return _check("alloy_config", "unknown", "Cannot read the Alloy configuration")
    except ValueError:
        return _check("alloy_config", "unhealthy", "Alloy Honeypot block has invalid markers")
    if content != expected:
        return _check("alloy_config", "unhealthy", "Alloy Honeypot block differs from the configured delivery")
    return _check("alloy_config", "healthy", "Alloy Honeypot block matches the configured delivery")


def _tunnel_config(settings):
    try:
        applied = validate_tunnel(json.loads(tunnel.APPLIED.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return _check("tunnel_config", "unhealthy", "Applied SSH tunnel configuration is missing")
    except (OSError, UnicodeError):
        return _check("tunnel_config", "unknown", "Cannot read the applied SSH tunnel configuration")
    except (ValueError, KeyError, TypeError):
        return _check("tunnel_config", "unhealthy", "Applied SSH tunnel configuration is invalid")
    if applied != settings:
        return _check("tunnel_config", "unhealthy", "Applied SSH tunnel configuration differs from the sensor")
    return _check("tunnel_config", "healthy", "Applied SSH tunnel configuration matches the sensor")


def _local_grafana(config, settings):
    endpoint = urlsplit(_ready_url(config, settings))
    if settings or endpoint.scheme != "http" or endpoint.hostname not in {"127.0.0.1", "localhost", "::1"}:
        return _check("grafana", "skipped", "Grafana health applies to local monitoring", required=False)
    try:
        result = subprocess.run(
            ["systemctl", "show", "grafana-server", "--property=LoadState", "--value"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return _check("grafana", "unknown", "Cannot determine whether Grafana is installed", required=False)
    if result.returncode or result.stdout.strip() != "loaded":
        return _check("grafana", "skipped", "Local Grafana service is unavailable", required=False)
    try:
        status, body = _get("http://127.0.0.1:3000/api/health", 4096)
        health = json.loads(body)
    except (OSError, ValueError, http.client.HTTPException):
        return _check("grafana", "unhealthy", "Local Grafana health endpoint did not respond successfully",
                      required=False)
    if status != 200 or not isinstance(health, dict) or health.get("database") != "ok":
        return _check("grafana", "unhealthy", "Local Grafana database is not healthy", required=False)
    return _check("grafana", "healthy", "Local Grafana health endpoint is healthy", required=False)


def virtual_check(host, mode):
    from . import virtual
    name = virtual.namespace(host)
    try:
        ns = virtual.verified_namespace(host)
        def query(*args):
            return subprocess.run(args, check=True, capture_output=True, text=True, timeout=5).stdout
        link = json.loads(query("ip", "-n", ns, "-j", "-d", "addr", "show", "dev", virtual.DEVICE))[0]
        if (link["linkinfo"]["info_kind"] != mode or "UP" not in link["flags"]
                or host["ip"] not in {a["local"] for a in link["addr_info"]}):
            return _check(name, "unhealthy", "Virtual interface or IPv4 address mismatch")
        rules = json.loads(query("ip", "netns", "exec", ns, "nft", "-j", "list",
                                 "table", "inet", "honeypot"))["nftables"]
        drops = {r["chain"].get("hook") for r in rules if r.get("chain", {}).get("policy") == "drop"}
        if not {"input", "output", "forward"} <= drops:
            return _check(name, "unhealthy", "Missing default-drop policy")
        sockets = query("ip", "netns", "exec", ns, "ss", "-H", "-4", "-lnt")
        bound = {line.split()[3] for line in sockets.splitlines()}
        missing = [s["port"] for s in host["services"] if f"{host['ip']}:{s['port']}" not in bound]
        if missing:
            return _check(name, "unhealthy", f"Missing TCP listeners: {missing}")
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyError, ValueError, IndexError, TypeError):
        return _check(name, "unhealthy", "Cannot verify namespace, interface, firewall or listeners")
    return _check(name, "healthy", f"{host['hostname']} {host['ip']} {mode} interfaces, policies and ports OK")


def inspect(path: Path):
    checks = []
    try:
        config = load(path)
    except FileNotFoundError:
        return [_check("config", "unhealthy", "Sensor configuration is missing")]
    except PermissionError:
        return [_check("config", "unknown", "Cannot read sensor configuration")]
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError):
        return [_check("config", "unhealthy", "Sensor configuration is invalid")]
    checks.append(_check("config", "healthy", "Sensor configuration is valid"))
    if not config["hosts"]:
        checks.append(_check("decoys", "skipped", "No decoys configured. Run sudo honeypot tui", required=False))
    settings = validate_tunnel(config.get("ssh_tunnel", {}))
    checks.append(_service("honeypot"))
    if config.get("network_mode") in ("ipvlan", "macvlan"):
        checks.extend(virtual_check(host, config["network_mode"]) for host in config["hosts"])
    if config.get("network_mode") == "multi":
        from .networks import groups
        for group in groups(config):
            if group["network_mode"] in ("ipvlan", "macvlan"):
                checks.extend(virtual_check(host, group["network_mode"]) for host in group["hosts"])
    checks.append(_service("alloy"))
    if settings:
        checks.append(_service("honeypot-tunnel"))
        checks.append(_tunnel_config(settings))
        url = f"http://127.0.0.1:{settings['local_port']}"
    else:
        url = config.get("loki_url", DEFAULT_LOKI_URL)
    checks.append(_alloy_delivery(url))
    checks.append(_loki_ready(config, settings))
    checks.append(_local_grafana(config, settings))
    return checks


def run(path: Path, *, as_json: bool = False) -> int:
    checks = inspect(path)
    ok = all(check["status"] == "healthy" for check in checks if check["required"])
    if as_json:
        print(json.dumps({"ok": ok, "checks": checks}, indent=2))
    else:
        for check in checks:
            print(f"{check['status'].upper():<9} {check['name']:<16} {check['detail']}")
    return 0 if ok else 1
