import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PATH = Path("/etc/honeypot/config.json")
DEFAULT_LOKI_URL = "http://127.0.0.1:3100"
LOKI_PUSH_PATH = "/loki/api/v1/push"
PORTS = {"ssh": 22, "ftp": 21, "http": 80, "telnet": 23, "smtp": 25, "redis": 6379}
AUTH_REQUIRED = {"ssh", "ftp", "telnet"}
AUTH_OPTIONAL = {"http", "redis"}
PERSONAS = {
    "linux": {"ssh": "OpenSSH_9.6p1", "ftp": "vsFTPd 3.0.5",
              "http": "nginx/1.26.3", "telnet": "Ubuntu 24.04 LTS",
              "smtp": "Postfix", "redis": "7.4.0"},
    "windows": {"ssh": "OpenSSH_for_Windows_9.5", "ftp": "Microsoft FTP Service",
                "http": "Microsoft-IIS/10.0", "telnet": "Microsoft Telnet Service",
                "smtp": "Microsoft ESMTP MAIL Service", "redis": "7.4.0"},
}
PRIVATE = tuple(ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z")
HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
SSH_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")


def pool_addresses(cidr):
    pool = ipaddress.IPv4Network(cidr)
    if not 24 <= pool.prefixlen <= 30 or not any(pool.subnet_of(net) for net in PRIVATE):
        raise ValueError("pool must be an RFC1918 IPv4 subnet with prefix /24–/30")
    iterator = pool.hosts()
    gateway = next(iterator)
    return pool, gateway, iterator


def text(value, field, maximum=128, *, ascii_only=False):
    if not isinstance(value, str) or len(value) > maximum or any(not c.isprintable() for c in value):
        raise ValueError(f"{field}: expected at most {maximum} printable characters")
    if ascii_only and not value.isascii():
        raise ValueError(f"{field}: expected ASCII")
    return value


def loki_push_url(value):
    url = text(value, "Loki URL", 256, ascii_only=True).rstrip("/")
    if any(c.isspace() or c in "\\?#" for c in url):
        raise ValueError("Loki URL must not contain whitespace, backslashes, a query or a fragment")
    parsed = urlsplit(url)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.port == 0 or parsed.netloc.endswith(":")):
        raise ValueError("Loki URL must be an HTTP(S) URL with a host and without credentials")
    return url if parsed.path.endswith(LOKI_PUSH_PATH) else url + LOKI_PUSH_PATH


def _ssh_host(value, field):
    value = text(value, field, 253, ascii_only=True)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not all(HOSTNAME.fullmatch(label) for label in value.rstrip(".").split(".")) or value.endswith(".."):
            raise ValueError(f"{field}: use an IP address or DNS hostname") from None
        return value


def validate_tunnel(tunnel):
    if not isinstance(tunnel, dict) or type(tunnel.get("enabled", False)) is not bool:
        raise ValueError("ssh_tunnel.enabled must be true or false")
    if not tunnel.get("enabled", False):
        return None
    settings = {
        "enabled": True,
        "host": _ssh_host(tunnel.get("host", ""), "SSH host"),
        "user": text(tunnel.get("user", ""), "SSH user", 64, ascii_only=True),
        "port": tunnel.get("port", 22),
        "local_port": tunnel.get("local_port", 13100),
        "remote_host": _ssh_host(tunnel.get("remote_host", "127.0.0.1"), "Remote Loki host"),
        "remote_port": tunnel.get("remote_port", 3100),
    }
    if not SSH_USER.fullmatch(settings["user"]):
        raise ValueError("SSH user must start with a letter or underscore")
    for field in ("port", "local_port", "remote_port"):
        port = settings[field]
        minimum = 1024 if field == "local_port" else 1
        if type(port) is not int or not minimum <= port <= 65535:
            raise ValueError(f"{field}: use a port between {minimum} and 65535")
    return settings


def validate(config):
    if "sensor_id" in config and (not isinstance(config["sensor_id"], str)
                                  or not HOSTNAME.fullmatch(config["sensor_id"])):
        raise ValueError("sensor_id must be a unique name: 1–63 ASCII letters, digits or interior hyphens")
    loki_push_url(config.get("loki_url", DEFAULT_LOKI_URL))
    validate_tunnel(config.get("ssh_tunnel", {}))
    if config.get("language", "en") not in ("en", "ru"):
        raise ValueError("language must be en or ru")
    mode = config.get("network_mode")
    if mode == "multi":
        from .networks import validate_multi
        return validate_multi(config, validate)
    if mode not in {"isolated", "existing", "managed", "lan", "routed", "ipvlan", "macvlan"}:
        raise ValueError("network_mode must be ipvlan, macvlan, lan, routed, isolated, existing or managed")
    if not isinstance(config.get("resolve_hostname", True), bool):
        raise ValueError("resolve_hostname must be true or false")
    if mode == "routed" and config.get("route_scope", "hosts") not in ("hosts", "subnet"):
        raise ValueError("Invalid route scope")
    if mode in ("isolated", "routed"):
        pool, gateway, _ = pool_addresses(config["pool"])
    if mode != "isolated" and not IFACE.fullmatch(config.get("interface", "")):
        raise ValueError("invalid ingress interface name")
    prefix = config.get("prefix_length", 32)
    if type(prefix) is not int or not 1 <= prefix <= 32:
        raise ValueError("prefix_length must be an integer from 1 to 32")
    hosts = config["hosts"]
    if not isinstance(hosts, list) or len(hosts) > 64:
        raise ValueError("configure up to 64 honeypot hosts")
    names, ips = set(), set()
    for host in hosts:
        ip = ipaddress.IPv4Address(host["ip"])
        if ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
            raise ValueError(f"unsupported decoy IPv4 address: {ip}")
        if mode in ("isolated", "routed") and (ip not in pool or ip in (pool.network_address, pool.broadcast_address, gateway)):
            raise ValueError(f"{ip} is outside the usable decoy addresses in {pool}")
        name = host["hostname"]
        if not isinstance(name, str) or not HOSTNAME.fullmatch(name) or name.lower() in names or ip in ips:
            raise ValueError(f"duplicate IPv4 address/hostname or invalid hostname: {ip} {name}")
        names.add(name.lower())
        ips.add(ip)
        if host["os"] not in PERSONAS:
            raise ValueError(f"{name}: OS persona must be linux or windows")
        ports = set()
        services = host["services"]
        if not isinstance(services, list) or not 1 <= len(services) <= 16:
            raise ValueError(f"{name}: configure between 1 and 16 services")
        for service in services:
            protocol = service["protocol"]
            port = service["port"]
            if protocol not in PORTS or type(port) is not int or not 1 <= port <= 65535 or port in ports:
                raise ValueError(f"{name}: unsupported protocol, invalid port or duplicate port")
            ports.add(port)
            version = text(service["version"], "version", ascii_only=True)
            if not version or (protocol == "ssh" and version.startswith("SSH-")):
                raise ValueError("set a version; omit the SSH-2.0- prefix for SSH")
            username = text(service.get("username", ""), "username", 64)
            password = text(service.get("password", ""), "password", 256)
            if bool(username) != bool(password) or (protocol in AUTH_REQUIRED and not username):
                raise ValueError(f"{name}/{protocol}: configure both login and password")
            if username and protocol not in AUTH_REQUIRED | AUTH_OPTIONAL:
                raise ValueError(f"{name}/{protocol}: authentication is unavailable")
    return config


def load(path):
    return validate(json.loads(path.read_text(encoding="utf-8")))


def save(path, config):
    validate(config)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".config-", dir=path.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            if os.geteuid() == 0 and path.resolve() == DEFAULT_PATH:
                os.fchown(file.fileno(), 0, path.parent.stat().st_gid)
                os.fchmod(file.fileno(), 0o640)
            json.dump(config, file, indent=2, ensure_ascii=False)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
