import ipaddress
import json
import os
import subprocess
from pathlib import Path

from .config import pool_addresses

NAMESPACE = "honeypot-lab"
HOST_LINK = "hplab-host"
DECOY_LINK = "hplab-decoy"
STATE = Path("/run/honeypot-lab")
MARKER = STATE / "namespace"
NETNS = Path("/run/netns") / NAMESPACE


def ip(*args, capture=False, check=True):
    return subprocess.run(
        ["ip", *args], check=check, text=True, capture_output=capture
    )


def namespace_down():
    if not MARKER.exists():
        return
    try:
        inode = NETNS.stat().st_ino
    except FileNotFoundError:
        MARKER.unlink()
        return
    if str(inode) != MARKER.read_text().strip():
        raise RuntimeError("honeypot namespace ownership marker does not match")
    ip("netns", "delete", NAMESPACE)
    MARKER.unlink()


def namespace_up(config):
    if config["network_mode"] != "isolated":
        return
    namespace_down()
    pool, gateway, _ = pool_addresses(config["pool"])
    routes = json.loads(ip("-j", "-4", "route", "show", "table", "main", capture=True).stdout)
    for route in routes:
        destination = route.get("dst", "default")
        if destination != "default" and ipaddress.IPv4Network(destination, strict=False).overlaps(pool):
            raise ValueError(f"{pool} overlaps existing Linux route {destination}")
    STATE.mkdir(mode=0o700, exist_ok=True)
    ip("netns", "add", NAMESPACE)
    try:
        MARKER.write_text(str(NETNS.stat().st_ino))
        ip("link", "add", HOST_LINK, "type", "veth", "peer", "name", DECOY_LINK, "netns", NAMESPACE)
        ip("addr", "add", f"{gateway}/{pool.prefixlen}", "dev", HOST_LINK)
        ip("link", "set", HOST_LINK, "up")
        ip("-n", NAMESPACE, "link", "set", "lo", "up")
        ip("-n", NAMESPACE, "link", "set", DECOY_LINK, "up")
        for host in config["hosts"]:
            ip("-n", NAMESPACE, "addr", "add", f"{host['ip']}/{pool.prefixlen}", "dev", DECOY_LINK)
    except BaseException:
        namespace_down()
        raise


def enter_namespace(argv):
    if not MARKER.exists() or MARKER.read_text().strip() != str(NETNS.stat().st_ino):
        raise RuntimeError("isolated namespace is unavailable; start with systemd or run network-up first")
    os.execvp("ip", ["ip", "netns", "exec", NAMESPACE, *argv])
