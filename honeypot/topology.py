import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path

from .config import pool_addresses

NAMESPACE = "honeypot"
HOST_LINK = "honeypot-host"
DECOY_LINK = "honeypot-decoy"
STATE = Path("/run/honeypot")
MARKER = STATE / "namespace"
NETNS = Path("/run/netns") / NAMESPACE
LAN_MARKER = STATE / "lan"


def _lan_token():
    if not LAN_MARKER.exists():
        return ""
    token = LAN_MARKER.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{16}", token):
        raise RuntimeError("Invalid Honeypot LAN ownership marker")
    return token


def _lan_alias(token):
    return f"honeypot-lan:{token}"


def ip(*args, capture=False, check=True):
    return subprocess.run(
        ["ip", *args], check=check, text=True, capture_output=capture
    )


def validate_lan(config, *, releasing=()):
    parent = config["interface"]
    interfaces = json.loads(ip("-j", "-d", "-4", "addr", "show", capture=True).stdout)
    ingress = next((link for link in interfaces if link["ifname"] == parent), None)
    if ingress is None or ingress.get("link_type") != "ether" or "UP" not in ingress["flags"]:
        raise ValueError(f"{parent}: select an active Ethernet or Wi-Fi interface")
    prefixes = [
        ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}").network
        for info in ingress.get("addr_info", []) if info["scope"] == "global"
    ]
    if not prefixes:
        raise ValueError(f"{parent}: an IPv4 address and subnet are required")
    for scope in ("all", parent):
        if int((Path("/proc/sys/net/ipv4/conf") / scope / "arp_ignore").read_text()) != 0:
            raise ValueError(f"{scope}: LAN honeypots require arp_ignore=0 for replies on {parent}")
    token = _lan_token()
    owned = set()
    if token:
        owned = {
            link["ifindex"] for link in json.loads(ip("-j", "-d", "link", "show", capture=True).stdout)
            if link.get("ifalias") == _lan_alias(token)
            and link.get("linkinfo", {}).get("info_kind") == "dummy"
        }
    assigned = {
        info["local"]: link for link in interfaces for info in link.get("addr_info", [])
    }
    gateways = {
        route.get("gateway") for route in json.loads(ip("-j", "-4", "route", "show", "default", capture=True).stdout)
    }
    for host in config["hosts"]:
        address = ipaddress.IPv4Address(host["ip"])
        if str(address) in gateways:
            raise ValueError(f"{address} is a default gateway")
        if not any(address in prefix and (prefix.prefixlen == 31 or
                   address not in (prefix.network_address, prefix.broadcast_address)) for prefix in prefixes):
            raise ValueError(f"{address}: choose a usable IPv4 address in a subnet of {parent}")
        owner = assigned.get(str(address))
        if owner:
            if owner["ifindex"] in owned or (owner["ifname"], str(address)) in releasing:
                continue
            raise ValueError(f"{address} is already assigned to {owner['ifname']}")
        route = json.loads(ip("-j", "-4", "route", "get", str(address), capture=True).stdout)[0]
        if route.get("dev") != parent or route.get("gateway"):
            raise ValueError(f"{address}: Linux routes this address via {route.get('dev', 'another path')}. "
                             f"Choose the LAN interface that owns the route or another address.")


def _nft(*args, rules=None, check=True):
    result = subprocess.run(
        ["nft", *args], input=rules, text=True, capture_output=True,
        env={**os.environ, "LC_ALL": "C"},
    )
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result


def _lan_rules(config, table):
    addresses = ", ".join(host["ip"] for host in config["hosts"])
    services = ", ".join(
        f"{host['ip']} . {service['port']}" for host in config["hosts"] for service in host["services"]
    )
    return (
        f"create table ip {table}\n"
        f"add set ip {table} decoys {{ type ipv4_addr; elements = {{ {addresses} }}; }}\n"
        f"add set ip {table} services {{ type ipv4_addr . inet_service; elements = {{ {services} }}; }}\n"
        f"add chain ip {table} ingress {{ type filter hook input priority -10; policy accept; }}\n"
        f"add rule ip {table} ingress ip daddr @decoys ip protocol icmp accept\n"
        # Loopback packets can carry the sending socket rather than the receiving listener.
        f'add rule ip {table} ingress iifname "lo" ip daddr @decoys ct state established accept\n'
        f'add rule ip {table} ingress iifname "lo" ip daddr . tcp dport @services accept\n'
        # A TCP handshake's final ACK can refer to a request socket without wildcard metadata.
        f"add rule ip {table} ingress ip daddr . tcp dport @services "
        "tcp flags & (syn | ack) == syn socket wildcard 0 accept\n"
        f"add rule ip {table} ingress ip daddr . tcp dport @services "
        "tcp flags & (syn | ack) != syn ct state established accept\n"
        f"add rule ip {table} ingress ip daddr @decoys drop\n"
    )


def lan_up(config):
    if not shutil.which("nft"):
        raise FileNotFoundError("Install the nftables package before enabling Honeypot LAN mode")
    validate_lan(config)
    token = secrets.token_hex(8)
    STATE.mkdir(mode=0o700, exist_ok=True)
    with LAN_MARKER.open("x", encoding="ascii") as marker:
        marker.write(token + "\n")
    try:
        _nft("-f", "-", rules=_lan_rules(config, f"hp_lan_{token}"))
        for index, host in enumerate(config["hosts"]):
            address = ipaddress.IPv4Address(host["ip"])
            temporary = f"hpt{token[:10]}{index:02x}"
            name = f"hp-{address.packed.hex()}"
            ip("link", "add", "name", temporary, "type", "dummy")
            ip("link", "set", "dev", temporary, "alias", _lan_alias(token))
            ip("link", "set", "dev", temporary, "name", name)
            ip("addr", "add", f"{address}/32", "dev", name)
            ip("link", "set", name, "up")
    except BaseException:
        lan_down()
        raise


def lan_down():
    token = _lan_token()
    if not token:
        return
    staging_name = re.compile(rf"hpt{token[:10]}[a-f0-9]{{2}}")
    for link in json.loads(ip("-j", "-d", "link", "show", capture=True).stdout):
        if (link.get("linkinfo", {}).get("info_kind") == "dummy"
                and (link.get("ifalias") == _lan_alias(token) or staging_name.fullmatch(link["ifname"]))):
            ip("link", "delete", link["ifname"])
    table = f"hp_lan_{token}"
    result = _nft("delete", "table", "ip", table, check=False)
    if result.returncode and "No such file or directory" not in result.stderr:
        raise RuntimeError(result.stderr.strip())
    LAN_MARKER.unlink()


def network_up(config):
    network_down()
    if config["network_mode"] == "lan":
        lan_up(config)
    elif config["network_mode"] == "isolated":
        namespace_up(config)


def network_down():
    lan_down()
    namespace_down()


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
