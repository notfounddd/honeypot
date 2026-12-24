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
    interfaces = json.loads(ip("-j", "-d", "addr", "show", capture=True).stdout)
    ingress = next((link for link in interfaces if link["ifname"] == parent), None)
    if ingress is None or ingress.get("link_type") != "ether" or "UP" not in ingress["flags"]:
        raise ValueError(f"{parent}: select an active Ethernet or Wi-Fi interface")
    prefixes = [
        ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}").network
        for info in ingress.get("addr_info", []) if info.get("family") == "inet" and info["scope"] == "global"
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
        + (f"add chain ip {table} transit {{ type filter hook forward priority -10; policy accept; }}\n"
           f"add rule ip {table} transit ip daddr {ipaddress.IPv4Network(config['pool'])} drop\n"
           if config.get("network_mode") == "routed" and config.get("route_scope") == "subnet" else "")
    )


def lan_up(config):
    lan_up_groups([config])


def lan_up_groups(configs):
    if not shutil.which("nft"):
        raise FileNotFoundError("Install the nftables package before enabling Honeypot LAN mode")
    for config in configs:
        if config["network_mode"] == "routed":
            routed_link(config)
        else:
            validate_lan(config)
    hosts = [host for config in configs for host in config["hosts"]]
    token = secrets.token_hex(8)
    STATE.mkdir(mode=0o700, exist_ok=True)
    with LAN_MARKER.open("x", encoding="ascii") as marker:
        marker.write(token + "\n")
    try:
        table = f"hp_lan_{token}"
        rules = _lan_rules({"network_mode": "lan", "hosts": hosts}, table)
        pools = [c["pool"] for c in configs if c["network_mode"] == "routed" and c.get("route_scope") == "subnet"]
        if pools:
            rules += f"add chain ip {table} transit {{ type filter hook forward priority -10; policy accept; }}\n"
            for pool in pools:
                rules += f"add rule ip {table} transit ip daddr {ipaddress.IPv4Network(pool)} drop\n"
        _nft("-f", "-", rules=rules)
        for index, host in enumerate(hosts):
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
    if not config["hosts"]:
        return
    if config["network_mode"] == "multi":
        from . import networks, virtual
        groups = [g for g in networks.groups(config) if g["hosts"]]
        try:
            for group in groups:
                if group["network_mode"] in virtual.MODES:
                    virtual.up(group, append=True)
            lan_groups = [g for g in groups if g["network_mode"] in ("lan", "routed")]
            if lan_groups:
                lan_up_groups(lan_groups)
        except BaseException:
            network_down()
            raise
        return
    if config["network_mode"] in ("ipvlan", "macvlan"):
        from . import virtual
        virtual.up(config)
    elif config["network_mode"] in ("lan", "routed"):
        lan_up(config)
    elif config["network_mode"] == "isolated":
        namespace_up(config)


def network_down():
    from . import virtual
    virtual.down()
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


def routed_link(config, *, replacing_isolated=False):
    if not config["hosts"]:
        raise ValueError("No decoys configured. Run sudo honeypot tui first.")
    if config["network_mode"] != "routed":
        raise ValueError("Select Routed Network first")
    dev = config["interface"]
    pool, _, _ = pool_addresses(config["pool"])
    links = json.loads(ip("-j", "-4", "addr", "show", capture=True).stdout)
    addresses = []
    releasing = (replacing_isolated and MARKER.exists() and NETNS.exists()
                 and MARKER.read_text().strip() == str(NETNS.stat().st_ino))
    for link in links:
        if releasing and link["ifname"] == HOST_LINK:
            continue
        for info in link.get("addr_info", []):
            address = ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}")
            if link["ifname"] == dev and "UP" in link["flags"] and info["scope"] == "global":
                addresses.append(address)
            if address.network.overlaps(pool):
                # Allow the running service's dummy addresses during export.
                if (address.ip.exploded in {h["ip"] for h in config["hosts"]}
                        and link["ifname"] == "hp-" + address.ip.packed.hex()
                        and address.network.prefixlen == 32 and _lan_token()):
                    continue
                raise ValueError(f"{pool} overlaps {address}")
    if len(addresses) != 1:
        raise ValueError(f"{dev}: select an active interface with one global IPv4 address")
    routes = json.loads(ip("-j", "-4", "route", "show", "table", "main", capture=True).stdout)
    for route in routes:
        if releasing and route.get("dev") == HOST_LINK:
            continue
        dst = route.get("dst", "default")
        if config.get("route_scope") == "hosts" and route.get("gateway") and "/" in dst:
            # An existing remote subnet may already be reachable through a router.
            if ipaddress.IPv4Network(dst).prefixlen < 32:
                continue
        if dst != "default" and ipaddress.IPv4Network(dst).overlaps(pool):
            raise ValueError(f"{pool} overlaps route {dst}")
    return addresses[0], routes


def dhcp_config(config):
    sensor, routes = routed_link(config)
    gateways = {r["gateway"] for r in routes if r.get("dst", "default") == "default"
                and r.get("dev") == config["interface"] and r.get("gateway")}
    if len(gateways) != 1:
        raise ValueError("Expected one default gateway on the client interface")
    gateway = ipaddress.IPv4Address(gateways.pop())
    if gateway not in sensor.network or gateway == sensor.ip:
        raise ValueError("Expected an on-link gateway distinct from the sensor")
    # RFC 3442 clients ignore option 3 when they receive option 121.
    if len(config["hosts"]) > 27:
        raise ValueError("Option 121 supports up to 27 host routes in one 255-byte option")
    entries = ",".join(f"{host['ip']}/32,{sensor.ip}" for host in config["hosts"])
    return f"dhcp-option=option:classless-static-route,{entries},0.0.0.0/0,{gateway}"


def dummy_route_guide(config):
    """Suggest host routes for a LAN on a local dummy link."""
    links = json.loads(ip("-j", "-d", "link", "show", "dev", config["interface"], capture=True).stdout)
    if not links or links[0].get("linkinfo", {}).get("info_kind") != "dummy":
        return ""
    ru = config.get("language") == "ru"
    routes = json.loads(ip("-j", "-4", "route", "show", "default", capture=True).stdout)
    candidates = set()
    for route in routes:
        gateway, dev = route.get("gateway"), route.get("dev")
        if not gateway or not dev or dev == config["interface"]:
            continue
        addresses = json.loads(ip("-j", "-4", "addr", "show", "dev", dev, capture=True).stdout)
        for link in addresses:
            for item in link.get("addr_info", []):
                if item.get("scope") != "global":
                    continue
                address = ipaddress.IPv4Interface(f"{item['local']}/{item['prefixlen']}")
                if ipaddress.IPv4Address(gateway) in address.network:
                    candidates.add(address.ip)
    if len(candidates) != 1:
        return ("Не удалось однозначно определить LAN-адрес Ubuntu для маршрута на роутере."
                if ru else "Cannot determine a unique Ubuntu LAN address for the router route.")
    sensor = next(iter(candidates))
    lines = ["На маршрутизаторе MikroTik" if ru else "On the MikroTik router"]
    lines.extend(f"/ip route add dst-address={host['ip']}/32 gateway={sensor}" for host in config["hosts"])
    lines.append("Проверьте обратный путь и firewall." if ru else "Check the return path and firewall.")
    return "\n".join(lines)


def route_guide(config, *, replacing_isolated=False):
    """Render operator instructions only. Never change a router from the sensor."""
    ru = config.get("language") == "ru"
    if config["network_mode"] == "lan" and config["hosts"]:
        return dummy_route_guide(config)
    if config["network_mode"] != "routed":
        raise ValueError("Выберите маршрутизируемую сеть" if ru else "Select a routed network")
    sensor, routes = routed_link(config, replacing_isolated=replacing_isolated)
    gateways = {ipaddress.IPv4Address(r["gateway"]) for r in routes
                if r.get("dst", "default") == "default" and r.get("gateway")
                and r.get("dev") == config["interface"]}
    target = next(iter(gateways)) if len(gateways) == 1 else None
    lines = [
        "На маршрутизаторе по пути от клиентов, напрямую подключённом к сети датчика"
        if ru else "On the router on the client path directly attached to the sensor network",
        f"{sensor.network}  →  Linux {sensor.ip} ({config['interface']})",
    ]
    if target and target in sensor.network and target != sensor.ip:
        lines.append((f"Возможный маршрутизатор {target} — шлюз датчика. Проверьте путь от клиентов."
                      if ru else f"Candidate router {target} is the sensor gateway. Verify the client path."))
    else:
        lines.append("Адрес маршрутизатора однозначно определить нельзя." if ru
                     else "Cannot determine a unique router address.")
    if config.get("route_scope", "hosts") == "subnet":
        destinations = [str(ipaddress.IPv4Network(config["pool"]))]
        lines.append("Только для целиком выделенной ловушкам сети." if ru
                     else "Use only for a subnet dedicated entirely to decoys.")
    else:
        destinations = [f"{h['ip']}/32" for h in config["hosts"]]
        lines.append("Клиенты в самой целевой подсети обращаются напрямую, обходя шлюз." if ru
                     else "Clients on the destination subnet bypass the gateway.")
    lines.append("После запуска ловушек выберите один вариант. Команды не выполнялись." if ru
                 else "After starting the decoys choose one platform. Commands were not executed.")
    lines.append("\nMikroTik RouterOS")
    lines.extend(f"/ip route add dst-address={dest} gateway={sensor.ip}" for dest in destinations)
    lines.append("\nLinux (до перезагрузки)" if ru else "\nLinux (until reboot)")
    lines.extend(f"sudo ip route add {dest} via {sensor.ip}" for dest in destinations)
    return "\n".join(lines)
