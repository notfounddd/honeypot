"""Network groups and migration from the single-network configuration."""
import ipaddress
import re
import secrets

MODES = {"ipvlan", "macvlan", "lan", "routed"}
NETWORK_KEYS = {"network_mode", "interface", "pool", "route_scope", "prefix_length"}


def new_id():
    return secrets.token_hex(8)


def groups(config):
    """Return ordinary single-network configurations, including empty groups."""
    if config["network_mode"] != "multi":
        return [config]
    return [{**{k: v for k, v in config.items() if k not in NETWORK_KEYS | {"networks", "hosts"}},
             **{k: v for k, v in network.items() if k in NETWORK_KEYS},
             "network_id": network["id"], "network_name": network["name"],
             "hosts": [h for h in config["hosts"] if h["network_id"] == network["id"]]}
            for network in config["networks"]]


def migrate(config):
    if config["network_mode"] == "multi":
        return config
    if config["network_mode"] not in MODES and config["hosts"]:
        raise ValueError("This legacy network mode cannot be migrated automatically. Keep the existing configuration or reconfigure its decoys first.")
    base = {k: v for k, v in config.items() if k not in NETWORK_KEYS | {"hosts"}}
    if config["network_mode"] not in MODES:
        return {**base, "network_mode": "multi", "networks": [], "hosts": []}
    keys = NETWORK_KEYS if config["network_mode"] == "routed" else NETWORK_KEYS - {"pool", "route_scope"}
    network = {"id": new_id(), "name": "LAN", **{k: config[k] for k in keys if k in config}}
    return {**base, "network_mode": "multi", "networks": [network],
            "hosts": [{**h, "network_id": network["id"]} for h in config["hosts"]]}


def validate_multi(config, validate_single):
    networks, hosts = config["networks"], config["hosts"]
    if not isinstance(networks, list) or not isinstance(hosts, list) or len(hosts) > 64:
        raise ValueError("Configure up to 64 decoys and a list of networks")
    ids, names = set(), set()
    pools = []
    for network in networks:
        ident, name = network["id"], network["name"]
        if not isinstance(ident, str) or not re.fullmatch(r"[0-9a-f]{16}", ident) or ident in ids:
            raise ValueError("Invalid or duplicate network ID")
        if not isinstance(name, str) or not name.strip() or len(name) > 64 or not name.isprintable() or name.lower() in names:
            raise ValueError("Invalid or duplicate network name")
        if network["network_mode"] not in MODES:
            raise ValueError("Unsupported network mode in a network group")
        ids.add(ident)
        names.add(name.lower())
        if network["network_mode"] == "routed":
            pool = ipaddress.IPv4Network(network["pool"])
            if any(pool.overlaps(other) for other in pools):
                raise ValueError("Routed network pools overlap")
            pools.append(pool)
    if any(h.get("network_id") not in ids for h in hosts):
        raise ValueError("Every decoy must belong to a configured network")
    ips, hostnames = set(), set()
    for group in groups(config):
        validate_single(group)
        for host in group["hosts"]:
            ip, name = host["ip"], host["hostname"].lower()
            if ip in ips or name in hostnames:
                raise ValueError("Decoy addresses and hostnames must be unique across networks")
            ips.add(ip)
            hostnames.add(name)
    return config


def validate_parents(config):
    """Check selected parent subnets before replacing the running configuration."""
    from .virtual import inspect_link
    for group in groups(config):
        if not group["hosts"]:
            continue
        info = inspect_link(group["interface"])
        parent = ipaddress.IPv4Interface(info["address"])
        gateway = info.get("gateway")
        if group["network_mode"] == "routed":
            if parent.network.overlaps(ipaddress.IPv4Network(group["pool"])):
                raise ValueError(f"{group['network_name']}: routed pool overlaps the parent subnet")
        else:
            for host in group["hosts"]:
                address = ipaddress.IPv4Address(host["ip"])
                if (address not in parent.network or address == parent.ip or str(address) == gateway
                        or (parent.network.prefixlen < 31 and address in
                            (parent.network.network_address, parent.network.broadcast_address))):
                    raise ValueError(f"{group['network_name']}: {address} is outside the usable parent subnet")
