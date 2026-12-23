"""Per-decoy L2 network namespaces. All resources are owned until network-down."""
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess

STATE = Path("/run/honeypot")
MANIFEST = STATE / "virtual.json"
NETNS = Path("/run/netns")
DEVICE = "decoy0"
MODES = {"ipvlan", "macvlan"}


def _run(*args, input=None, check=True):
    result = subprocess.run(args, input=input, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"{args}: {result.stderr.strip()}")
    return result


def _json(*args):
    return json.loads(_run("ip", "-j", *args).stdout)


def namespace(host):
    return "hpv-" + ipaddress.IPv4Address(host["ip"]).packed.hex()


def _manifest():
    if not MANIFEST.exists():
        return {}
    data = json.loads(MANIFEST.read_text())
    if not isinstance(data, dict):
        raise RuntimeError("Invalid virtual network ownership manifest")
    return data


def _save(data):
    STATE.mkdir(mode=0o700, exist_ok=True)
    if not data:
        MANIFEST.unlink(missing_ok=True)
        return
    temp = STATE / (".virtual-" + secrets.token_hex(8))
    try:
        with temp.open("x", encoding="ascii") as f:
            os.chmod(temp, 0o600)
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, MANIFEST)
    finally:
        temp.unlink(missing_ok=True)


def verified_namespace(host):
    name = namespace(host)
    inode = _manifest().get(name)
    if inode is None or not (NETNS / name).exists() or (NETNS / name).stat().st_ino != inode:
        raise RuntimeError(f"Network namespace {name} is missing or ownership changed")
    return name


def inspect_link(interface):
    links = _json("addr", "show", "dev", interface)
    if len(links) != 1 or links[0].get("link_type") != "ether" or "UP" not in links[0]["flags"]:
        raise ValueError(f"{interface}: select an active Ethernet interface")
    addresses = [ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
                 for a in links[0].get("addr_info", []) if a.get("family", "inet") == "inet" and a.get("scope") == "global"]
    if len(addresses) != 1:
        raise ValueError(f"{interface}: exactly one global IPv4 address is required")
    defaults = _json("-4", "route", "show", "default", "dev", interface)
    gateways = {r["gateway"] for r in defaults if "gateway" in r}
    if len(gateways) > 1:
        raise ValueError(f"{interface}: multiple default gateways")
    gateway = next(iter(gateways), "")
    if gateway and ipaddress.IPv4Address(gateway) not in addresses[0].network:
        raise ValueError(f"{interface}: gateway is outside the interface subnet")
    return {"address": str(addresses[0]), "network": str(addresses[0].network), "gateway": gateway}


def validate_link(config):
    if config["network_mode"] not in MODES:
        raise ValueError("Select ipvlan or macvlan")
    info = inspect_link(config["interface"])
    network = ipaddress.IPv4Network(info["network"])
    sensor = ipaddress.IPv4Interface(info["address"]).ip
    assigned = {a["local"] for link in _json("-4", "addr", "show")
                for a in link.get("addr_info", [])}
    for host in config["hosts"]:
        addr = ipaddress.IPv4Address(host["ip"])
        if addr not in network or addr in (network.network_address, network.broadcast_address, sensor) or str(addr) == info["gateway"]:
            raise ValueError(f"{addr}: select a free address in {network}")
        if str(addr) in assigned:
            raise ValueError(f"{addr} is already assigned on this host")
    return info


def _rules(host):
    ports = ", ".join(str(s["port"]) for s in host["services"])
    return f"""table inet honeypot {{
 chain input {{
  type filter hook input priority 0; policy drop;
  iifname "lo" accept
  ct state established,related accept
  ip protocol icmp icmp type echo-request accept
  ip protocol tcp tcp dport {{ {ports} }} ct state new accept
 }}
 chain output {{
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  ct state established,related accept
 }}
 chain forward {{
  type filter hook forward priority 0; policy drop;
 }}
}}
"""


def up(config, *, append=False):
    info = validate_link(config)
    interface = config["interface"]
    if not shutil_which("arping"):
        raise FileNotFoundError("Install iputils-arping for virtual network conflict checks")
    # Check every address before creating any interface. DAD returns 1 for a duplicate.
    for host in config["hosts"]:
        result = _run("arping", "-D", "-I", interface, "-c", "3", "-w", "4", host["ip"], check=False)
        if result.returncode:
            raise RuntimeError(f"ARP duplicate check failed for {host['ip']}: {result.stderr.strip() or result.stdout.strip()}")
    records = _manifest()
    if records and not append:
        raise RuntimeError("Virtual network resources already exist; run network-down first")
    try:
        for host in config["hosts"]:
            name = namespace(host)
            _run("ip", "netns", "add", name)
            records[name] = (NETNS / name).stat().st_ino
            _save(records)
            kind = config["network_mode"]
            mode = "l2" if kind == "ipvlan" else "bridge"
            _run("ip", "link", "add", "link", interface, "name", DEVICE,
                 "netns", name, "type", kind, "mode", mode)
            _run("ip", "netns", "exec", name, "nft", "-f", "-", input=_rules(host))
            _run("ip", "-n", name, "link", "set", "lo", "up")
            prefix = ipaddress.IPv4Interface(info["address"]).network.prefixlen
            _run("ip", "-n", name, "addr", "add", f"{host['ip']}/{prefix}", "dev", DEVICE)
            _run("ip", "-n", name, "link", "set", DEVICE, "up")
            # Refresh LAN neighbor caches when an address moves to a different MAC.
            _run("ip", "netns", "exec", name, "arping", "-U", "-I", DEVICE,
                 "-c", "1", "-w", "2", host["ip"])
            if info["gateway"]:
                _run("ip", "-n", name, "route", "add", "default", "via", info["gateway"], "dev", DEVICE)
    except BaseException:
        down()
        raise


def down():
    records = _manifest()
    for name, inode in list(records.items()):
        if not name.startswith("hpv-") or len(name) != 12 or any(c not in "0123456789abcdef" for c in name[4:]):
            raise RuntimeError("Invalid namespace ownership entry")
        path = NETNS / name
        if path.exists():
            if path.stat().st_ino != inode:
                raise RuntimeError(f"Refusing to delete namespace {name} with changed ownership")
            _run("ip", "netns", "delete", name)
        del records[name]
        _save(records)


def shutil_which(command):
    import shutil
    return shutil.which(command)
