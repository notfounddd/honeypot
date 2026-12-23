"""Persistent, explicitly owned Linux virtual links for the TUI."""
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

DIRECTORY = Path("/etc/honeypot")
CONFIG = DIRECTORY / "interfaces.json"
KINDS = ("dummy", "vlan", "ipvlan", "macvlan")


def _ip(*args):
    result = subprocess.run(["ip", *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "ip command failed")
    return result.stdout


def links():
    return json.loads(_ip("-j", "-d", "addr", "show"))


def load():
    if not CONFIG.exists():
        return []
    records = json.loads(CONFIG.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("Invalid virtual interface configuration")
    return records


def _save(records):
    DIRECTORY.mkdir(parents=True, exist_ok=True)
    temp = DIRECTORY / (".interfaces-" + secrets.token_hex(8))
    try:
        with temp.open("x", encoding="utf-8") as stream:
            os.chmod(temp, 0o600)
            json.dump(records, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, CONFIG)
    finally:
        temp.unlink(missing_ok=True)


def _name(name):
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,14}", name) or name.startswith(
        ("hp-", "hpv-", "hpt", "honeypot")
    ):
        raise ValueError("Use a unique interface name of up to 15 characters")


def _alias(record):
    token = record["id"]
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise ValueError("Invalid virtual interface ownership ID")
    return "honeypot-interface:" + token


def _validate(record, current):
    _name(record["name"])
    kind = record["kind"]
    if kind not in KINDS:
        raise ValueError("Unsupported virtual interface type")
    _alias(record)
    if kind != "dummy":
        parent = next((link for link in current if link["ifname"] == record["parent"]), None)
        if not parent or parent.get("link_type") != "ether" or "UP" not in parent.get("flags", []):
            raise ValueError("Select an active Ethernet parent interface")
    if kind == "vlan" and not 1 <= int(record["vlan"]) <= 4094:
        raise ValueError("VLAN ID must be between 1 and 4094")
    if record.get("address"):
        if "/" not in record["address"]:
            raise ValueError("Enter the IPv4 address with a CIDR prefix")
        address = ipaddress.IPv4Interface(record["address"])
        if (address.ip.is_multicast or address.ip.is_unspecified or address.ip.is_loopback
                or address.network.prefixlen == 0
                or (address.network.prefixlen < 31 and address.ip in
                    (address.network.network_address, address.network.broadcast_address))):
            raise ValueError("Choose a usable IPv4 address")


def _ensure(record):
    current = links()
    _validate(record, current)
    name = record["name"]
    existing = next((link for link in current if link["ifname"] == name), None)
    if existing:
        if existing.get("ifalias") != _alias(record) or existing.get("linkinfo", {}).get("info_kind") != record["kind"]:
            raise ValueError(f"{name}: interface exists and is not owned by Honeypot")
        address = record.get("address")
        if address:
            target = ipaddress.IPv4Interface(address)
            if not any(a.get("local") == str(target.ip) and a.get("prefixlen") == target.network.prefixlen
                       for a in existing.get("addr_info", [])):
                raise ValueError(f"{name}: saved address differs from the active interface")
        if "UP" not in existing.get("flags", []):
            _ip("link", "set", "dev", name, "up")
        return False
    address = record.get("address")
    if address:
        ip = str(ipaddress.IPv4Interface(address).ip)
        if any(a.get("local") == ip for link in current for a in link.get("addr_info", [])):
            raise ValueError(f"{ip}: address is already assigned")
    kind = record["kind"]
    if kind == "dummy":
        _ip("link", "add", "name", name, "type", "dummy")
    else:
        args = ["link", "add", "link", record["parent"], "name", name, "type", kind]
        args += ["id", str(record["vlan"])] if kind == "vlan" else [
            "mode", "l2" if kind == "ipvlan" else "bridge"
        ]
        _ip(*args)
    try:
        _ip("link", "set", "dev", name, "alias", _alias(record))
        if address:
            _ip("addr", "add", address, "dev", name)
        _ip("link", "set", "dev", name, "up")
    except BaseException:
        _ip("link", "delete", "dev", name)
        raise
    return True


def up():
    pending = load()
    # Definitions are saved in creation order, so parents precede their children.
    for record in pending:
        _ensure(record)


def create(kind, name, parent="", vlan=0, address=""):
    if os.geteuid() != 0:
        raise PermissionError("Run the TUI with sudo")
    records = load()
    if any(record["name"] == name for record in records):
        raise ValueError("An interface with this name is already saved")
    record = dict(id=secrets.token_hex(16), kind=kind, name=name, parent=parent, vlan=vlan, address=address)
    if any(link["ifname"] == name for link in links()):
        raise ValueError("An interface with this name already exists")
    _ensure(record)
    try:
        _save([*records, record])
    except BaseException:
        _ip("link", "delete", "dev", name)
        raise
    return record


def remove(name, *, in_use=""):
    if os.geteuid() != 0:
        raise PermissionError("Run the TUI with sudo")
    records = load()
    record = next((r for r in records if r["name"] == name), None)
    if not record:
        raise ValueError("Unknown managed interface")
    if name == in_use or any(r["parent"] == name for r in records if r["name"] != name):
        raise ValueError("Interface is in use by a decoy network or another managed interface")
    existing = next((link for link in links() if link["ifname"] == name), None)
    if existing and existing.get("ifalias") != _alias(record):
        raise ValueError("Refusing to delete an interface owned by another process")
    _save([r for r in records if r["name"] != name])
    try:
        if existing:
            _ip("link", "delete", "dev", name)
    except BaseException:
        _save(records)
        raise
