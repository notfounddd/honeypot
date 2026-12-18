"""Install a sensor-generated route on an existing, dedicated dnsmasq DHCP server."""
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TARGET = Path("/etc/dnsmasq.d/honeypot.conf")
HEADER = "# Managed by Honeypot DHCP\n"


def render(line, mac):
    if not re.fullmatch(r"(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}", mac, re.ASCII):
        raise ValueError("Expected client MAC address")
    option, *pairs = line.strip().split(",")
    if (option != "dhcp-option=option:classless-static-route" or len(pairs) % 2
            or not 4 <= len(pairs) <= 56 or pairs[-2] != "0.0.0.0/0"):
        raise ValueError("Invalid DHCP export")
    for dest, hop in zip(pairs[::2], pairs[1::2]):
        if dest != "0.0.0.0/0" and ipaddress.IPv4Network(dest).prefixlen != 32:
            raise ValueError("Expected /32")
        ipaddress.IPv4Address(hop)
    if pairs.count("0.0.0.0/0") != 1:
        raise ValueError("Multiple defaults")
    return (HEADER + f"dhcp-mac=set:hpclient,{mac}\n"
            + "dhcp-option=tag:hpclient,option:classless-static-route," + ",".join(pairs) + "\n")


def replace(data):
    if data is None:
        TARGET.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(dir=TARGET.parent, prefix=".hp-", delete=False) as f:
        f.write(data)
    os.chmod(f.name, 0o644)
    os.replace(f.name, TARGET)


def main(arg):
    new = None if arg == "--remove" else render(sys.stdin.read(2048), arg).encode()
    subprocess.run(["systemctl", "is-active", "--quiet", "dnsmasq"], check=True)
    old = TARGET.read_bytes() if TARGET.exists() else None
    if old and not old.startswith(HEADER.encode()):
        raise ValueError("Unmanaged configuration exists")
    if new == old:
        return
    replace(new)
    try:
        if new:
            subprocess.run(["dnsmasq", "--test", "--conf-file=" + str(TARGET)], check=True)
        subprocess.run(["dnsmasq", "--test"], check=True)
        subprocess.run(["systemctl", "restart", "dnsmasq"], check=True)
    except BaseException:
        replace(old)
        subprocess.run(["systemctl", "restart", "dnsmasq"], check=True)
        raise


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: sudo python3 dhcp_apply.py CLIENT_MAC < routes.conf | --remove")
    main(sys.argv[1])
