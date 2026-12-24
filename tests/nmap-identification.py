"""Loopback-only acceptance / Проверка на loopback: python tests/nmap-identification.py."""
import asyncio
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from honeypot.services import serve


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def main():
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
    cases = [
        ("linux", "ssh", "OpenSSH_9.6p1 Ubuntu", "OpenSSH", "9.6p1"),
        ("windows", "ssh", "9.8", "OpenSSH", "9.8"),
        ("windows", "http", "10.0", "Microsoft IIS", "10.0"),
        ("linux", "http", "1.26.3", "nginx", "1.26.3"),
    ]
    servers, expected = [], {}
    try:
        for persona, proto, version, product, detected_version in cases:
            host = {"ip": "127.0.0.1", "os": persona, "hostname": "decoy-test"}
            service = {"protocol": proto, "port": port(), "version": version,
                       "username": "sample", "password": "not-used"}
            servers.append(await serve(host, service, lambda event: None))
            expected[str(service["port"])] = (proto, product, detected_version)
        # No discovery, OS scan or scripts requested. Never accept an external target.
        cmd = [os.environ.get("NMAP", "nmap"), "--unprivileged", "-n", "-Pn", "-sT",
               "-sV", "--version-light", "-p", ",".join(expected), "-oX", "-", "127.0.0.1"]
        result = await asyncio.to_thread(subprocess.run, cmd, capture_output=True, check=True, timeout=120)
        actual = {p.get("portid"): p.find("service").attrib for p in ET.fromstring(result.stdout).findall(".//port")}
        assert actual.keys() == expected.keys(), actual
        for number, (proto, product, version) in expected.items():
            value = actual[number]
            assert value["method"] == "probed" and value["name"] == proto, value
            assert product in value.get("product", "") and version in value.get("version", ""), value
            print(number, proto, value["product"], value["version"])
    finally:
        for server in servers:
            server.close()
        await asyncio.gather(*(s.wait_closed() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
