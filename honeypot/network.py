"""Linux IPv4 address management and passive packet observation."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import struct
import time
from collections.abc import Callable, Mapping

LOGGER = logging.getLogger(__name__)
Emit = Callable[[dict[str, object]], None]


def parse_ipv4_packet(packet: bytes) -> dict[str, object] | None:
    """Parse an IPv4 packet from an AF_PACKET/SOCK_DGRAM socket."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    header_length = (packet[0] & 0x0F) * 4
    total_length = struct.unpack_from("!H", packet, 2)[0]
    if header_length < 20 or total_length < header_length or len(packet) < header_length:
        return None
    source_ip = socket.inet_ntoa(packet[12:16])
    dest_ip = socket.inet_ntoa(packet[16:20])
    protocol_number = packet[9]
    fragment = struct.unpack_from("!H", packet, 6)[0]
    is_first_fragment = (fragment & 0x1FFF) == 0
    result: dict[str, object] = {
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "protocol": {1: "icmp", 6: "tcp", 17: "udp"}.get(protocol_number, "ip"),
        "ip_protocol_number": protocol_number,
        "packet_bytes": total_length,
    }
    if not is_first_fragment:
        result["fragment"] = True
        return result

    offset = header_length
    if protocol_number == 6 and total_length >= offset + 20 and len(packet) >= offset + 14:
        source_port, dest_port = struct.unpack_from("!HH", packet, offset)
        flags = packet[offset + 13]
        result.update(
            source_port=source_port,
            dest_port=dest_port,
            tcp_flags=flags,
            tcp_syn=bool(flags & 0x02),
            tcp_ack=bool(flags & 0x10),
        )
    elif protocol_number == 17 and total_length >= offset + 8 and len(packet) >= offset + 8:
        source_port, dest_port = struct.unpack_from("!HH", packet, offset)
        result.update(source_port=source_port, dest_port=dest_port)
    elif protocol_number == 1 and total_length >= offset + 2 and len(packet) >= offset + 2:
        result.update(icmp_type=packet[offset], icmp_code=packet[offset + 1])
    return result


def parse_arp_packet(packet: bytes) -> dict[str, object] | None:
    """Parse an Ethernet/IPv4 ARP payload from an AF_PACKET datagram socket."""
    if len(packet) < 28:
        return None
    hardware_type, protocol_type, hardware_size, protocol_size, operation = struct.unpack_from(
        "!HHBBH", packet
    )
    if hardware_type != 1 or protocol_type != 0x0800 or hardware_size != 6 or protocol_size != 4:
        return None
    source_ip = socket.inet_ntoa(packet[14:18])
    dest_ip = socket.inet_ntoa(packet[24:28])
    return {
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "protocol": "arp",
        "arp_operation": "request" if operation == 1 else "reply" if operation == 2 else str(operation),
        "source_mac": ":".join(f"{byte:02x}" for byte in packet[8:14]),
        "arp_target_mac": ":".join(f"{byte:02x}" for byte in packet[18:24]),
    }


class NetworkMonitor:
    """Manage configured local aliases and report unsolicited packet attempts."""

    def __init__(self, config: Mapping[str, object], emit: Emit) -> None:
        self.interface = str(config.get("interface", "")).strip()
        self.network_mode = str(config.get("network_mode", "existing"))
        self.prefix_length = int(config.get("prefix_length", 32))
        self.emit = emit
        self.addresses = {
            str(ipaddress.IPv4Address(str(host["ip"])))
            for host in config.get("hosts", [])
            if isinstance(host, Mapping) and "ip" in host
        }
        self._added: list[str] = []
        self._sockets: list[socket.socket] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        self._last_event: dict[tuple[object, ...], float] = {}

    async def start(self) -> None:
        if not self.interface:
            raise ValueError("An ingress network interface is required")
        if self.network_mode not in {"existing", "managed", "lan"}:
            raise ValueError("network_mode must be 'existing', 'managed' or 'lan'")
        if not 1 <= self.prefix_length <= 32:
            raise ValueError("prefix_length must be between 1 and 32")
        if not self.addresses:
            raise ValueError("At least one valid honeypot IPv4 address is required")
        if not hasattr(socket, "AF_PACKET"):
            raise RuntimeError("Passive packet monitoring requires Linux AF_PACKET")

        if self.network_mode == "managed":
            try:
                for address in sorted(self.addresses):
                    await self._ip_command(
                        "addr", "add", f"{address}/{self.prefix_length}", "dev", self.interface
                    )
                    self._added.append(address)
            except Exception:
                await self._remove_added()
                raise
        else:
            assigned = await self._assigned_addresses()
            missing = self.addresses - assigned
            if missing:
                raise ValueError(
                    f"Configured honeypot IPs are not assigned to this VM: {', '.join(sorted(missing))}"
                )

        self._loop = asyncio.get_running_loop()
        interfaces = [self.interface, "lo"] if self.network_mode == "lan" else [self.interface]
        try:
            for interface in interfaces:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
                self._sockets.append(sock)
                sock.bind((interface, 0x0003))
                sock.setblocking(False)
                self._loop.add_reader(sock.fileno(), self._read_packet, sock)
        except Exception:
            await self.close()
            raise

    async def close(self) -> None:
        for sock in self._sockets:
            if self._loop is not None:
                self._loop.remove_reader(sock.fileno())
            sock.close()
        self._sockets.clear()
        await self._remove_added()

    async def _assigned_addresses(self) -> set[str]:
        device = () if self.network_mode == "lan" else ("dev", self.interface)
        output = await self._ip_command("-o", "-4", "addr", "show", *device, check=False)
        assigned: set[str] = set()
        for token in output.split():
            try:
                assigned.add(str(ipaddress.ip_interface(token).ip))
            except ValueError:
                continue
        return assigned

    async def _ip_command(self, *args: str, check: bool = True) -> str:
        process = await asyncio.create_subprocess_exec(
            "ip", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        if check and process.returncode:
            raise RuntimeError(f"ip {' '.join(args)} failed: {stderr.decode(errors='replace').strip()}")
        return stdout.decode(errors="replace")

    async def _remove_added(self) -> None:
        while self._added:
            address = self._added.pop()
            try:
                await self._ip_command(
                    "addr", "del", f"{address}/{self.prefix_length}", "dev", self.interface, check=False
                )
            except OSError:
                LOGGER.exception("Could not remove managed honeypot address %s", address)

    def _read_packet(self, sock: socket.socket) -> None:
        for _ in range(64):
            try:
                packet, address = sock.recvfrom(65535)
            except BlockingIOError:
                return
            except OSError:
                LOGGER.exception("Passive packet observer failed")
                return
            if len(address) > 2 and address[2] == getattr(socket, "PACKET_OUTGOING", 4):
                continue
            packet_type = address[1] if len(address) > 1 else 0
            parsed = parse_arp_packet(packet) if packet_type == 0x0806 else parse_ipv4_packet(packet)
            if parsed is not None and parsed["dest_ip"] in self.addresses:
                self._report(parsed)

    def _report(self, parsed: dict[str, object]) -> None:
        protocol = str(parsed["protocol"])
        flow = (parsed.get("source_ip"), parsed.get("dest_ip"), protocol,
                parsed.get("source_port"), parsed.get("dest_port"))
        now = time.monotonic()
        if protocol == "tcp":
            if "tcp_flags" not in parsed:
                return
            flags = int(parsed.get("tcp_flags", 0))
            if flags & 0x02 and not flags & 0x10:
                action = "tcp_syn_probe"
            elif flags in (0x01, 0x10) and now - self._last_event.get((*flow, "tcp_syn_probe"), -120.0) < 120:
                return
            elif flags == 0:
                action = "tcp_null_probe"
            elif flags & 0x29 == 0x29:
                action = "tcp_xmas_probe"
            elif flags == 0x01:
                action = "tcp_fin_probe"
            elif flags == 0x10:
                action = "tcp_ack_probe"
            else:
                return
        elif protocol == "icmp":
            action = "icmp_echo_request" if parsed.get("icmp_type") == 8 else "icmp_packet"
        elif protocol == "udp":
            action = "udp_datagram"
        elif protocol == "arp":
            if parsed.get("arp_operation") != "request":
                return
            action = "arp_who_has"
        else:
            action = "ip_packet"

        key = (*flow, action)
        if now - self._last_event.get(key, 0.0) < 1.0:
            return
        if len(self._last_event) >= 10000:
            self._last_event.clear()
        self._last_event[key] = now
        event = {**parsed, "action": action, "status": "observed", "sensor": "passive_packet_monitor"}
        try:
            self.emit(event)
        except Exception:
            LOGGER.exception("Could not emit passive packet event")
