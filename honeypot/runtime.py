import asyncio
import errno
import hashlib
import ipaddress
import json
import logging
import signal
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from .config import PORTS
from .network import NetworkMonitor
from .services import serve
from .topology import DECOY_LINK

LOGGER = logging.getLogger(__name__)
INVENTORY_INTERVAL = 30
EVENT_FIELDS = {
    "source_ip", "source_port", "dest_port", "action", "protocol", "status", "login",
    "method", "sensor", "ip_protocol_number", "packet_bytes",
    "tcp_flags", "icmp_type", "icmp_code", "source_mac", "ttl",
}


async def reverse_lookup(address):
    child = await asyncio.create_subprocess_exec(
        "getent", "hosts", address, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        data, _ = await asyncio.wait_for(child.communicate(), 0.8)
    except (TimeoutError, asyncio.CancelledError):
        if child.returncode is None:
            child.kill()
        await child.wait()
        return None
    fields = data.decode(errors="replace").split()
    if child.returncode == 0 and len(fields) >= 2 and fields[0] == address:
        return fields[1][:253]
    return None


class EventSink:
    def __init__(self, resolve, sensor_id=None):
        self.resolve = resolve
        self.sensor_id = sensor_id or sensor_identity({})
        self.cache = {}
        self.queue = asyncio.Queue(maxsize=1024)
        self.pending = {}
        self.drop_notice = 0.0

    def put(self, host, event):
        values = {key: event[key] for key in EVENT_FIELDS & event.keys() if event[key] is not None}
        for key, value in values.items():
            if isinstance(value, str):
                values[key] = "".join(c for c in value[:256] if c.isprintable())
        values.update(
            honeypot_event=1, sensor_id=self.sensor_id, honeypot=host["hostname"], host_os=host["os"], dest_ip=host["ip"],
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        if "dest_port" not in values and "port" in event:
            values["dest_port"] = event["port"]
        if "transport" not in values:
            protocol = values.get("protocol")
            values["transport"] = "tcp" if protocol in PORTS else protocol
        try:
            self.queue.put_nowait(values)
        except asyncio.QueueFull:
            now = time.monotonic()
            if now - self.drop_notice >= 10:
                LOGGER.warning("Event queue saturated; dropping incoming events")
                self.drop_notice = now

    async def _name(self, address):
        saved = self.cache.get(address)
        if saved and saved[0] > time.monotonic():
            return saved[1]
        if address not in self.pending:
            if len(self.pending) >= 4 or self.queue.qsize() > 64:
                return None
            self.pending[address] = asyncio.create_task(self._resolve(address))
        return await asyncio.shield(self.pending[address])

    async def _resolve(self, address):
        try:
            ipaddress.IPv4Address(address)
            name = await reverse_lookup(address)
        except (ValueError, OSError):
            name = None
        finally:
            self.pending.pop(address, None)
        if len(self.cache) >= 2048:
            self.cache.clear()
        self.cache[address] = (time.monotonic() + (300 if name else 30), name)
        return name

    async def write(self):
        while True:
            values = await self.queue.get()
            try:
                if self.resolve and (address := values.get("source_ip")):
                    name = await self._name(address)
                    if name:
                        values["source_hostname"] = name
                print(json.dumps(values, separators=(",", ":"), ensure_ascii=True), flush=True)
            finally:
                self.queue.task_done()


def sensor_identity(config):
    if config.get("sensor_id"):
        return config["sensor_id"]
    try:
        machine = Path("/etc/machine-id").read_bytes().strip()
    except OSError:
        machine = b""
    identity = machine or socket.gethostname().encode()
    return hashlib.sha256(b"honeypot-inventory\0" + identity).hexdigest()[:20]


def inventory_reset(config):
    # Один маркер на датчик, не на дочерний процесс. / One marker per sensor, not per worker.
    print(json.dumps({"honeypot_event": 1, "protocol": "inventory", "action": "inventory_reset",
                      "status": "reset", "honeypot": "sensor", "sensor_id": sensor_identity(config),
                      "inventory_ts": time.time()}, separators=(",", ":")), flush=True)


async def publish_inventory(hosts, listening, sensor_id):
    while True:
        timestamp = time.time()
        for address, host in hosts.items():
            ports = listening[address]
            row = {
                "honeypot_event": 1, "honeypot": host["hostname"], "dest_ip": address,
                "host_os": host["os"], "protocol": "inventory", "action": "inventory",
                "status": "active" if ports else "unavailable",
                "sensor_id": sensor_id, "inventory_ts": timestamp,
                "services": ", ".join(ports) or "—",
            }
            print(json.dumps(row, separators=(",", ":"), ensure_ascii=True), flush=True)
        await asyncio.sleep(INVENTORY_INTERVAL)


async def run(config):
    if config["network_mode"] == "isolated":
        config = {**config, "network_mode": "existing", "interface": DECOY_LINK}
    elif config["network_mode"] == "routed":
        config = {**config, "network_mode": "lan"}
    loop = asyncio.get_running_loop()
    stopped = asyncio.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stopped.set)
    sink = EventSink(config.get("resolve_hostname", True), sensor_identity(config))
    writers = [asyncio.create_task(sink.write()) for _ in range(4)]
    hosts = {host["ip"]: host for host in config["hosts"]}

    def packet(event):
        sink.put(hosts[event["dest_ip"]], event)

    def emitter(host):
        def emit(event):
            loop.call_soon_threadsafe(sink.put, host, event)
        return emit

    monitor = NetworkMonitor(config, packet)
    servers = []
    listening = {address: [] for address in hosts}
    lifecycle = []
    conflicts = 0
    try:
        await monitor.start()
        if "_virtual" in config:
            from .workers import drop_raw
            drop_raw()
        for host in hosts.values():
            for service in host["services"]:
                try:
                    servers.append(await serve(host, service, emitter(host)))
                    listening[host["ip"]].append(f"{service['protocol'].upper()}:{service['port']}")
                except OSError as exc:
                    if exc.errno != errno.EADDRINUSE:
                        raise
                    conflicts += 1
                    LOGGER.warning(
                        "%s: %s %s:%d is already in use; choose an available port",
                        host["hostname"], service["protocol"], host["ip"], service["port"],
                    )
        if not servers:
            raise RuntimeError("No decoy service could start; see the port conflicts above")
        message = f"{len(hosts)} configured addresses, {len(servers)} listening services"
        if conflicts:
            message += f", {conflicts} port conflicts"
        LOGGER.info("Ready: %s", message)
        lifecycle = [asyncio.create_task(stopped.wait()),
                     asyncio.create_task(publish_inventory(hosts, listening, sink.sensor_id))]
        done, _ = await asyncio.wait([*lifecycle, *writers], return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in lifecycle:
            task.cancel()
        await asyncio.gather(*lifecycle, return_exceptions=True)
        for server in servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in servers))
        await monitor.close()
        try:
            await asyncio.wait_for(sink.queue.join(), 2)
        except TimeoutError:
            LOGGER.warning("Some queued events could not be flushed before exit")
        for worker in writers:
            worker.cancel()
        await asyncio.gather(*writers, return_exceptions=True)
        lookups = list(sink.pending.values())
        for lookup in lookups:
            lookup.cancel()
        await asyncio.gather(*lookups, return_exceptions=True)
