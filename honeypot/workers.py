"""Run one unprivileged process per virtual decoy."""
import asyncio
import json
import os
import signal
import sys

from . import virtual


def worker_config(config, address):
    hosts = [h for h in config["hosts"] if h["ip"] == address]
    if len(hosts) != 1 or os.geteuid() == 0:
        raise RuntimeError("Expected one unprivileged virtual decoy")
    return {**config, "hosts": hosts, "interface": virtual.DEVICE, "network_mode": "existing",
            "_virtual": True, "resolve_hostname": False}


def drop_raw():
    # Keep only CAP_NET_BIND_SERVICE once the passive socket has been opened.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)(1 << 10, 1 << 10, 0, 0, 0, 0)
    if libc.capset(header, data):
        raise OSError(ctypes.get_errno(), "Cannot drop CAP_NET_RAW")


async def relay(process, sink, host, metadata):
    async for line in process.stdout:
        event = json.loads(line)
        if event.get("dest_ip") != host["ip"] or event.get("honeypot_event") != 1:
            raise RuntimeError("Invalid virtual decoy event")
        await sink.queue.put({**event, **metadata})
    raise RuntimeError(f"Decoy worker exited for {host['ip']}")


async def supervise(config, path, user):
    import pwd
    from .runtime import EventSink
    account = pwd.getpwnam(user)
    if not account.pw_uid:
        raise ValueError("Use a non-root service account")
    link = virtual.inspect_link(config["interface"])
    sink = EventSink(config.get("resolve_hostname", True))
    children, tasks = [], []
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    caps = "-all,+net_raw,+net_bind_service"
    try:
        for host in config["hosts"]:
            ns = virtual.verified_namespace(host)
            mac = virtual._json("-n", ns, "link", "show", virtual.DEVICE)[0]["address"]
            proc = await asyncio.create_subprocess_exec(
                "ip", "netns", "exec", ns, "setpriv", "--reuid", str(account.pw_uid),
                "--regid", str(account.pw_gid), "--clear-groups", "--no-new-privs",
                f"--bounding-set={caps}", f"--inh-caps={caps}", f"--ambient-caps={caps}",
                sys.executable, "-u", "-m", "honeypot", "--config", str(path),
                "--decoy-ip", host["ip"], "_run-in-namespace", stdout=asyncio.subprocess.PIPE)
            children.append(proc)
            metadata = dict(decoy_mac=mac, network_mode=config["network_mode"],
                            ingress_interface=config["interface"], network_segment=link["network"])
            tasks.append(asyncio.create_task(relay(proc, sink, host, metadata)))
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        tasks.extend(asyncio.create_task(sink.write()) for _ in range(4))
        tasks.append(asyncio.create_task(stop.wait()))
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if not stop.is_set():
            for task in done:
                task.result()
            raise RuntimeError("Virtual decoy supervision ended")
    finally:
        for child in children:
            if child.returncode is None:
                try:
                    child.terminate()
                except ProcessLookupError:
                    pass
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*(child.wait() for child in children))
