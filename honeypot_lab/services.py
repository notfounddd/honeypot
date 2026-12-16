"""Low-interaction SSH, FTP, HTTP, and Telnet decoys.

Services only emulate protocol responses. They do not execute commands, access
the filesystem, or retain submitted passwords.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import hashlib
import logging
import os
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from html import escape
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

try:
    import paramiko
except ImportError:  # Keep HTTP/FTP/Telnet usable without the optional SSH extra.
    paramiko = None


_MAX_LINE = 2048
_MAX_REQUEST = 8192
_MAX_SESSIONS = 128
_MAX_SSH_WORK = 8
_SSH_EXECUTOR = ThreadPoolExecutor(max_workers=_MAX_SSH_WORK, thread_name_prefix="decoy-ssh")
_SSH_SLOTS = threading.BoundedSemaphore(_MAX_SSH_WORK)
_SSH_KEYS = {}
_SSH_KEY_LOCK = threading.Lock()


def _emit(emit, service: dict, action: str, writer: asyncio.StreamWriter, **fields):
    peer = writer.get_extra_info("peername") or ("", 0)
    _emit_peer(emit, service, action, peer, **fields)


def _emit_peer(emit, service, action, peer, **fields):
    event = {
        "protocol": service["protocol"],
        "port": service["port"],
        "action": action,
        "source_ip": str(peer[0]),
        "source_port": int(peer[1]),
        **fields,
    }
    emit(event)


async def _write(writer: asyncio.StreamWriter, data: bytes):
    writer.write(data)
    await writer.drain()


def _credentials_match(service: dict, username: str | None, password: str | None) -> bool:
    expected_user = service.get("username")
    expected_password = service.get("password")
    if expected_user is None and expected_password is None:
        return False
    if username is None or password is None:
        return False
    return hmac.compare_digest(str(username).encode(), str(expected_user or "").encode()) and hmac.compare_digest(
        str(password).encode(), str(expected_password or "").encode()
    )


async def _http(reader, writer, host, service, emit):
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        if len(raw) > _MAX_REQUEST:
            return
        lines = raw.decode("latin-1", "replace").split("\r\n")
        parts = lines[0].split(" ", 2)
        if len(parts) != 3:
            return
        method, target, _ = parts
        try:
            path = urlsplit(target).path[:512]
        except ValueError:
            path = "/"
        credentials = None
        password = None
        for line in lines[1:]:
            if line.lower().startswith("authorization: basic "):
                try:
                    decoded = base64.b64decode(line.split(None, 2)[2], validate=True).decode("utf-8", "replace")
                    credentials, separator, password = decoded.partition(":")
                    credentials = credentials[:128] if separator else None
                except (ValueError, UnicodeError, IndexError):
                    pass
        authorized = _credentials_match(service, credentials, password)
        _emit(emit, service, "request", writer, method=method[:16], path=path,
              login=credentials, status="success" if authorized else ("failed" if credentials else "observed"))
        if (service.get("username") is not None or service.get("password") is not None) and not authorized:
            await _write(writer, b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Restricted\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return
        version = service.get("version") or "Apache/2.4.58"
        hostname = escape(str(host["hostname"])[:128])
        body = f"<html><title>{hostname}</title><h1>{hostname}</h1></html>".encode()
        await _write(writer, b"HTTP/1.1 200 OK\r\nServer: " + version.encode("ascii", "replace")[:80]
                     + b"\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\n\r\n" + body)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, asyncio.CancelledError):
            pass


async def _ftp(reader, writer, host, service, emit):
    login = None
    try:
        version = service.get("version") or "vsFTPd 3.0.3"
        await _write(writer, f"220 {host['hostname']} {version} ready\r\n".encode("ascii", "replace"))
        for _ in range(12):
            raw = await asyncio.wait_for(reader.readline(), 30)
            if not raw or len(raw) > _MAX_LINE:
                break
            command, _, value = raw.decode("utf-8", "replace").strip().partition(" ")
            command = command.upper()[:8]
            if command == "USER":
                login = value[:128]
                await _write(writer, b"331 Password required\r\n")
            elif command == "PASS":
                authorized = _credentials_match(service, login, value)
                _emit(emit, service, "login", writer, login=login, status="success" if authorized else "failed")
                await _write(writer, b"230 Login successful\r\n" if authorized else b"530 Login incorrect\r\n")
            elif command == "QUIT":
                await _write(writer, b"221 Goodbye\r\n")
                break
            elif command in {"SYST", "FEAT", "NOOP"}:
                if command == "SYST":
                    syst = "Windows_NT" if host.get("os", "linux").lower().startswith("win") else "UNIX Type: L8"
                    await _write(writer, f"215 {syst}\r\n".encode())
                else:
                    await _write(writer, b"200 OK\r\n")
            else:
                _emit(emit, service, "command", writer, command=command, status="observed")
                await _write(writer, b"530 Please login with USER and PASS\r\n")
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, asyncio.CancelledError):
            pass


async def _telnet(reader, writer, host, service, emit):
    try:
        version = (service.get("version") or "Linux").replace("\r", "")[:64]
        await _write(writer, f"\r\n{host['hostname']} {version} login: ".encode("ascii", "replace"))
        raw_user = await asyncio.wait_for(reader.readline(), 30)
        if not raw_user or len(raw_user) > _MAX_LINE:
            return
        login = raw_user.decode("utf-8", "replace").strip()[:128]
        await _write(writer, b"Password: ")
        raw_pass = await asyncio.wait_for(reader.readline(), 30)
        if raw_pass and len(raw_pass) <= _MAX_LINE:
            password = raw_pass.decode("utf-8", "replace").strip()
            authorized = _credentials_match(service, login, password)
            _emit(emit, service, "login", writer, login=login, status="success" if authorized else "failed")
            if authorized:
                await _write(writer, b"\r\nLast login: recently\r\n\r\n")
            else:
                await _write(writer, b"\r\nLogin incorrect\r\n")
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, asyncio.CancelledError):
            pass


class _SSHDecoy(paramiko.ServerInterface if paramiko else object):
    def __init__(self, service, peer, emit):
        self.service, self.peer, self.emit = service, peer, emit
        self.shell_requested = threading.Event()

    def check_auth_password(self, username, password):
        authorized = _credentials_match(self.service, username, password)
        _emit_peer(self.emit, self.service, "login", self.peer, login=username[:128], status="success" if authorized else "failed")
        return paramiko.AUTH_SUCCESSFUL if authorized else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        self.shell_requested.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        return False


def _host_ssh_key(host):
    identity = f"{host.get('ip', '')}\0{host.get('hostname', '')}"
    with _SSH_KEY_LOCK:
        if identity in _SSH_KEYS:
            return _SSH_KEYS[identity]
        state_dir = os.environ.get("HONEYPOT_LAB_STATE")
        try:
            if not state_dir:
                raise FileNotFoundError
            digest = hashlib.sha256(identity.encode()).hexdigest()[:24]
            key_path = Path(state_dir) / "ssh-keys" / f"{digest}.rsa"
            key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name == "posix":
                key_path.parent.chmod(0o700)
            key = paramiko.RSAKey.from_private_key_file(str(key_path))
        except FileNotFoundError:
            key = paramiko.RSAKey.generate(2048)
            if state_dir:
                fd, temp_path = tempfile.mkstemp(prefix=".ssh-key-", dir=key_path.parent)
                os.close(fd)
                try:
                    key.write_private_key_file(temp_path)
                    if os.name == "posix":
                        os.chmod(temp_path, 0o600)
                    os.replace(temp_path, key_path)
                finally:
                    try:
                        os.unlink(temp_path)
                    except FileNotFoundError:
                        pass
        if state_dir and os.name == "posix":
            key_path.chmod(0o600)
        _SSH_KEYS[identity] = key
        return key


def _ssh_handshake(sock, service, host, key, peer, emit):
    transport = paramiko.Transport(sock)
    version = (service.get("version") or "OpenSSH_9.6").replace("\r", "").replace("\n", "")[:112]
    transport.local_version = version if version.startswith("SSH-2.0-") else "SSH-2.0-" + version
    transport.add_server_key(key)
    server = _SSHDecoy(service, peer, emit)
    try:
        transport.banner_timeout = 5
        transport.handshake_timeout = 7
        negotiated = threading.Event()
        transport.start_server(event=negotiated, server=server)
        if not negotiated.wait(7) or not transport.is_active():
            return
        channel = transport.accept(20)
        if channel is not None and server.shell_requested.wait(3):
            os_name = "Windows" if host["os"] == "windows" else "Linux"
            channel.sendall(f"\r\n{os_name} {host.get('hostname', 'server')}\r\nAuthentication succeeded. Interactive commands are unavailable.\r\n".encode("utf-8", "replace"))
            channel.close()
        transport.join(2)
    except (paramiko.SSHException, OSError, EOFError):
        pass
    finally:
        transport.close()


class SSHListener:
    def __init__(self, host, service, emit, key):
        self.loop = asyncio.get_running_loop()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.setblocking(False)
            self.socket.bind((host["ip"], service["port"]))
            self.socket.listen(64)
        except BaseException:
            self.socket.close()
            raise
        self.clients = set()
        self.task = asyncio.create_task(self.accept(host, service, emit, key))

    async def accept(self, host, service, emit, key):
        while True:
            client, peer = await self.loop.sock_accept(self.socket)
            if not _SSH_SLOTS.acquire(blocking=False):
                client.close()
                continue
            client.setblocking(True)
            self.clients.add(client)
            future = self.loop.run_in_executor(
                _SSH_EXECUTOR, _ssh_handshake, client, service, host, key, peer, emit
            )
            future.add_done_callback(lambda completed, sock=client: self.release(sock, completed))

    def release(self, sock, completed):
        sock.close()
        self.clients.discard(sock)
        _SSH_SLOTS.release()
        if not completed.cancelled() and (exception := completed.exception()):
            logging.getLogger(__name__).debug("Decoy SSH session ended: %s", exception)

    def close(self):
        self.task.cancel()
        self.socket.close()
        for client in tuple(self.clients):
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    async def wait_closed(self):
        await asyncio.gather(self.task, return_exceptions=True)


_HANDLERS = {"http": _http, "ftp": _ftp, "telnet": _telnet}


async def serve(host: dict, service: dict, emit):
    """Start one low-interaction service and return a closable listener."""
    protocol = service.get("protocol", "").lower()
    if protocol not in _HANDLERS and protocol != "ssh":
        raise ValueError(f"Unsupported service: {protocol}")
    port = int(service["port"])
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    configured = {**service, "protocol": protocol, "port": port}
    if protocol == "ssh":
        if paramiko is None:
            raise RuntimeError("SSH honeypot requires Paramiko")
        key = await asyncio.to_thread(_host_ssh_key, host)
        return SSHListener(host, configured, emit, key)
    sessions = set()

    def accept(reader, writer):
        if len(sessions) >= _MAX_SESSIONS:
            writer.close()
            return
        task = asyncio.create_task(_HANDLERS[protocol](reader, writer, host, configured, emit))
        sessions.add(task)
        task.add_done_callback(sessions.discard)

    callback = accept
    server = await asyncio.start_server(callback, host=host["ip"], port=port, limit=_MAX_REQUEST)
    logging.getLogger(__name__).info("Started %s decoy at %s:%d", protocol, host["ip"], port)
    return server
