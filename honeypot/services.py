"""Low-interaction decoy listeners.

Services only emulate protocol responses. They do not execute commands, access
the filesystem, or retain submitted passwords.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import os
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from html import escape
from pathlib import Path
import tempfile

from .config import PERSONAS
from .decoys import redis, smtp
from .service_io import _credentials_match, _emit, _emit_peer, _write

try:
    import paramiko
except ImportError:  # Keep HTTP/FTP/Telnet usable without the optional SSH extra.
    paramiko = None


_MAX_LINE = 2048
_MAX_REQUEST = 8192
_MAX_SESSIONS = 128
_TCP_SLOTS = threading.BoundedSemaphore(256)
_SESSION_SECONDS = 90
_HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"}
_MAX_SSH_WORK = 8
_SSH_EXECUTOR = ThreadPoolExecutor(max_workers=_MAX_SSH_WORK, thread_name_prefix="decoy-ssh")
_SSH_SLOTS = threading.BoundedSemaphore(_MAX_SSH_WORK)
_SSH_KEYS = {}
_SSH_KEY_LOCK = threading.Lock()


def display_version(persona, protocol, configured):
    """Expand a bare version using the persona; preserve explicit product banners."""
    value = configured or PERSONAS[persona][protocol]
    # Old built-in profile had an incomplete distro comment, not a package revision.
    if (persona, protocol, value) == ("linux", "ssh", "OpenSSH_9.6p1 Ubuntu"):
        return "OpenSSH_9.6p1"
    if re.fullmatch(r"[0-9]+(?:[.][0-9]+)+(?:p[0-9]+)?", value):
        prefix = {
            ("linux", "ssh"): "OpenSSH_", ("windows", "ssh"): "OpenSSH_for_Windows_",
            ("linux", "http"): "nginx/", ("windows", "http"): "Microsoft-IIS/",
        }.get((persona, protocol), "")
        return prefix + value
    return value


async def _http(reader, writer, host, service, emit):
    raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    if len(raw) > _MAX_REQUEST:
        return
    lines = raw.decode("latin-1", "replace").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) != 3:
        return
    method = parts[0] if parts[0] in _HTTP_METHODS else "OTHER"
    credentials = password = None
    for line in lines[1:]:
        if line.lower().startswith("authorization: basic "):
            try:
                token = line.split(None, 2)[2]
                decoded = base64.b64decode(token, validate=True)
                username, separator, submitted = decoded.partition(b":")
                if separator:
                    credentials, password = username, submitted
            except (ValueError, IndexError):
                pass
            break
    authorized = _credentials_match(service, credentials, password)
    _emit(emit, service, "request", writer, method=method,
          login=credentials.decode("utf-8", "replace")[:128] if credentials is not None else None,
          status="success" if authorized else ("failed" if credentials else "observed"))
    version = display_version(host.get("os", "linux"), "http", service.get("version"))
    server_header = b"Server: " + version.encode("ascii", "replace") + b"\r\n"
    if service.get("username") and not authorized:
        await _write(writer, b"HTTP/1.1 401 Unauthorized\r\n" + server_header
                     + b'WWW-Authenticate: Basic realm="Restricted"'
                     b"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        return
    hostname = escape(str(host["hostname"])[:128])
    body = f"<html><title>{hostname}</title><h1>{hostname}</h1></html>".encode()
    headers = (b"HTTP/1.1 200 OK\r\n" + server_header
               + b"Content-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n")
    await _write(writer, headers if method == "HEAD" else headers + body)


async def _ftp(reader, writer, host, service, emit):
    login = None
    version = service.get("version") or "vsFTPd 3.0.3"
    if re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", version):
        version = (f"Microsoft FTP Service (Version {version})" if host.get("os") == "windows"
                   else f"vsFTPd {version}")
    greeting = f"({version})" if version.lower().startswith("vsftpd ") else version
    await _write(writer, f"220 {greeting}\r\n".encode("ascii", "replace"))
    for _ in range(12):
        raw = await asyncio.wait_for(reader.readuntil(b"\n"), 30)
        if len(raw) > _MAX_LINE:
            break
        command, _, value = raw.removesuffix(b"\n").removesuffix(b"\r").partition(b" ")
        command = command.upper()
        if command == b"USER":
            login = value
            await _write(writer, b"331 Password required\r\n")
        elif command == b"PASS":
            authorized = _credentials_match(service, login, value)
            displayed = login.decode("utf-8", "replace")[:128] if login is not None else None
            _emit(emit, service, "login", writer, login=displayed,
                  status="success" if authorized else "failed")
            await _write(writer, b"230 Login successful\r\n" if authorized else b"530 Login incorrect\r\n")
        elif command == b"QUIT":
            await _write(writer, b"221 Goodbye\r\n")
            break
        elif command in {b"SYST", b"FEAT", b"NOOP"}:
            if command == b"SYST":
                syst = "Windows_NT" if host.get("os", "linux").lower().startswith("win") else "UNIX Type: L8"
                await _write(writer, f"215 {syst}\r\n".encode())
            else:
                await _write(writer, b"200 OK\r\n")
        else:
            _emit(emit, service, "command", writer, method="OTHER", status="observed")
            await _write(writer, b"530 Please login with USER and PASS\r\n")


async def _telnet_line(reader, writer):
    """Read bounded NVT data, ignoring negotiations; never request client environment."""
    data = bytearray()
    state = "data"
    command = None
    for _ in range(_MAX_LINE):
        value = (await reader.readexactly(1))[0]
        if state == "data":
            if value == 255:
                state = "iac"
            elif value == 10:
                return bytes(data).removesuffix(b"\r")
            else:
                data.append(value)
        elif state == "iac":
            if value in (251, 252, 253, 254):
                command, state = value, "option"
            elif value == 250:
                state = "sub"
            else:
                if value == 255:
                    data.append(value)
                state = "data"
        elif state == "option":
            if command == 251:  # WILL: no client-side options are needed.
                await _write(writer, bytes((255, 254, value)))
            elif command == 253 and value != 3:  # DO: only suppress-go-ahead is offered.
                await _write(writer, bytes((255, 252, value)))
            state = "data"
        elif state == "sub":
            if value == 255:
                state = "sub-iac"
        else:
            state = "data" if value == 240 else "sub"
    return None


async def _telnet(reader, writer, host, service, emit):
    version = (service.get("version") or "Linux").replace("\r", "")[:64]
    # Telnet WILL SUPPRESS-GO-AHEAD (RFC 858); no environment or terminal metadata requested.
    await _write(writer, b"\xff\xfb\x03" + f"\r\n{host['hostname']} {version} login: ".encode("ascii", "replace"))
    username = await asyncio.wait_for(_telnet_line(reader, writer), 30)
    if username is None:
        return
    await _write(writer, b"Password: ")
    password = await asyncio.wait_for(_telnet_line(reader, writer), 30)
    if password is not None:
        authorized = _credentials_match(service, username, password)
        _emit(emit, service, "login", writer, login=username.decode("utf-8", "replace")[:128],
              status="success" if authorized else "failed")
        if authorized:
            await _write(writer, b"\r\nLast login: recently\r\n\r\n")
        else:
            await _write(writer, b"\r\nLogin incorrect\r\n")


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
        state_dir = os.environ.get("HONEYPOT_STATE")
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
    version = display_version(host.get("os", "linux"), "ssh", service.get("version"))
    transport.local_version = "SSH-2.0-" + version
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


_HANDLERS = {"http": _http, "ftp": _ftp, "telnet": _telnet, "redis": redis, "smtp": smtp}


class TCPListener:
    def __init__(self, handler, host, service, emit):
        self.handler, self.host, self.service, self.emit = handler, host, service, emit
        self.sessions = {}
        self.closing = False

    async def start(self):
        self.server = await asyncio.start_server(
            self.accept, host=self.host["ip"], port=self.service["port"], limit=_MAX_REQUEST
        )

    def accept(self, reader, writer):
        if self.closing or len(self.sessions) >= _MAX_SESSIONS or not _TCP_SLOTS.acquire(blocking=False):
            writer.close()
            return
        task = asyncio.create_task(self.session(reader, writer))
        self.sessions[task] = writer
        task.add_done_callback(self.finish)

    async def session(self, reader, writer):
        try:
            async with asyncio.timeout(_SESSION_SECONDS):
                await self.handler(reader, writer, self.host, self.service, self.emit)
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (TimeoutError, OSError):
                writer.transport.abort()

    def finish(self, task):
        self.sessions.pop(task).close()
        _TCP_SLOTS.release()
        if not task.cancelled() and (error := task.exception()):
            logging.getLogger(__name__).debug("Decoy TCP session failed: %s", type(error).__name__)

    def close(self):
        self.closing = True
        self.server.close()
        for task in self.sessions:
            task.cancel()

    async def wait_closed(self):
        await asyncio.gather(*self.sessions, return_exceptions=True)
        await self.server.wait_closed()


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
    listener = TCPListener(_HANDLERS[protocol], host, configured, emit)
    await listener.start()
    logging.getLogger(__name__).info("Started %s decoy at %s:%d", protocol, host["ip"], port)
    return listener
