"""Bounded, low-interaction Redis and SMTP protocol emulation.

The caller owns the stream lifecycle. Neither handler stores or forwards input.
"""

import asyncio
import re
from email.utils import formatdate

from .service_io import _credentials_match, _emit, _write

_MAX_LINE = 2048
_MAX_BULK = 1024
_MAX_FRAME = 8192
_MAX_ARGUMENTS = 16
_MAX_COMMANDS = 32
_IDLE_TIMEOUT = 15
_REDIS_COMMANDS = {"AUTH", "PING", "ECHO", "HELLO", "INFO", "QUIT", "SELECT", "GET"}
_SMTP_COMMANDS = {"EHLO", "HELO", "NOOP", "QUIT", "MAIL", "RCPT", "DATA", "RSET", "AUTH", "VRFY", "HELP"}
_LOGIN = re.compile(rb"[A-Za-z0-9_.@-]{1,128}\Z")


async def _line(reader):
    line = await reader.readline()
    if len(line) > _MAX_LINE or (line and not line.endswith(b"\n")):
        raise ValueError("Invalid protocol line")
    return line


async def _redis_frame(reader):
    first = await _line(reader)
    if not first:
        return []
    if not first.startswith(b"*"):
        # Redis also accepts simple inline commands.
        arguments = first.strip().split(maxsplit=_MAX_ARGUMENTS)
        if len(arguments) > _MAX_ARGUMENTS:
            raise ValueError("Too many Redis arguments")
        return arguments
    if not first.endswith(b"\r\n"):
        raise ValueError("Invalid Redis array header")
    count_text = first[1:-2]
    if not count_text.isdigit() or len(count_text) > 2:
        raise ValueError("Invalid Redis argument count")
    count = int(count_text)
    if not 1 <= count <= _MAX_ARGUMENTS:
        raise ValueError("Invalid Redis argument count")
    size = len(first)
    arguments = []
    for _ in range(count):
        header = await _line(reader)
        length_text = header[1:-2]
        if (not header.startswith(b"$") or not header.endswith(b"\r\n")
                or not length_text.isdigit() or len(length_text) > 4):
            raise ValueError("Invalid Redis bulk length")
        length = int(length_text)
        size += len(header) + length + 2
        if length > _MAX_BULK or size > _MAX_FRAME:
            raise ValueError("Redis frame exceeds limit")
        argument = await reader.readexactly(length + 2)
        if not argument.endswith(b"\r\n"):
            raise ValueError("Invalid Redis bulk terminator")
        arguments.append(argument[:-2])
    return arguments


def _bulk(value):
    return b"$" + str(len(value)).encode("ascii") + b"\r\n" + value + b"\r\n"


def _redis_login(value):
    return value.decode("ascii") if _LOGIN.fullmatch(value) else None


def _redis_auth(arguments, service, writer, emit):
    if len(arguments) == 1:
        username, password = b"default", arguments[0]
    elif len(arguments) == 2:
        username, password = arguments
    else:
        return False
    authorized = _credentials_match(service, username, password)
    login = service["username"] if authorized else _redis_login(username)
    _emit(emit, service, "login", writer, login=login, status="success" if authorized else "failed")
    return authorized


def _redis_hello(version, protocol):
    fields = [
        (b"server", b"redis"), (b"version", version), (b"proto", protocol),
        (b"id", b"1"), (b"mode", b"standalone"), (b"role", b"master"),
    ]
    if protocol == b"3":
        result = b"%" + str(len(fields)).encode() + b"\r\n"
    else:
        result = b"*" + str(2 * len(fields)).encode() + b"\r\n"
    for key, value in fields:
        if key == b"proto":
            encoded = b":" + protocol + b"\r\n"
        elif key == b"id":
            encoded = b":1\r\n"
        else:
            encoded = _bulk(value)
        result += _bulk(key) + encoded
    return result


async def redis(reader, writer, host, service, emit):
    """Emulate a read-only Redis endpoint. A configured credential pair enables AUTH."""
    authenticated = not bool(service.get("username") or service.get("password"))
    protocol = b"2"
    version = str(service.get("version") or "7.2.4").removeprefix("Redis ").encode("ascii", "replace")[:80]
    try:
        for _ in range(_MAX_COMMANDS):
            arguments = await asyncio.wait_for(_redis_frame(reader), _IDLE_TIMEOUT)
            if not arguments:
                break
            command = arguments[0].upper().decode("ascii", "replace")
            method = command if command in _REDIS_COMMANDS else "OTHER"
            args = arguments[1:]
            if method == "AUTH":
                if len(args) not in (1, 2):
                    await _write(writer, b"-ERR wrong number of arguments for AUTH\r\n")
                    continue
                authorized = _redis_auth(args, service, writer, emit)
                authenticated = authenticated or authorized
                await _write(writer, b"+OK\r\n" if authorized else b"-WRONGPASS invalid username-password pair\r\n")
                continue
            if method == "HELLO":
                valid_version = not args or args[0] in (b"2", b"3")
                valid_options = len(args) in (0, 1) or len(args) == 4 and args[1].upper() == b"AUTH"
                if not valid_version or not valid_options:
                    await _write(writer, b"-ERR syntax error in HELLO\r\n")
                    continue
                if len(args) == 4:
                    authorized = _redis_auth(args[2:4], service, writer, emit)
                    authenticated = authenticated or authorized
                    if not authorized:
                        await _write(writer, b"-WRONGPASS invalid username-password pair\r\n")
                        continue
                    args = args[:1]
            _emit(emit, service, "command", writer, method=method, status="observed")
            # Redis checks command arity before authentication, without looking up keys.
            if method == "GET" and len(args) != 1:
                await _write(writer, b"-ERR wrong number of arguments for 'get' command\r\n")
                continue
            if method == "QUIT":
                await _write(writer, b"+OK\r\n")
                break
            if not authenticated:
                await _write(writer, b"-NOAUTH Authentication required.\r\n")
            elif method == "PING" and len(args) <= 1:
                await _write(writer, _bulk(args[0]) if args else b"+PONG\r\n")
            elif method == "ECHO" and len(args) == 1 and len(args[0]) <= 256:
                await _write(writer, _bulk(args[0]))
            elif method == "HELLO" and (not args or len(args) == 1 and args[0] in (b"2", b"3")):
                protocol = args[0] if args else protocol
                await _write(writer, _redis_hello(version, protocol))
            elif method == "GET" and len(args) == 1:
                await _write(writer, b"_\r\n" if protocol == b"3" else b"$-1\r\n")
            elif method == "INFO" and len(args) <= 1:
                await _write(writer, _bulk(b"# Server\r\nredis_version:" + version + b"\r\nredis_mode:standalone\r\n"))
            elif method == "SELECT" and args == [b"0"]:
                await _write(writer, b"+OK\r\n")
            else:
                await _write(writer, b"-ERR unsupported command or arguments\r\n")
    except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        return


async def smtp(reader, writer, host, service, emit):
    """Emulate an SMTP greeting without accepting mail, relaying, or advertising AUTH."""
    hostname = str(host["hostname"])[:63].encode("ascii", "replace")
    version = str(service.get("version") or "SMTP").encode("ascii", "replace")[:80]
    try:
        windows = host.get("os") == "windows"
        if re.fullmatch(rb"[0-9]+(?:[.][0-9]+)+", version):
            version = (b"Microsoft ESMTP MAIL Service, Version: " + version if windows
                       else b"Postfix (" + version + b")")
        if version.startswith(b"Microsoft ESMTP MAIL Service"):
            banner = version + b" ready at " + formatdate(usegmt=True).encode("ascii")
        else:
            banner = version if version.startswith(b"ESMTP ") else b"ESMTP " + version
        await _write(writer, b"220 " + hostname + b" " + banner + b"\r\n")
        for _ in range(_MAX_COMMANDS):
            raw = await asyncio.wait_for(_line(reader), _IDLE_TIMEOUT)
            if not raw:
                break
            command = raw.strip().split(maxsplit=1)[0].upper().decode("ascii", "replace") if raw.strip() else ""
            method = command if command in _SMTP_COMMANDS else "OTHER"
            status = "rejected" if method in {"RCPT", "DATA", "AUTH", "VRFY", "HELP", "OTHER"} else "observed"
            _emit(emit, service, "command", writer, method=method, status=status)
            if method in {"EHLO", "HELO"}:
                await _write(writer, b"250 " + hostname + b"\r\n")
            elif method in {"NOOP", "RSET"}:
                await _write(writer, b"250 OK\r\n")
            elif method == "MAIL":
                await _write(writer, b"250 Sender accepted\r\n")
            elif method == "RCPT":
                await _write(writer, b"550 Relaying denied\r\n")
            elif method == "DATA":
                await _write(writer, b"554 Transaction failed\r\n")
            elif method == "QUIT":
                await _write(writer, b"221 Goodbye\r\n")
                break
            else:
                await _write(writer, b"502 Command not implemented\r\n")
    except (ValueError, asyncio.TimeoutError, ConnectionError):
        return
