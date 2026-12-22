#!/usr/bin/env python3
"""Authorize a dedicated Honeypot sensor key for Loki forwarding on Ubuntu."""

import argparse
import base64
import binascii
import ipaddress
import os
import re
import secrets
import shlex
import stat
import sys

HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
OPTIONS = 'restrict,port-forwarding,permitopen="127.0.0.1:3100",command="/bin/false"'
LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")


def public_key(value):
    """Accept only a complete, canonical OpenSSH Ed25519 key without a comment."""
    match = re.fullmatch(r"ssh-ed25519 ([A-Za-z0-9+/]+={0,2})", value)
    if not match:
        raise ValueError("expected exactly 'ssh-ed25519 <base64>'")
    try:
        wire = base64.b64decode(match[1], validate=True)
    except binascii.Error:
        raise ValueError("invalid Ed25519 key encoding") from None
    header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if (len(wire) != len(header) + 32 or not wire.startswith(header)
            or base64.b64encode(wire).decode("ascii") != match[1]):
        raise ValueError("invalid Ed25519 public key")
    return value


def host_name(value):
    if not value or len(value) > 253 or not re.fullmatch(r"[A-Za-z0-9.:%_-]+", value):
        raise ValueError("invalid SSH host")
    if "%" in value and not re.fullmatch(r"[0-9A-Fa-f:]+%[A-Za-z0-9_.-]+", value):
        raise ValueError("invalid IPv6 scope")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not all(LABEL.fullmatch(label) for label in value.rstrip(".").split(".")) or value.endswith(".."):
            raise ValueError("use an IP address or DNS hostname") from None
        return value


def known_hosts_line(host, port):
    with open(HOST_KEY, encoding="ascii") as file:
        lines = file.read().splitlines()
    if len(lines) != 1 or len(lines[0].split()) < 2:
        raise ValueError("invalid SSH host public key file")
    key = public_key(" ".join(lines[0].split()[:2]))
    name = host if port == 22 else f"[{host}]:{port}"
    return f"{name} {key}"


def key_options(line, key):
    """Return bare, managed, or custom for a matching authorized_keys line."""
    value = line.decode("utf-8", "surrogateescape").lstrip()
    if not value or value.startswith("#"):
        return None
    lexer = shlex.shlex(value, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        first = next(lexer, "")
        if first == "ssh-ed25519":
            if next(lexer, "") == key.split()[1]:
                return "bare"
        elif next(lexer, "") == "ssh-ed25519" and next(lexer, "") == key.split()[1]:
            return "managed" if value.startswith(OPTIONS + " ") else "custom"
    except ValueError:
        # An unrelated malformed line must be preserved verbatim.
        return None
    return None


def authorized_contents(original, key):
    """Preserve unrelated entries and refuse to override custom restrictions."""
    result = []
    found = False
    for line in original.splitlines(keepends=True):
        kind = key_options(line, key)
        if kind == "custom":
            raise ValueError("sensor key already has custom restrictions in authorized_keys; review it manually")
        if kind:
            if not found:
                result.append(line if kind == "managed" else f"{OPTIONS} {key}\n".encode("ascii"))
                found = True
        else:
            result.append(line)
    if not found:
        if result and not result[-1].endswith(b"\n"):
            result.append(b"\n")
        result.append(f"{OPTIONS} {key}\n".encode("ascii"))
    return b"".join(result)


def check_file(fd, uid, name):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
        raise ValueError(f"{name} must be a regular, singly linked file owned by the SSH user")


def authorize(home, uid, key):
    # Open paths relative to directory descriptors so symlinks cannot redirect writes.
    import fcntl

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    home_fd = os.open(home, directory_flags)
    try:
        info = os.fstat(home_fd)
        if info.st_uid not in (0, uid) or info.st_mode & 0o022:
            raise ValueError("home directory must be owned by the user or root and not group/other writable")
        try:
            os.mkdir(".ssh", 0o700, dir_fd=home_fd)
        except FileExistsError:
            pass
        ssh_fd = os.open(".ssh", directory_flags, dir_fd=home_fd)
        try:
            if os.fstat(ssh_fd).st_uid != uid:
                raise ValueError(".ssh must be owned by the SSH user")
            lock_fd = os.open(".honeypot-authorize-sensor.lock",
                              os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                              0o600, dir_fd=ssh_fd)
            try:
                check_file(lock_fd, uid, "authorization lock")
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    keys_fd = os.open("authorized_keys", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                      dir_fd=ssh_fd)
                except FileNotFoundError:
                    original = b""
                else:
                    with os.fdopen(keys_fd, "rb") as file:
                        check_file(file.fileno(), uid, "authorized_keys")
                        original = file.read()
                updated = authorized_contents(original, key)
                os.fchmod(ssh_fd, 0o700)
                if updated == original:
                    return
                temporary = ".authorized_keys-" + secrets.token_hex(16)
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=ssh_fd)
                try:
                    with os.fdopen(fd, "wb") as file:
                        file.write(updated)
                        file.flush()
                        os.fsync(file.fileno())
                    os.replace(temporary, "authorized_keys", src_dir_fd=ssh_fd, dst_dir_fd=ssh_fd)
                    os.fsync(ssh_fd)
                finally:
                    try:
                        os.unlink(temporary, dir_fd=ssh_fd)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(lock_fd)
        finally:
            os.close(ssh_fd)
    finally:
        os.close(home_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="SSH hostname or IP used by the sensor")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    parser.add_argument("--user", required=True, help="SSH account running this helper")
    parser.add_argument("key", help="quoted 'ssh-ed25519 <base64>' sensor public key")
    args = parser.parse_args()
    try:
        import pwd

        host = host_name(args.host)
        if not 1 <= args.port <= 65535:
            raise ValueError("SSH port must be between 1 and 65535")
        if not USER.fullmatch(args.user):
            raise ValueError("invalid SSH user")
        key = public_key(args.key)
        account = pwd.getpwuid(os.getuid())
        if os.getuid() != os.geteuid() or account.pw_name != args.user:
            raise ValueError(f"run without sudo as SSH user {args.user}")
        # Read the host key before changing authorized_keys.
        line = known_hosts_line(host, args.port)
        authorize(account.pw_dir, account.pw_uid, key)
    except (OSError, ValueError, KeyError) as error:
        print(f"Authorization failed: {error}", file=sys.stderr)
        return 1
    print("Sensor key authorized for Loki forwarding.", file=sys.stderr)
    print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
