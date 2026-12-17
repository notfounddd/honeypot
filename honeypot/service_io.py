"""Shared stream primitives for the decoy handlers."""

import asyncio
import hmac


def _emit(emit, service: dict, action: str, writer: asyncio.StreamWriter, **fields):
    peer = writer.get_extra_info("peername") or ("", 0)
    _emit_peer(emit, service, action, peer, **fields)


def _emit_peer(emit, service, action, peer, **fields):
    emit({
        "protocol": service["protocol"],
        "port": service["port"],
        "action": action,
        "source_ip": str(peer[0]),
        "source_port": int(peer[1]),
        **fields,
    })


async def _write(writer: asyncio.StreamWriter, data: bytes):
    writer.write(data)
    await writer.drain()


def _credentials_match(service: dict, username: str | bytes | None, password: str | bytes | None) -> bool:
    expected_user = service.get("username")
    expected_password = service.get("password")
    if not expected_user or not expected_password or username is None or password is None:
        return False
    submitted_user = username.encode() if isinstance(username, str) else username
    submitted_password = password.encode() if isinstance(password, str) else password
    username_matches = hmac.compare_digest(submitted_user, expected_user.encode())
    password_matches = hmac.compare_digest(submitted_password, expected_password.encode())
    return username_matches and password_matches
