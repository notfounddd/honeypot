import asyncio
import base64
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from honeypot import services
from honeypot.config import load, validate
from honeypot.runtime import EventSink


class ListenerTests(unittest.IsolatedAsyncioTestCase):
    async def open_listener(self, protocol="http", **service_options):
        host = {"ip": "127.0.0.1", "hostname": "test-web", "os": "linux"}
        service = {"protocol": protocol, "port": 0, "version": "Test server", **service_options}
        events = []
        listener = services.TCPListener(services._HANDLERS[protocol], host, service, events.append)
        await listener.start()
        self.addAsyncCleanup(listener.wait_closed)
        self.addCleanup(listener.close)
        port = listener.server.sockets[0].getsockname()[1]
        return listener, port, events

    async def request(self, port, data):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(data)
            await writer.drain()
            return await asyncio.wait_for(reader.read(), 2)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_old_empty_credentials_and_head_without_body(self):
        _, port, events = await self.open_listener(username="", password="")
        response = await self.request(port, b"HEAD /private-target HTTP/1.1\r\n\r\n")
        self.assertTrue(response.startswith(b"HTTP/1.1 200"))
        header, body = response.split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length:", header)
        self.assertEqual(body, b"")
        self.assertEqual(events[0]["method"], "HEAD")
        self.assertNotIn("private-target", repr(events))

    async def test_basic_auth_uses_exact_credentials(self):
        username = "試" * 50
        _, port, events = await self.open_listener(username=username, password="valid-\ufffd")
        request = b"GET / HTTP/1.1\r\nAuthorization: Basic "
        bad = base64.b64encode(username.encode() + b":valid-\xff")
        good = base64.b64encode((username + ":valid-\ufffd").encode())
        self.assertTrue((await self.request(port, request + bad + b"\r\n\r\n")).startswith(b"HTTP/1.1 401"))
        self.assertTrue((await self.request(port, request + good + b"\r\n\r\n")).startswith(b"HTTP/1.1 200"))
        self.assertEqual(events[-1]["login"], username)
        self.assertNotIn("valid-", repr(events))

    async def test_ftp_auth_preserves_bytes_and_password_spaces(self):
        _, port, events = await self.open_listener("ftp", username="demo", password="valid-\ufffd ")
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            async with asyncio.timeout(2):
                self.assertTrue((await reader.readline()).startswith(b"220"))
                for command, code in [
                    (b"USER demo", b"331"), (b"PASS valid-\xff ", b"530"),
                    ("PASS valid-\ufffd".encode(), b"530"), ("PASS valid-\ufffd ".encode(), b"230"),
                ]:
                    writer.write(command + b"\r\n")
                    await writer.drain()
                    self.assertTrue((await reader.readline()).startswith(code))
        finally:
            writer.close()
            await writer.wait_closed()
        self.assertEqual([event["status"] for event in events], ["failed", "failed", "success"])

    async def test_telnet_auth_rejects_malformed_utf8(self):
        _, port, events = await self.open_listener("telnet", username="demo", password="valid-\ufffd")
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            async with asyncio.timeout(2):
                await reader.readuntil(b"login: ")
                writer.write(b"demo\r\n")
                await writer.drain()
                await reader.readuntil(b"Password: ")
                writer.write(b"valid-\xff\r\n")
                await writer.drain()
                self.assertIn(b"Login incorrect", await reader.read())
        finally:
            writer.close()
            await writer.wait_closed()
        self.assertEqual(events[0]["status"], "failed")

    async def test_session_limit_shared_by_listeners_and_released_after_close(self):
        with patch.object(services, "_TCP_SLOTS", threading.BoundedSemaphore(1)):
            listener, first, _ = await self.open_listener()
            _, second, _ = await self.open_listener()
            reader, writer = await asyncio.open_connection("127.0.0.1", first)
            try:
                async with asyncio.timeout(2):
                    while not listener.sessions:
                        await asyncio.sleep(0)
                blocked, blocked_writer = await asyncio.open_connection("127.0.0.1", second)
                try:
                    self.assertEqual(await asyncio.wait_for(blocked.read(), 2), b"")
                finally:
                    blocked_writer.close()
                    await blocked_writer.wait_closed()
                listener.close()
                await asyncio.wait_for(listener.wait_closed(), 2)
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
                result = await self.request(second, b"GET / HTTP/1.1\r\n\r\n")
                self.assertTrue(result.startswith(b"HTTP/1.1 200"))
            finally:
                writer.close()
                await writer.wait_closed()


class ConfigurationTests(unittest.TestCase):
    def test_example_enables_both_new_services(self):
        config = load(Path("deploy/example.json"))
        protocols = {s["protocol"] for host in config["hosts"] for s in host["services"]}
        self.assertTrue({"redis", "smtp"} <= protocols)

    def test_smtp_cannot_configure_authentication(self):
        config = load(Path("deploy/example.json"))
        smtp = next(service for service in config["hosts"][1]["services"] if service["protocol"] == "smtp")
        smtp.update(username="demo", password="example")
        with self.assertRaisesRegex(ValueError, "authentication is unavailable"):
            validate(config)

    def test_new_services_use_tcp_transport_and_keep_safe_event_fields(self):
        sink = EventSink(resolve=False)
        for protocol in ("redis", "smtp"):
            sink.put({"ip": "127.0.0.2", "hostname": "test", "os": "linux"},
                     {"protocol": protocol, "method": "OTHER", "password": "discard"})
            event = sink.queue.get_nowait()
            self.assertEqual(event["transport"], "tcp")
            self.assertEqual(event["protocol"], protocol)
            self.assertNotIn("password", event)


@unittest.skipIf(services.paramiko is None, "Paramiko is not installed")
class SSHTests(unittest.TestCase):
    def test_binary_submission_is_reported_as_failed_login(self):
        events = []
        service = {"protocol": "ssh", "port": 22, "username": "demo", "password": "valid-\ufffd"}
        ssh = services._SSHDecoy(service, ("127.0.0.1", 1024), events.append)
        self.assertEqual(ssh.check_auth_password("demo", b"valid-\xff"), services.paramiko.AUTH_FAILED)
        self.assertEqual(events[0]["status"], "failed")
        self.assertEqual(events[0]["login"], "demo")
        self.assertNotIn("password", events[0])
