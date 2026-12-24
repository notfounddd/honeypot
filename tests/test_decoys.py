import asyncio
import smtplib
import unittest
from contextlib import asynccontextmanager

from honeypot.decoys import redis, smtp


@asynccontextmanager
async def endpoint(handler, service):
    events = []
    host = {"hostname": "test-host", "os": "linux"}

    async def accept(reader, writer):
        try:
            await handler(reader, writer, host, service, events.append)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass  # The production TCPListener also accepts a peer closing mid-dialogue.
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(accept, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], events
    finally:
        server.close()
        await server.wait_closed()


def frame(*arguments):
    result = f"*{len(arguments)}\r\n".encode()
    for argument in arguments:
        result += f"${len(argument)}\r\n".encode() + argument + b"\r\n"
    return result


async def exchange(reader, writer, request, size=None):
    writer.write(request)
    await writer.drain()
    if size is None:
        return await asyncio.wait_for(reader.readline(), 2)
    return await asyncio.wait_for(reader.readexactly(size), 2)


class RedisTests(unittest.IsolatedAsyncioTestCase):
    async def test_anonymous_commands_and_private_event_data(self):
        service = {"protocol": "redis", "port": 6379, "version": "7.2.4"}
        async with endpoint(redis, service) as (port, events):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            self.assertEqual(await exchange(reader, writer, frame(b"PING")), b"+PONG\r\n")
            self.assertEqual(await exchange(reader, writer, b"PING\r\n"), b"+PONG\r\n")
            expected = b"$6\r\nsecret\r\n"
            self.assertEqual(await exchange(reader, writer, frame(b"ECHO", b"secret"), len(expected)), expected)
            self.assertEqual(await exchange(reader, writer, frame(b"SET", b"private", b"value")),
                             b"-ERR unsupported command or arguments\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"QUIT")), b"+OK\r\n")
            writer.close()
            await writer.wait_closed()
        self.assertEqual([event["method"] for event in events], ["PING", "PING", "ECHO", "OTHER", "QUIT"])
        self.assertNotIn("secret", repr(events))
        self.assertNotIn("private", repr(events))
        self.assertNotIn("value", repr(events))

    async def test_authentication_and_hello(self):
        service = {"protocol": "redis", "port": 6379, "version": "7.2.4",
                   "username": "default", "password": "correct-password"}
        async with endpoint(redis, service) as (port, events):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            self.assertEqual(await exchange(reader, writer, frame(b"PING")),
                             b"-NOAUTH Authentication required.\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"AUTH", b"bad-password")),
                             b"-WRONGPASS invalid username-password pair\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"AUTH", b"correct-password")), b"+OK\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"AUTH", b"bad-password")),
                             b"-WRONGPASS invalid username-password pair\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"PING")), b"+PONG\r\n")
            writer.write(frame(b"HELLO", b"3"))
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readline(), 2), b"%6\r\n")
            # The next command is handled after the complete HELLO response.
            writer.write(frame(b"QUIT"))
            await writer.drain()
            await asyncio.wait_for(reader.read(), 2)
            writer.close()
            await writer.wait_closed()
        logins = [event for event in events if event["action"] == "login"]
        self.assertEqual([(event["login"], event["status"]) for event in logins],
                         [("default", "failed"), ("default", "success"), ("default", "failed")])
        self.assertNotIn("bad-password", repr(events))
        self.assertNotIn("correct-password", repr(events))

    async def test_invalid_hello_does_not_authenticate(self):
        service = {"protocol": "redis", "port": 6379, "username": "default", "password": "secret"}
        async with endpoint(redis, service) as (port, events):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            self.assertEqual(await exchange(reader, writer, frame(b"HELLO", b"4", b"AUTH", b"default", b"secret")),
                             b"-ERR syntax error in HELLO\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"PING")), b"-NOAUTH Authentication required.\r\n")
            writer.close()
            await writer.wait_closed()
        self.assertFalse(any(event["action"] == "login" for event in events))

    async def test_failed_auth_keeps_anonymous_access(self):
        service = {"protocol": "redis", "port": 6379}
        async with endpoint(redis, service) as (port, events):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            self.assertEqual(await exchange(reader, writer, frame(b"AUTH", b"wrong")),
                             b"-WRONGPASS invalid username-password pair\r\n")
            self.assertEqual(await exchange(reader, writer, frame(b"PING")), b"+PONG\r\n")
            writer.close()
            await writer.wait_closed()

    async def test_oversized_frame_is_closed(self):
        service = {"protocol": "redis", "port": 6379}
        async with endpoint(redis, service) as (port, events):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"*1\r\n$9999\r\n")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
            writer.close()
            await writer.wait_closed()
        self.assertEqual(events, [])

    async def test_malformed_frames_are_closed(self):
        service = {"protocol": "redis", "port": 6379}
        async with endpoint(redis, service) as (port, events):
            for request in (b"*17\r\n", b"*1\n$4\r\nPING\r\n", b"*1\r\n$4\r\nPINGxx"):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(request)
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
                writer.close()
                await writer.wait_closed()
        self.assertEqual(events, [])


class SmtpTests(unittest.IsolatedAsyncioTestCase):
    async def test_greeting_and_relay_rejection(self):
        service = {"protocol": "smtp", "port": 25, "version": "Postfix"}
        async with endpoint(smtp, service) as (port, events):
            def client():
                with smtplib.SMTP("127.0.0.1", port, timeout=2) as connection:
                    self.assertEqual(connection.ehlo()[0], 250)
                    self.assertNotIn("auth", connection.esmtp_features)
                    self.assertEqual(connection.noop()[0], 250)
                    self.assertEqual(connection.mail("sender@example.test")[0], 250)
                    self.assertEqual(connection.rcpt("recipient@example.test")[0], 550)
                    self.assertEqual(connection.docmd("DATA")[0], 554)
                    self.assertEqual(connection.docmd("AUTH", "secret-token")[0], 502)
                    self.assertEqual(connection.docmd("UNKNOWN-SECRET")[0], 502)

            await asyncio.to_thread(client)
        methods = [event["method"] for event in events]
        self.assertEqual(methods, ["EHLO", "NOOP", "MAIL", "RCPT", "DATA", "AUTH", "OTHER", "QUIT"])
        self.assertNotIn("secret-token", repr(events))
        self.assertNotIn("sender@example.test", repr(events))
        self.assertNotIn("recipient@example.test", repr(events))
        self.assertNotIn("UNKNOWN-SECRET", repr(events))
        statuses = {event["method"]: event["status"] for event in events}
        self.assertEqual(statuses["MAIL"], "observed")
        for method in ("RCPT", "DATA", "AUTH", "OTHER"):
            self.assertEqual(statuses[method], "rejected")



class IdentificationWireTests(unittest.IsolatedAsyncioTestCase):
    async def test_greetings(self):
        from honeypot.services import _ftp, _telnet
        for handler, protocol, version, prefix in [
            (_ftp,"ftp","vsFTPd 3.0.5",b"220 (vsFTPd 3.0.5)\r\n"),
            (smtp,"smtp","Postfix",b"220 test-host ESMTP Postfix\r\n"),
            (_telnet,"telnet","Ubuntu",b"\xff\xfb\x03"),
        ]:
            async with endpoint(handler, {"protocol":protocol,"port":999,"version":version}) as (p, _):
                rd,wr=await asyncio.open_connection("127.0.0.1",p)
                try:
                    got=await asyncio.wait_for(rd.readexactly(len(prefix)),2)
                finally:
                    wr.close(); await wr.wait_closed()
                self.assertEqual(got,prefix)
    async def test_redis_arity_is_not_an_authentication_bypass(self):
        async with endpoint(redis, {"protocol":"redis","port":1002,"version":"7.4.0",
                            "username":"demo","password":"testing"}) as (p, events):
            rd,wr=await asyncio.open_connection("127.0.0.1",p)
            try:
                self.assertEqual(await exchange(rd,wr,b"GET / HTTP/1.0\r\n"),b"-ERR wrong number of arguments for 'get' command\r\n")
                self.assertEqual(await exchange(rd,wr,b"INFO\r\n"),b"-NOAUTH Authentication required.\r\n")
                self.assertEqual(await exchange(rd,wr,b"GET key\r\n"),b"-NOAUTH Authentication required.\r\n")
            finally:
                wr.close(); await wr.wait_closed()

    async def test_telnet_option_replies_are_not_part_of_credentials(self):
        from honeypot.services import _telnet
        service = {"protocol":"telnet","port":999,"version":"test","username":"demo","password":"testing"}
        async with endpoint(_telnet, service) as (port, events):
            rd,wr=await asyncio.open_connection("127.0.0.1",port)
            try:
                await asyncio.wait_for(rd.readuntil(b"login: "),2)
                # Acknowledge SGA, then send an unsolicited suboption (never recorded).
                wr.write(b"\xff\xfd\x03\xff\xfa\x18SECRET\n\xff\xf0demo\r\n")
                await wr.drain()
                await asyncio.wait_for(rd.readuntil(b"Password: "),2)
                wr.write(b"testing\r\n"); await wr.drain()
                self.assertIn(b"Last login:", await asyncio.wait_for(rd.read(),2))
                self.assertEqual(events[-1]["login"], "demo")
                self.assertNotIn("SECRET",repr(events))
                self.assertNotIn("testing",repr(events))
            finally:
                wr.close(); await wr.wait_closed()

    async def test_redis_info_displays_version_only_after_auth(self):
        for protected in (False,True):
            svc = {"protocol":"redis","port":1002,"version":"7.4.0"}
            if protected:
                svc.update(username="demo",password="testing")
            async with endpoint(redis,svc) as (port,events):
                rd,wr=await asyncio.open_connection("127.0.0.1",port)
                try:
                    if protected:
                        self.assertEqual(await exchange(rd,wr,frame(b"INFO")),b"-NOAUTH Authentication required.\r\n")
                        self.assertEqual(await exchange(rd,wr,frame(b"AUTH",b"demo",b"testing")),b"+OK\r\n")
                    header=await exchange(rd,wr,frame(b"INFO"))
                    self.assertTrue(header.startswith(b"$"))
                    self.assertIn(b"redis_version:7.4.0\r\n",await rd.readexactly(int(header[1:])+2))
                finally:
                    wr.close(); await wr.wait_closed()


if __name__ == "__main__":
    unittest.main()
