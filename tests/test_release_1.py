"""Public behavior added in 1.0 / Проверки поведения версии 1.0."""
import asyncio
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, AsyncMock, Mock

from honeypot import runtime, services, tui
from honeypot.config import load, save, validate
from honeypot.__main__ import main
import runpy
_dashboard = runpy.run_path("deploy/monitoring/provision.py")["_dashboard"]


class ReleaseTests(unittest.TestCase):
    def test_action_menu_precedes_decoys_and_save_does_not_print_routes(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "decoys.json"
            config = load(Path("tests/decoys.json"))
            config.update(network_mode="routed", interface="eth0")
            save(path, config)
            calls = []
            class UI:
                def __init__(self, win, language): self.language = language
                def menu(self, title, labels, **opts):
                    calls.append(list(labels))
                    if opts.get("main"):
                        assert "Save" in labels, labels
                        return labels.index("Save")
                    return labels.index("Save and exit")
            with patch.object(tui, "Screen", UI), patch.object(tui.curses,"wrapper",lambda f: f(None)), \
                 patch.object(tui,"choose_network",side_effect=lambda u,c,p:c), \
                 patch("honeypot.topology.routed_link"), patch("honeypot.topology.route_guide") as guide, \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                tui.edit(path)
            self.assertEqual(calls[0][:4], ["Virtual interfaces","Manage networks","Network settings","Add honeypot"])
            self.assertTrue(calls[0][4].startswith("Language:"))
            self.assertEqual(calls[0][6:9], ["SSH tunnel","Save","Exit"])
            self.assertTrue(calls[0][9].startswith(config["hosts"][0]["ip"]))
            guide.assert_not_called()
            self.assertEqual(out.getvalue(),"")
    def test_empty_apply_emits_inventory_reset_with_my_sensor_id(self):
        cfg = load(Path("deploy/default.json"))
        cfg["sensor_id"] = "lab-a"
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"cfg"; save(path,cfg)
            with patch("sys.argv",["honeypot","--config",str(path),"run"]), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(),0)
            rows=[json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([(r["sensor_id"],r["action"]) for r in rows],[("lab-a","inventory_reset")])
        self.assertGreater(rows[0]["inventory_ts"],0)
    def test_parent_resets_once_before_execution_but_worker_does_not(self):
        class ExecCalled(Exception):
            pass
        cfg = load(Path("tests/decoys.json"))
        for mode, command, user, expected in [
            ("existing", "run", True, 1),
            ("ipvlan", "run", True, 1),
            ("existing", "_run-in-namespace", False, 0),
        ]:
            with self.subTest(mode=mode, command=command), tempfile.TemporaryDirectory() as d:
                path = Path(d) / "config"
                save(path, {**cfg, "network_mode": mode, "interface":"eth0"})
                args = ["honeypot", "--config", str(path)] + (["--service-user","honeypot"] if user else []) + [command]
                with patch("sys.argv",args), patch("honeypot.runtime.inventory_reset") as reset, \
                     patch("honeypot.runtime.run",new_callable=AsyncMock), \
                     patch("honeypot.workers.supervise",new_callable=AsyncMock), \
                     patch("os.execvp",side_effect=ExecCalled):
                    try:
                        self.assertEqual(main(),0)
                    except ExecCalled:
                        pass
                    self.assertEqual(reset.call_count,expected)
    def test_remote_setup_restarts_active_sensor_on_id_change(self):
        from honeypot import setup
        cfg = {**load(Path("deploy/default.json")), "sensor_id":"old"}
        settings = {"enabled":True,"local_port":13100}
        with patch.object(setup, "load", return_value=cfg), patch.object(setup,"save"), \
             patch.object(setup, "_prompt", return_value="new"), \
             patch.object(setup, "_remote_settings", return_value=settings), \
             patch.object(setup, "apply_delivery"), patch.object(setup,"_wait_ready",return_value=True), \
             patch("os.geteuid", return_value=0), patch.object(setup.subprocess, "run", return_value=Mock(returncode=0)) as run, \
             contextlib.redirect_stdout(io.StringIO()):
            setup.configure(setup.DEFAULT_PATH, remote=True)
        run.assert_any_call(["systemctl","restart","honeypot"],check=True)
    def test_events_distinguish_sensors_even_when_address_and_hostname_match(self):
        host = {"ip": "192.0.2.2", "hostname": "duplicate", "os": "linux"}
        ids = []
        for sensor in ("east", "west"):
            sink = runtime.EventSink(False, sensor)
            sink.put(host, {"protocol": "http", "action": "request", "port": 1002})
            ids.append(sink.queue.get_nowait()["sensor_id"])
        self.assertEqual(ids, ["east", "west"])

    def test_sensor_id_cli_round_trip_and_dashboard_selector(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config"
            save(path, load(Path("deploy/default.json")))
            for suffix in (["--set-id", "branch-2"], []):
                with patch("sys.argv", ["honeypot", "--config", str(path), "sensor-id", *suffix]), \
                     contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(), 0)
                    self.assertEqual(out.getvalue().strip(), "branch-2")
        dashboard = _dashboard()
        self.assertEqual(dashboard["templating"]["list"][0]["name"], "sensor")
        for panel in dashboard["panels"]:
            self.assertIn('sensor_id=~"${sensor:regex}"', panel["targets"][0]["expr"])
    def test_dashboard_source_ip_event_graph(self):
        panels = _dashboard()["panels"]
        graph = next((p for p in panels if p["id"] == 5), None)
        self.assertIsNotNone(graph)
        self.assertEqual(graph["type"], "timeseries")
        target = graph["targets"][0]
        self.assertEqual(target["legendFormat"], "{{source_ip}}")
        self.assertIn("sum by (source_ip)", target["expr"])
        self.assertIn('source_ip!=""', target["expr"])
        self.assertIn('protocol!="inventory"', target["expr"])
        self.assertIn('sensor_id=~"${sensor:regex}"', target["expr"])
        self.assertIn("[$__interval]", target["expr"])
        self.assertEqual(target["queryType"], "range")
        self.assertEqual(len({p["id"] for p in panels}), len(panels))
        for a in panels:
            for b in panels:
                if a["id"] >= b["id"]:
                    continue
                x, y = a["gridPos"], b["gridPos"]
                self.assertTrue(x["x"]+x["w"] <= y["x"] or y["x"]+y["w"] <= x["x"]
                                or x["y"]+x["h"] <= y["y"] or y["y"]+y["h"] <= x["y"])

    def test_invalid_sensor_identifier_rejected(self):
        with self.assertRaises(ValueError):
            validate({**load(Path("deploy/default.json")),"sensor_id":"two sensors\n"})
    def test_dashboard_suppresses_pre_reset_rows_per_sensor(self):
        q = _dashboard()["panels"][2]["targets"][0]["expr"]
        self.assertIn('action="inventory_reset"',q)
        self.assertIn('action!="inventory_reset"',q)
        self.assertIn('on (inv_sensor)',q)
    def test_configured_numeric_ssh_version_uses_persona(self):
        self.assertEqual(services.display_version("windows","ssh","9.8"),"OpenSSH_for_Windows_9.8")
        self.assertEqual(services.display_version("linux","ssh","OpenSSH_9.6p1 Ubuntu"),"OpenSSH_9.6p1")
        self.assertEqual(services.display_version("linux","ssh","9.6p1"),"OpenSSH_9.6p1")
        self.assertEqual(services.display_version("linux","ssh","Other_1.2 distro"),"Other_1.2 distro")


class WireTests(unittest.IsolatedAsyncioTestCase):
    async def test_unauthed_http10_reports_product_version_but_not_page(self):
        h={"hostname":"win","ip":"127.0.0.1","os":"windows"}
        s={"port":0,"protocol":"http","version":"10.0","username":"u","password":"p"}
        server=services.TCPListener(services._http,h,s,lambda e:None)
        await server.start()
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        reader,writer=await asyncio.open_connection(h["ip"],server.server.sockets[0].getsockname()[1])
        writer.write(b"GET / HTTP/1.0\r\n\r\n")
        await writer.drain()
        reply=await asyncio.wait_for(reader.read(),2)
        writer.close(); await writer.wait_closed()
        self.assertIn(b"HTTP/1.1 401", reply)
        self.assertIn(b"Server: Microsoft-IIS/10.0\r\n",reply)
        self.assertTrue(reply.endswith(b"\r\n\r\n"))
