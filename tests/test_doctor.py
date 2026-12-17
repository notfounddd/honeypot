import contextlib
import http.client
import io
import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from honeypot import collector, doctor, tunnel


def example_config():
    return {
        "network_mode": "isolated",
        "pool": "10.77.31.0/29",
        "hosts": [{
            "ip": "10.77.31.2", "hostname": "web", "os": "linux",
            "services": [{"protocol": "http", "port": 80, "version": "nginx",
                          "username": "demo", "password": "do-not-print-this"}],
        }],
    }


def systemctl(command, **kwargs):
    if command[1] == "show":
        return subprocess.CompletedProcess(command, 0, stdout="not-found\n", stderr="")
    return subprocess.CompletedProcess(command, 0, stdout="active\n", stderr="")


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.config_path = self.root / "config.json"
        self.config = example_config()
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")
        self.alloy_path = self.root / "config.alloy"
        self.alloy_path.write_text(
            collector.with_honeypot_block("", collector.render("http://127.0.0.1:3100")),
            encoding="utf-8",
        )
        self.applied_path = self.root / "tunnel.json"
        self.patches = [
            patch.object(collector, "ALLOY_CONFIG", self.alloy_path),
            patch.object(tunnel, "APPLIED", self.applied_path),
            patch.object(doctor.subprocess, "run", side_effect=systemctl),
            patch.object(doctor, "_get", return_value=(200, b"ready")),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def test_local_checks_and_json_output(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(doctor.run(self.config_path, as_json=True), 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["ok"])
        self.assertNotIn("do-not-print-this", output.getvalue())
        checks = {check["name"]: check for check in report["checks"]}
        self.assertEqual(checks["alloy_config"]["status"], "healthy")
        self.assertEqual(checks["grafana"]["status"], "skipped")

    def test_invalid_config_never_prints_values(self):
        self.config["hosts"][0]["ip"] = "sensitive-invalid-ip"
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(doctor.run(self.config_path, as_json=True), 1)
        self.assertNotIn("sensitive-invalid-ip", output.getvalue())
        self.assertNotIn("do-not-print-this", output.getvalue())
        self.config_path.write_text("null", encoding="utf-8")
        self.assertEqual(doctor.inspect(self.config_path)[0]["status"], "unhealthy")

    def test_bad_http_response_keeps_doctor_output_valid_and_redacted(self):
        output = io.StringIO()
        with patch.object(doctor, "_get", side_effect=http.client.BadStatusLine("peer-secret")):
            with contextlib.redirect_stdout(output):
                self.assertEqual(doctor.run(self.config_path, as_json=True), 1)
        report = json.loads(output.getvalue())
        self.assertNotIn("peer-secret", output.getvalue())
        self.assertEqual(next(c for c in report["checks"] if c["name"] == "loki")["status"], "unhealthy")

    def test_local_grafana_database_failure_is_informational(self):
        def loaded(command, **kwargs):
            output = "loaded\n" if command[1] == "show" else "active\n"
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        output = io.StringIO()
        with patch.object(doctor.subprocess, "run", side_effect=loaded):
            with patch.object(doctor, "_get", side_effect=[(200, b"ready"), (200, b'{"database":"error"}')]):
                with contextlib.redirect_stdout(output):
                    self.assertEqual(doctor.run(self.config_path, as_json=True), 0)
        result = json.loads(output.getvalue())
        self.assertTrue(result["ok"])
        self.assertEqual(result["checks"][-1]["status"], "unhealthy")
        self.assertFalse(result["checks"][-1]["required"])

    def test_remote_tunnel_checks_applied_destination(self):
        settings = {"enabled": True, "host": "monitor.example", "user": "sensor"}
        self.config["ssh_tunnel"] = settings
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")
        self.applied_path.write_text(json.dumps(settings), encoding="utf-8")
        self.alloy_path.write_text(
            collector.with_honeypot_block("", collector.render("http://127.0.0.1:13100")),
            encoding="utf-8",
        )
        with patch.object(doctor, "_get", return_value=(200, b"ready")) as get:
            checks = {check["name"]: check for check in doctor.inspect(self.config_path)}
        self.assertEqual(checks["tunnel_config"]["status"], "healthy")
        self.assertEqual(checks["honeypot-tunnel"]["status"], "healthy")
        self.assertEqual(checks["grafana"]["status"], "skipped")
        get.assert_called_once_with("http://127.0.0.1:13100/ready", 128)
        self.applied_path.write_text(json.dumps({**settings, "port": 2222}), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(doctor.run(self.config_path), 1)

    def test_wrong_alloy_block_and_inactive_service_fail(self):
        self.alloy_path.write_text("// unrelated configuration\n", encoding="utf-8")
        with patch.object(doctor.subprocess, "run",
                          return_value=subprocess.CompletedProcess([], 3, stdout="inactive\n")):
            checks = {check["name"]: check for check in doctor.inspect(self.config_path)}
        self.assertEqual(checks["alloy_config"]["status"], "unhealthy")
        self.assertEqual(checks["honeypot"]["status"], "unhealthy")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(doctor.run(self.config_path), 1)

    def test_ready_url_preserves_configured_prefix(self):
        self.assertEqual(
            doctor._ready_url({"loki_url": "https://monitor.example/loki/api/v1/push"}, None),
            "https://monitor.example/ready",
        )
        self.assertEqual(
            doctor._ready_url({"loki_url": "https://monitor.example/proxy"}, None),
            "https://monitor.example/proxy/ready",
        )

    def test_redirect_is_rejected(self):
        hits = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(302 if self.path == "/ready" else 200)
                self.send_header("Location", "/redirected")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with patch.object(doctor, "_get", wraps=_real_get):
            result = doctor._loki_ready({"loki_url": f"http://127.0.0.1:{server.server_port}"}, None)
        self.assertEqual(result["status"], "unhealthy")
        self.assertEqual(hits, ["/ready"])


_real_get = doctor._get


if __name__ == "__main__":
    unittest.main()
