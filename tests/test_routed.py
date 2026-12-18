import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from honeypot.config import validate
from honeypot.topology import dhcp_config
from deploy.dhcp_apply import render


class RoutedTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(Path("deploy/example.json").read_text())
        self.config.update(network_mode="routed", interface="ens33")
        self.links = [dict(ifname="ens33", flags=["UP"], addr_info=[
            dict(local="172.16.169.131", prefixlen=24, scope="global")])]
        self.routes = [dict(dst="default", dev="ens33", gateway="172.16.169.2")]

    def export(self):
        with patch("honeypot.topology.ip", side_effect=[
                SimpleNamespace(stdout=json.dumps(data)) for data in (self.links, self.routes)]):
            return dhcp_config(validate(self.config))

    def test_routes(self):
        line = self.export()
        self.assertEqual(line, "dhcp-option=option:classless-static-route,"
                         "10.77.31.2/32,172.16.169.131,10.77.31.3/32,172.16.169.131,0.0.0.0/0,172.16.169.2")
        self.assertIn("tag:hpclient,", render(line, "02:00:00:00:00:01"))
        with self.assertRaises(ValueError):
            render(line + "\nport=42", "02:00:00:00:00:01")

    def test_overlap(self):
        self.routes.append(dict(dst="10.77.31.0/24"))
        with self.assertRaises(ValueError):
            self.export()

    def test_gateway_required(self):
        self.routes.clear()
        with self.assertRaises(ValueError):
            self.export()

    def test_invalid_host(self):
        self.config["hosts"][0]["ip"] = "10.77.32.2"
        with self.assertRaises(ValueError):
            self.export()
