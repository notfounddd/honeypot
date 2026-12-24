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
        self.config = json.loads(Path("tests/decoys.json").read_text())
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

    def test_existing_subnet_only_routes_reserved_hosts(self):
        from honeypot.topology import route_guide
        self.config["route_scope"] = "hosts"
        self.routes.append(dict(dst="10.77.31.0/24", gateway="172.16.169.2"))
        with patch("honeypot.topology.ip", side_effect=[
                SimpleNamespace(stdout=json.dumps(data)) for data in (self.links, self.routes)]):
            guide = route_guide(validate(self.config))
        self.assertIn("/ip route add dst-address=10.77.31.2/32 gateway=172.16.169.131", guide)
        self.assertIn("sudo ip route add 10.77.31.3/32 via 172.16.169.131", guide)
        self.assertNotIn("10.77.31.0/29", guide)
        self.assertIn("172.16.169.2", guide)

    def test_dedicated_subnet_no_known_gateway(self):
        from honeypot.topology import route_guide, _lan_rules
        self.config.update(route_scope="subnet", language="ru")
        with patch("honeypot.topology.ip", side_effect=[
                SimpleNamespace(stdout=json.dumps(data)) for data in (self.links, [])]):
            guide = route_guide(validate(self.config))
        self.assertIn("dst-address=10.77.31.0/29 gateway=172.16.169.131", guide)
        self.assertIn("Cannot determine a unique router address", guide)
        self.assertIn("transit ip daddr 10.77.31.0/29 drop", _lan_rules(self.config, "test"))
        self.assertNotIn("/32", guide)
