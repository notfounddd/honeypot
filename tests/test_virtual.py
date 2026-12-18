import unittest
from unittest.mock import patch

from honeypot import virtual


class VirtualTests(unittest.TestCase):
    def test_namespace_uses_address(self):
        self.assertEqual(virtual.namespace({"ip": "10.77.31.2"}), "hpv-0a4d1f02")

    def test_rules_restrict_new_outbound_and_ipv6(self):
        rules = virtual._rules({"services": [{"port": 22}, {"port": 80}]})
        self.assertIn("table inet honeypot", rules)
        self.assertIn("hook output priority 0; policy drop", rules)
        self.assertIn("ct state established,related accept", rules)
        self.assertIn("tcp dport { 22, 80 }", rules)
        self.assertNotIn("ip6", rules)

    def test_rejects_outside_and_assigned_addresses(self):
        link = {"address": "192.168.10.5/24", "network": "192.168.10.0/24", "gateway": "192.168.10.1"}
        config = {"network_mode": "ipvlan", "interface": "eth0", "hosts": [{"ip": "192.168.10.7"}]}
        assigned = [{"addr_info": [{"local": "192.168.10.7"}]}]
        with patch.object(virtual, "inspect_link", return_value=link), patch.object(virtual, "_json", return_value=assigned):
            with self.assertRaises(ValueError):
                virtual.validate_link(config)
            config["hosts"][0]["ip"] = "10.77.31.2"
            with self.assertRaises(ValueError):
                virtual.validate_link(config)

    def test_available_address(self):
        link = {"address": "192.168.10.5/24", "network": "192.168.10.0/24", "gateway": "192.168.10.1"}
        config = {"network_mode": "macvlan", "interface": "eth0", "hosts": [{"ip": "192.168.10.7"}]}
        with patch.object(virtual, "inspect_link", return_value=link), patch.object(virtual, "_json", return_value=[]):
            self.assertEqual(virtual.validate_link(config), link)
