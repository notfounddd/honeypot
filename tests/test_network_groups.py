import unittest
import json
from types import SimpleNamespace
from unittest.mock import patch

from honeypot.config import validate
from honeypot import networks, topology


def host(ip, name, network):
    return dict(ip=ip, hostname=name, os="linux", network_id=network,
                services=[dict(protocol="http", port=80, version="nginx")])


def sample():
    return {
        "network_mode": "multi",
        "networks": [
            dict(id="a" * 16, name="LAN", network_mode="ipvlan", interface="eth0"),
            dict(id="b" * 16, name="Servers", network_mode="routed", interface="eth0",
                 pool="192.168.50.0/24", route_scope="subnet"),
        ],
        "hosts": [host("192.168.10.101", "web-01", "a" * 16),
                  host("192.168.50.50", "web-02", "b" * 16)],
    }


class NetworkGroupTests(unittest.TestCase):
    def test_grouping_and_validation(self):
        config = validate(sample())
        groups = networks.groups(config)
        self.assertEqual([g["network_name"] for g in groups], ["LAN", "Servers"])
        self.assertEqual([g["hosts"][0]["ip"] for g in groups], ["192.168.10.101", "192.168.50.50"])
        config["hosts"][1]["network_id"] = "missing"
        with self.assertRaises(ValueError):
            validate(config)

    def test_duplicate_and_overlapping_pools_rejected(self):
        config = sample()
        config["hosts"][1]["hostname"] = "WEB-01"
        with self.assertRaises(ValueError):
            validate(config)
        config = sample()
        config["networks"].append(dict(id="c" * 16, name="Other", network_mode="routed",
                                       interface="eth0", pool="192.168.50.0/25"))
        with self.assertRaises(ValueError):
            validate(config)

    def test_legacy_migration_preserves_hosts(self):
        config = sample()
        group = networks.groups(config)[1]
        old = {k: v for k, v in group.items() if k not in ("network_id", "network_name")}
        old["hosts"] = [{k: v for k, v in group["hosts"][0].items() if k != "network_id"}]
        migrated = validate(networks.migrate(old))
        self.assertEqual(migrated["hosts"][0]["ip"], "192.168.50.50")
        self.assertEqual(migrated["networks"][0]["pool"], "192.168.50.0/24")

    def test_mixed_network_start_and_cleanup(self):
        with patch.object(topology, "network_down") as down, \
             patch("honeypot.virtual.up") as virtual_up, patch.object(topology, "lan_up_groups") as lan_up:
            topology.network_up(sample())
            self.assertEqual(virtual_up.call_args.args[0]["network_name"], "LAN")
            self.assertTrue(virtual_up.call_args.kwargs["append"])
            self.assertEqual(lan_up.call_args.args[0][0]["network_name"], "Servers")
            down.assert_called_once()
            lan_up.side_effect = RuntimeError("failed")
            with self.assertRaises(RuntimeError):
                topology.network_up(sample())
            self.assertEqual(down.call_count, 3)

    def test_parent_subnet_checks(self):
        info = dict(address="192.168.10.100/24", network="192.168.10.0/24", gateway="192.168.10.1")
        with patch("honeypot.virtual.inspect_link", return_value=info):
            networks.validate_parents(sample())
            config = sample()
            config["hosts"][0]["ip"] = "192.168.20.10"
            with self.assertRaises(ValueError):
                networks.validate_parents(config)

    def test_dummy_routes_use_reachable_sensor_address(self):
        def query(*args, **kwargs):
            if "link" in args:
                data = [{"linkinfo": {"info_kind": "dummy"}}]
            elif "route" in args:
                data = [{"gateway": "192.168.10.1", "dev": "eth0"}]
            else:
                data = [{"addr_info": [{"local": "192.168.10.100", "prefixlen": 24, "scope": "global"}]}]
            return SimpleNamespace(stdout=json.dumps(data))
        with patch.object(topology, "ip", side_effect=query):
            result = topology.route_guide(dict(network_mode="lan", interface="dummy12",
                                                hosts=[{"ip": "172.16.12.10"}]))
        self.assertIn("/ip route add dst-address=172.16.12.10/32 gateway=192.168.10.100", result)
