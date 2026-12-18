import json
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

try:
    import curses
except ImportError:
    # The tests exercise menu logic without creating a curses window on Windows.
    sys.modules["curses"] = ModuleType("curses")
    try:
        from honeypot.tui import choose_network, edit_network, virtual_interface, host_batch
    finally:
        del sys.modules["curses"]
else:
    from honeypot.tui import choose_network, edit_network, virtual_interface, host_batch


class VirtualInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.module = ModuleType("honeypot.virtual")
        self.module.inspect_link = Mock(return_value={
            "address": "172.16.169.131/24",
            "network": "172.16.169.0/24",
            "gateway": "172.16.169.2",
        })
        self.modules = patch.dict(sys.modules, {"honeypot.virtual": self.module})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        self.links = [
            {"ifname": "lo", "flags": ["UP", "LOOPBACK"], "link_type": "loopback"},
            {"ifname": "eth0", "flags": ["UP"], "link_type": "ether",
             "addr_info": [{"scope": "global"}]},
            {"ifname": "eth1", "flags": ["UP"], "link_type": "ether",
             "addr_info": [{"scope": "global"}]},
            {"ifname": "down0", "flags": [], "link_type": "ether",
             "addr_info": [{"scope": "global"}]},
            {"ifname": "hp-demo", "flags": ["UP"], "link_type": "ether",
             "addr_info": []},
        ]

    def test_local_network_uses_ipvlan_without_mode_prompt(self):
        ui = SimpleNamespace(language="ru", menu=Mock(side_effect=[0, 0, 0]))
        with patch("honeypot.tui.virtual_interface", return_value="eth0"):
            result = choose_network(ui, {"network_mode": "isolated", "hosts": []})
        self.assertEqual(result["network_mode"], "ipvlan")
        self.assertEqual(result["interface"], "eth0")
        self.assertNotIn("MACVLAN", str(ui.menu.call_args_list))

    def test_advanced_macvlan_and_keep_settings(self):
        ui = SimpleNamespace(language="en", menu=Mock(side_effect=[4, 1, 0, 0, 3]))
        with patch("honeypot.tui.virtual_interface", return_value="eth0"):
            config = choose_network(ui, {"network_mode": "isolated", "hosts": []})
        self.assertEqual(config["network_mode"], "macvlan")
        self.assertIs(choose_network(ui, config), config)

    def test_batch(self):
        host = {"ip": "192.0.2.5", "hostname": "web"}
        self.assertEqual(host_batch(host, 2)[1], {"ip": "192.0.2.6", "hostname": "web-2"})
        with self.assertRaises(ValueError):
            host_batch(host, 65)

    def test_selects_active_interface_and_shows_details(self):
        ui = SimpleNamespace(language="en", menu=Mock(side_effect=[0, 4]))
        with patch("honeypot.tui.subprocess.run",
                   return_value=SimpleNamespace(stdout=json.dumps(self.links))):
            self.assertEqual(virtual_interface(ui, "eth1"), "eth1")
        self.module.inspect_link.assert_called_once_with("eth1")
        self.assertEqual(ui.menu.call_args_list[0].args[1], ["eth1", "eth0"])
        self.assertIn("Gateway: 172.16.169.2", ui.menu.call_args_list[1].args[1])

    def test_no_active_interface(self):
        ui = SimpleNamespace(language="ru", menu=Mock())
        with patch("honeypot.tui.subprocess.run",
                   return_value=SimpleNamespace(stdout=json.dumps(self.links[:1]))):
            with self.assertRaises(ValueError):
                virtual_interface(ui, "")
        ui.menu.assert_not_called()

    def test_virtual_modes_preserved(self):
        for choice, mode in enumerate(("ipvlan", "macvlan")):
            with self.subTest(mode=mode):
                ui = SimpleNamespace(language="en", menu=Mock(side_effect=[choice, 0, 4, 0, 0]))
                with patch("honeypot.tui.subprocess.run",
                           return_value=SimpleNamespace(stdout=json.dumps(self.links))):
                    result = edit_network(ui, {"network_mode": "lan", "interface": "eth1"})
                self.assertEqual(result["network_mode"], mode)
                self.assertEqual(result["interface"], "eth1")
                self.assertTrue(result["resolve_hostname"])
