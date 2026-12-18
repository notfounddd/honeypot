import unittest
from pathlib import Path
from unittest.mock import patch

from honeypot.config import load, validate
from honeypot.topology import network_up, dhcp_config, route_guide


class EmptyInstallTests(unittest.TestCase):
    def test_empty_install(self):
        config = load(Path("deploy/default.json"))
        self.assertEqual(config["hosts"], [])
        with patch("honeypot.topology.network_down") as cleanup, patch("honeypot.topology.namespace_up") as start:
            network_up(config)
            cleanup.assert_called_once()
            start.assert_not_called()

    def test_remove_last_decoy(self):
        config = load(Path("tests/decoys.json"))
        config.update(network_mode="routed", interface="eth0", hosts=[])
        validate(config)
        for export in (dhcp_config, route_guide):
            with self.assertRaisesRegex(ValueError, "No decoys"):
                export(config)
