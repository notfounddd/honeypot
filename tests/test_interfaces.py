import unittest
from unittest.mock import patch

from honeypot import interfaces as links


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.record = dict(id="a" * 32, name="hpv0", kind="vlan", parent="eth0",
                           vlan=100, address="192.0.2.10/24")
        self.parent = dict(ifname="eth0", link_type="ether", flags=["UP"], addr_info=[])

    def test_validation(self):
        links._validate(self.record, [self.parent])
        for changes in ({"vlan": 4095}, {"name": "../eth0"}, {"address": "192.0.2.0/24"},
                        {"address": "192.0.2.10"}, {"parent": "missing"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                links._validate({**self.record, **changes}, [self.parent])

    def test_never_overwrites_existing_link(self):
        with patch.object(links, "links", return_value=[self.parent, {"ifname": "hpv0"}]), \
             patch.object(links, "_ip") as command:
            with self.assertRaises(ValueError):
                links._ensure(self.record)
            command.assert_not_called()

    def test_create_rolls_back_on_address_failure(self):
        with patch.object(links, "links", return_value=[self.parent]), \
             patch.object(links, "_ip", side_effect=["", "", RuntimeError("failed"), ""]) as command:
            with self.assertRaises(RuntimeError):
                links._ensure(self.record)
            self.assertEqual(command.call_args.args, ("link", "delete", "dev", "hpv0"))

    def test_remove_protects_parent(self):
        child = {**self.record, "name": "hpv1", "parent": "hpv0"}
        with patch.object(links.os, "geteuid", return_value=0, create=True), \
             patch.object(links, "load", return_value=[self.record, child]), \
             patch.object(links, "_save") as save:
            with self.assertRaises(ValueError):
                links.remove("hpv0")
            save.assert_not_called()

    def test_existing_owned_link_is_idempotent(self):
        owned = dict(ifname="hpv0", ifalias=links._alias(self.record), flags=["UP"],
                     linkinfo={"info_kind": "vlan"},
                     addr_info=[{"local": "192.0.2.10", "prefixlen": 24}])
        with patch.object(links, "links", return_value=[self.parent, owned]), \
             patch.object(links, "_ip") as command:
            self.assertFalse(links._ensure(self.record))
            command.assert_not_called()
