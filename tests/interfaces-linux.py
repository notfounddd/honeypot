"""Run only in the disposable network namespace used by virtual-linux.sh."""
from pathlib import Path
from tempfile import TemporaryDirectory

from honeypot import interfaces

with TemporaryDirectory() as directory:
    interfaces.DIRECTORY = Path(directory)
    interfaces.CONFIG = Path(directory) / "interfaces.json"
    interfaces.create("dummy", "hpv0", address="192.0.2.1/24")
    interfaces.create("vlan", "hpv1", parent="hpv0", vlan=100, address="198.51.100.1/24")
    interfaces.up()
    try:
        interfaces.remove("hpv0")
    except ValueError:
        pass
    else:
        raise AssertionError("A parent interface was removed")
    interfaces.remove("hpv1")
    interfaces.remove("hpv0")
    assert interfaces.load() == []
