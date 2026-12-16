"""Compatibility entry point for the standalone Grafana provisioning generator."""

import runpy
from pathlib import Path


if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).with_name("monitoring") / "provision.py"), run_name="__main__")
