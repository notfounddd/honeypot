import argparse
import asyncio
import logging
import subprocess
import os
import sys
from pathlib import Path

from .config import DEFAULT_PATH, load, save


def main():
    parser = argparse.ArgumentParser(description="Configure and run Linux honeypots")
    parser.add_argument("--config", type=Path, default=DEFAULT_PATH)
    parser.add_argument("--json", action="store_true", help="Return machine-readable output for doctor")
    parser.add_argument("--service-user", help=argparse.SUPPRESS)
    parser.add_argument("command", choices=["sensor-id", "routes", "dhcp-config", "tui", "check", "collector-apply", "tunnel-keygen",
                                           "tunnel-run", "setup-local", "setup-remote", "doctor",
                                           "run", "network-up", "network-down", "interfaces-up", "_run-in-namespace", "_run-group"])
    parser.add_argument("--decoy-ip", help=argparse.SUPPRESS)
    parser.add_argument("--network-id", help="Select a network for DHCP configuration", default=None)
    parser.add_argument("--set-id", metavar="ID", help="Set a unique stable sensor ID (sensor-id only)")
    args = parser.parse_args()
    if args.set_id is not None and args.command != "sensor-id":
        parser.error("--set-id applies only to sensor-id")
    if args.json and args.command != "doctor":
        parser.error("--json applies only to doctor")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.command == "doctor":
            from .doctor import run
            return run(args.config, as_json=args.json)
        if args.command == "tui":
            from .tui import edit
            edit(args.config)
            return 0
        if args.command == "interfaces-up":
            from .interfaces import up
            up()
            return 0
        if args.command == "network-down":
            from .topology import network_down
            network_down()
            return 0
        if args.command == "collector-apply":
            from .collector import apply_delivery
            config = {} if args.config == DEFAULT_PATH and not args.config.exists() else load(args.config)
            apply_delivery(config)
            return 0
        if args.command in ("tunnel-keygen", "tunnel-run"):
            from . import tunnel
            (tunnel.keygen if args.command == "tunnel-keygen" else tunnel.run)()
            return 0
        if args.command in ("setup-local", "setup-remote"):
            from .setup import configure
            configure(args.config, remote=args.command == "setup-remote")
            return 0
        config = load(args.config)
        if args.command == "sensor-id":
            from .runtime import sensor_identity
            if args.set_id is not None:
                config["sensor_id"] = args.set_id
                save(args.config, config)
                print("Apply the ID to running decoys: sudo systemctl restart honeypot", file=sys.stderr)
            print(sensor_identity(config))
            return 0
        if args.command == "run":
            # Parent only. Empty deployments also invalidate their previous inventory.
            from .runtime import inventory_reset
            inventory_reset(config)
        if config["network_mode"] == "multi":
            from . import networks
            groups = networks.groups(config)
            if args.command == "_run-group":
                group = next(g for g in groups if g["network_id"] == args.network_id)
                if group["network_mode"] not in ("lan", "routed") or os.geteuid() == 0:
                    raise ValueError("Expected an unprivileged LAN worker")
                from .runtime import run
                asyncio.run(run({**group, "network_mode": "lan", "_virtual": True, "resolve_hostname": False}))
                return 0
            if args.command == "_run-in-namespace":
                from .workers import worker_config
                from .virtual import MODES
                group = next(g for g in groups if any(h["ip"] == args.decoy_ip for h in g["hosts"]))
                if group["network_mode"] not in MODES:
                    raise ValueError("Expected a virtual network decoy")
                from .runtime import run
                asyncio.run(run(worker_config(group, args.decoy_ip)))
                return 0
            if args.command == "routes":
                from .topology import route_guide
                for group in groups:
                    if group["network_mode"] in ("routed", "lan") and group["hosts"]:
                        guide = route_guide(group, replacing_isolated=True)
                        if guide:
                            print(f"# Network ID: {group['network_id']}\n{guide}")
                return 0
            if args.command == "dhcp-config":
                from .topology import dhcp_config
                routed = [g for g in groups if g["network_mode"] == "routed" and g["hosts"]
                          and (not args.network_id or g["network_id"] == args.network_id)]
                if len(routed) != 1:
                    raise ValueError("Select one routed network with --network-id: " +
                                     ", ".join(g["network_name"] + "=" + g["network_id"] for g in routed))
                print(dhcp_config(routed[0]))
                return 0
            if args.command == "run" and config["hosts"]:
                from .workers import supervise_networks
                asyncio.run(supervise_networks(config, args.config.resolve(), args.service_user or "honeypot"))
                return 0
        if args.command == "run" and not config["hosts"]:
            logging.info("No decoys configured. Use sudo honeypot tui to add one and restart.")
            if not args.service_user:
                return 0
            # Keep systemd active without opening sockets or retaining network capabilities.
            import pwd
            account = pwd.getpwnam(args.service_user)
            os.execlp("setpriv", "setpriv", "--reuid", str(account.pw_uid), "--regid", str(account.pw_gid),
                      "--clear-groups", "--no-new-privs", "--bounding-set=-all", "sleep", "infinity")
        if config["network_mode"] in ("ipvlan", "macvlan"):
            if args.command == "run":
                from .workers import supervise
                asyncio.run(supervise(config, args.config.resolve(), args.service_user or "honeypot"))
                return 0
            if args.command == "_run-in-namespace":
                from .workers import worker_config
                config = worker_config(config, args.decoy_ip)
        if args.command == "routes":
            from .topology import route_guide
            print(route_guide(config))
        elif args.command == "dhcp-config":
            from .topology import dhcp_config
            print(dhcp_config(config))
        elif args.command == "check":
            print(f"Configuration valid: {len(config['hosts'])} honeypots")
        elif args.command == "network-up":
            from .topology import network_up
            network_up(config)
        elif args.command == "run" and (args.service_user or config["network_mode"] == "isolated"):
            command = [sys.executable, "-m", "honeypot", "--config",
                       str(args.config.resolve()), "_run-in-namespace"]
            if args.service_user:
                capabilities = "-all,+net_raw,+net_bind_service"
                if config["network_mode"] == "managed":
                    capabilities += ",+net_admin"
                command = ["setpriv", "--reuid", args.service_user, "--regid", args.service_user,
                           "--clear-groups", "--no-new-privs", f"--bounding-set={capabilities}",
                           f"--inh-caps={capabilities}", f"--ambient-caps={capabilities}", *command]
            if config["network_mode"] == "isolated":
                from .topology import enter_namespace
                enter_namespace(command)
            os.execvp(command[0], command)
        else:
            from .runtime import run
            asyncio.run(run(config))
    except (EOFError, KeyboardInterrupt):
        logging.error("Setup cancelled")
        return 130
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        logging.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
