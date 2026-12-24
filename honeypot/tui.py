import curses
import ipaddress
import json
import subprocess
import textwrap

from .config import (
    AUTH_OPTIONAL, AUTH_REQUIRED, DEFAULT_LOKI_URL, DEFAULT_PATH, PERSONAS, PORTS,
    load, loki_push_url, pool_addresses,
    save, validate, validate_tunnel,
)
from .i18n import DEFAULT_LANGUAGE, translate


class Cancel(Exception):
    pass


_CREDIT = "create by notddd"


class Screen:
    def __init__(self, window, language=DEFAULT_LANGUAGE):
        self.window = window
        self.language = language
        curses.curs_set(0)
        self.window.keypad(True)

    def put(self, row, value, attr=0):
        height, width = self.window.getmaxyx()
        if 0 <= row < height - 1 and width > 3:
            self.window.addnstr(row, 2, value, width - 3, attr)

    def centered(self, row, value, attr=0):
        width = self.window.getmaxyx()[1]
        self.put(row, " " * max(0, (width - 4 - len(value)) // 2) + value, attr)

    def menu(self, title, choices, *, main=False):
        title = translate(self.language, title)
        choices = [translate(self.language, choice) for choice in choices]
        cursor = 0
        while True:
            self.window.erase()
            height, width = self.window.getmaxyx()
            title_row, first_row = 1, 3
            if main and height >= 12 and width >= 12:
                credit_lines = textwrap.wrap(_CREDIT, width=width - 3)
                for row, line in enumerate(credit_lines):
                    self.centered(row, line)
                title_row, first_row = len(credit_lines) + 1, len(credit_lines) + 3
            self.put(title_row, title, curses.A_BOLD)
            lines = max(1, height - first_row - 3)
            start = max(0, cursor - lines + 1)
            for idx, label in enumerate(choices[start:start + lines], start):
                self.put(idx - start + first_row, label, curses.A_REVERSE if idx == cursor else 0)
            self.put(height - 2, translate(self.language, "Up/Down: move   Enter: select   Esc: back"))
            self.window.refresh()
            key = self.window.get_wch()
            if key in (curses.KEY_UP, "k"):
                cursor = (cursor - 1) % len(choices)
            elif key in (curses.KEY_DOWN, "j"):
                cursor = (cursor + 1) % len(choices)
            elif key in ("\n", "\r", curses.KEY_ENTER):
                return cursor
            elif key == "\x1b":
                raise Cancel

    def field(self, prompt, default="", *, secret=False, hint=None):
        prompt = translate(self.language, prompt)
        value = ""
        initial = translate(self.language, "existing value") if secret and default else str(default)
        try:
            curses.curs_set(1)
            while True:
                self.window.erase()
                self.put(1, prompt, curses.A_BOLD)
                entry_hint = translate(
                    self.language,
                    "Enter keeps [{initial}]  |  Ctrl-U clears and uses empty value  |  Esc cancels",
                ).format(initial=initial)
                self.put(2, entry_hint)
                if hint:
                    self.put(3, translate(self.language, hint))
                width = max(1, self.window.getmaxyx()[1] - 6)
                shown = ("*" * len(value) if secret else value)[-width:]
                self.put(4, "> " + shown)
                if self.window.getmaxyx()[0] > 4:
                    self.window.move(4, min(self.window.getmaxyx()[1] - 1, 4 + len(shown)))
                self.window.refresh()
                key = self.window.get_wch()
                if key in ("\n", "\r", curses.KEY_ENTER):
                    return value if value or initial == "" else str(default)
                if key == "\x1b":
                    raise Cancel
                if key == "\x15":
                    value, default, initial = "", "", ""
                elif key in ("\x7f", "\b", curses.KEY_BACKSPACE):
                    value = value[:-1]
                elif isinstance(key, str) and key.isprintable() and len(value) < 256:
                    value += key
        finally:
            curses.curs_set(0)


def new_config():
    return {
        "network_mode": "isolated", "pool": "10.77.31.0/29",
        "resolve_hostname": True, "language": DEFAULT_LANGUAGE,
        "loki_url": DEFAULT_LOKI_URL, "ssh_tunnel": {"enabled": False}, "hosts": [],
    }


def tunnel_form(ui, current):
    tunnel = {
        "enabled": current.get("enabled", False),
        "host": current.get("host", ""),
        "user": current.get("user", ""),
        "port": current.get("port", 22),
        "local_port": current.get("local_port", 13100),
        "remote_host": current.get("remote_host", "127.0.0.1"),
        "remote_port": current.get("remote_port", 3100),
    }
    tunnel["enabled"] = ui.menu(
        "Enable SSH tunnel?", ["On", "Off"] if tunnel["enabled"] else ["Off", "On"]
    ) == (0 if tunnel["enabled"] else 1)
    choices = ["SSH server", "SSH user", "SSH server port", "Local Loki tunnel port",
               "Loki host from SSH server", "Loki port on SSH server"]
    prompts = [
        "SSH server hostname or IP", "SSH username", "SSH server port",
        "Local port forwarded to Loki", "Loki address as seen by the SSH server",
        "Loki service port on the SSH server",
    ]
    fields = ["host", "user", "port", "local_port", "remote_host", "remote_port"]
    types = [str, str, int, int, str, int]
    while True:
        labels = [f"{translate(ui.language, label)}: {tunnel[field]}"
                  for label, field in zip(choices, fields)]
        choice = ui.menu("SSH tunnel", [*labels, "Save changes"])
        if choice == len(choices):
            break
        key, cast = fields[choice], types[choice]
        tunnel[key] = cast(ui.field(prompts[choice], tunnel[key]))
    validate_tunnel(tunnel)
    return tunnel


def virtual_interface(ui, default):
    from .virtual import inspect_link

    links = json.loads(subprocess.run(
        ["ip", "-j", "addr", "show"], check=True, capture_output=True, text=True,
    ).stdout)
    names = [link["ifname"] for link in links
             if "UP" in link.get("flags", []) and "LOOPBACK" not in link.get("flags", [])
             and not link["ifname"].startswith(("hp-", "hpt", "honeypot-"))
             and link.get("link_type") == "ether"
             and any(addr.get("family", "inet") == "inet" and addr.get("scope") == "global" for addr in link.get("addr_info", []))]
    if not names:
        raise ValueError("No active Ethernet interface with a global IPv4 address")
    names.sort(key=lambda name: (name != default, name))
    interface = names[ui.menu("Select network interface", names)]
    details = inspect_link(interface)
    labels = [
        f"{translate(ui.language, 'Interface')}: {interface}",
        f"{translate(ui.language, 'Address')}: {details['address']}",
        f"{translate(ui.language, 'Subnet')}: {details['network']}",
        f"{translate(ui.language, 'Gateway')}: {details.get('gateway') or '—'}",
        "Continue",
    ]
    while ui.menu("Detected network settings", labels) != len(labels) - 1:
        pass
    return interface


def interface_menu(ui, config, path):
    from . import interfaces

    while True:
        records = interfaces.load()
        labels = [f"{r['name']}  {r['kind']}  {r.get('address') or '—'}" for r in records]
        choice = ui.menu("Virtual interfaces", ["Create virtual interface", *labels, "Back"])
        if choice == len(records) + 1:
            return
        if choice == 0:
            kind = interfaces.KINDS[ui.menu("Virtual interface type", list(interfaces.KINDS))]
            name = ui.field("Interface name", "hpv0")
            parent, vlan = "", 0
            if kind != "dummy":
                parents = [link["ifname"] for link in interfaces.links()
                           if link.get("link_type") == "ether" and "UP" in link.get("flags", [])]
                if not parents:
                    raise ValueError("No active Ethernet parent interface")
                parent = parents[ui.menu("Parent interface", sorted(parents))]
            if kind == "vlan":
                vlan = int(ui.field("VLAN ID", "100"))
            address = ui.field("IPv4 address in CIDR notation (optional)", "")
            if ui.menu("Create and persist this interface?", ["Back", "Create"]) == 1:
                interfaces.create(kind, name, parent, vlan, address)
                subprocess.run(["systemctl", "enable", "--now", "honeypot-interfaces.service"], check=True)
        else:
            record = records[choice - 1]
            action = ui.menu(record["name"], ["Remove interface", "Back"])
            if action == 0 and ui.menu("Remove this interface immediately?", ["Back", "Remove"]) == 1:
                used = {config.get("interface", "")}
                if config["network_mode"] == "multi":
                    used.update(n["interface"] for n in config["networks"])
                if path.exists():
                    saved = load(path)
                    used.add(saved.get("interface", ""))
                    if saved["network_mode"] == "multi":
                        used.update(n["interface"] for n in saved["networks"])
                if record["name"] in used:
                    raise ValueError("Interface is in use by a decoy network")
                interfaces.remove(record["name"])


def choose_network(ui, config, path=DEFAULT_PATH):
    if config["network_mode"] == "multi":
        return manage_networks(ui, config)
    current = translate(ui.language, config["network_mode"])
    choice = ui.menu("Choose a network for all decoys", [
        "Local network of this host",
        "Another existing subnet (one /32 per decoy)",
        "New dedicated decoy network (whole subnet)",
        f"{translate(ui.language, 'Keep current settings')} ({current})",
        "Advanced settings",
        "Virtual interfaces",
        "Manage multiple networks",
    ])
    if choice == 3:
        return config
    if choice == 4:
        return edit_network(ui, config)
    if choice == 5:
        interface_menu(ui, config, path)
        return config
    if choice == 6:
        return manage_networks(ui, config)
    updated = dict(config)
    updated.pop("route_scope", None)
    if choice == 0:
        updated["network_mode"] = "ipvlan"
    else:
        updated.update(network_mode="routed", route_scope="hosts" if choice == 1 else "subnet")
    updated["interface"] = virtual_interface(ui, config.get("interface", ""))
    if choice:
        cidr = ui.field("Destination subnet (CIDR)", config.get("pool", ""))
        pool_addresses(cidr)
        updated["pool"] = cidr
        ui.menu("Reserve unused IPs. The router is configured separately.", ["Continue"])
    else:
        ui.menu("Use reserved, unused IP addresses in the detected subnet", ["Continue"])
    if config["hosts"] and any(updated.get(k) != config.get(k)
                               for k in ("network_mode", "interface", "pool", "route_scope")):
        action = ui.menu("One network per sensor. Apply to all decoys?",
                         ["Back", "Keep hosts and edit addresses", "Start with an empty list"])
        if action == 0:
            return config
        if action == 2:
            updated["hosts"] = []
    updated["resolve_hostname"] = ui.menu("Resolve source hostname using system DNS?", ["Yes", "No"]) == 0
    return updated


def network_form(ui, current=None):
    from . import networks
    current = current or {}
    name = ui.field("Network name", current.get("name", ""))
    modes = ["ipvlan", "macvlan", "routed", "routed", "lan"]
    labels = ["IPVLAN L2: local network", "MACVLAN: local network",
              "Routed network: individual addresses", "Routed network: whole subnet",
              "LAN: virtual interface for each honeypot"]
    default = 3 if current.get("network_mode") == "routed" and current.get("route_scope") == "subnet" else (
        2 if current.get("network_mode") == "routed" else 1 if current.get("network_mode") == "macvlan"
        else 4 if current.get("network_mode") == "lan" else 0)
    order = [default, *(i for i in range(len(labels)) if i != default)]
    choice = order[ui.menu("Network type", [labels[i] for i in order])]
    result = {"id": current.get("id") or networks.new_id(), "name": name, "network_mode": modes[choice],
              "interface": virtual_interface(ui, current.get("interface", ""))}
    if modes[choice] == "routed":
        result["route_scope"] = "subnet" if choice == 3 else "hosts"
        result["pool"] = ui.field("Destination subnet (CIDR)", current.get("pool", "192.168.50.0/24"))
        pool_addresses(result["pool"])
    return result


def manage_networks(ui, config):
    from . import networks
    updated = networks.migrate(config)
    while True:
        records = updated["networks"]
        labels = [f"{n['name']}  {n['network_mode']}  {n.get('pool', n['interface'])}" for n in records]
        try:
            choice = ui.menu("Manage networks", ["Add network", *labels, "Back"])
            if choice == len(records) + 1:
                return updated
            if choice == 0:
                record = network_form(ui)
                updated = validate({**updated, "networks": [*records, record]})
            else:
                index = choice - 1
                action = ui.menu(records[index]["name"], ["Edit", "Remove", "Back"])
                if action == 0:
                    replacement = network_form(ui, records[index])
                    candidate = records.copy()
                    candidate[index] = replacement
                    updated = validate({**updated, "networks": candidate})
                elif action == 1:
                    if any(h["network_id"] == records[index]["id"] for h in updated["hosts"]):
                        raise ValueError("Remove or move this network's decoys first")
                    updated = validate({**updated, "networks": records[:index] + records[index + 1:]})
        except Cancel:
            return updated
        except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            ui.menu(str(exc), ["Back"])


def select_network(ui, config, current=None):
    records = config["networks"]
    if not records:
        raise ValueError("Add a network before creating a decoy")
    ordered = sorted(records, key=lambda n: n["id"] != current)
    return ordered[ui.menu("Select network for this decoy", [n["name"] for n in ordered])]["id"]


def grouped_host_form(ui, config, current=None):
    from .networks import groups
    ident = select_network(ui, config, (current or {}).get("network_id"))
    group = next(g for g in groups(config) if g["network_id"] == ident)
    return {**host_form(ui, group, current), "network_id": ident}, group


def edit_network(ui, config):
    modes = ["ipvlan", "macvlan", "lan", "isolated", "existing", "managed", "routed"]
    mode = modes[ui.menu("Network mode", [
        "IPVLAN L2: shared MAC address",
        "MACVLAN: individual MAC addresses",
        "LAN: virtual interface for each honeypot",
        "Isolated network namespace and IPv4 pool",
        "Addresses configured on an existing Linux interface",
        "Add reserved IPv4 aliases to a Linux interface",
        "Routed network with DHCP route advertisement",
    ])]
    updated = {**config, "network_mode": mode}
    updated.pop("route_scope", None)
    if mode in ("ipvlan", "macvlan"):
        updated["interface"] = virtual_interface(ui, config.get("interface", ""))
        ui.menu("Use reserved, unused IP addresses in the detected subnet", ["Continue"])
        updated["resolve_hostname"] = ui.menu("Resolve source hostname using system DNS?", ["Yes", "No"]) == 0
        return updated
    if mode in ("isolated", "routed"):
        prompt = "Routed IPv4 subnet in CIDR notation" if mode == "routed" else "Isolated IPv4 subnet in CIDR notation"
        cidr = ui.field(prompt, config.get("pool", "10.77.31.0/29"))
        pool_addresses(cidr)
        updated["pool"] = cidr
    if mode != "isolated":
        updated["interface"] = ui.field(
            "Linux ingress interface", config.get("interface", ""),
            hint=("Use free IPv4 addresses in the LAN subnet. Example SSH port: 2222."
                  if mode == "lan" else "Interface facing DHCP clients and the LAN gateway."
                  if mode == "routed" else "Use free IPs and ports. Administrative SSH often uses port 22."),
        )
        if mode == "managed":
            updated["prefix_length"] = int(ui.field("Prefix for the reserved aliases", config.get("prefix_length", 32)))
    if mode == "routed":
        ui.menu("Run sudo honeypot dhcp-config to get DHCP server configuration", ["Continue"])
    updated["resolve_hostname"] = ui.menu("Resolve source hostname using system DNS?", ["Yes", "No"]) == 0
    return updated


def service_form(ui, os_name, current=None):
    protocols = list(PORTS)
    if current is None:
        protocol = protocols[ui.menu("Service protocol", protocols)]
        current = {}
    else:
        protocol = current["protocol"]
    port_label = translate(ui.language, "TCP port")
    version_label = translate(ui.language, "displayed version")
    port = int(ui.field(f"{protocol}: {port_label}", current.get("port", PORTS[protocol])))
    version = ui.field(f"{protocol}: {version_label}", current.get("version", PERSONAS[os_name][protocol]))
    service = dict(protocol=protocol, port=port, version=version)
    if protocol in AUTH_REQUIRED | AUTH_OPTIONAL:
        prompt = "Decoy login (optional)" if protocol in AUTH_OPTIONAL else "Decoy login"
        username = ui.field(prompt, current.get("username", ""))
        if username:
            service["username"] = username
            service["password"] = ui.field("Decoy password", current.get("password", ""), secret=True)
    return service


def host_form(ui, config, current=None):
    current = current or {}
    default_ip = current.get("ip", "")
    if not default_ip and config["network_mode"] in ("isolated", "routed"):
        _, _, candidates = pool_addresses(config["pool"])
        occupied = {host["ip"] for host in config["hosts"]}
        default_ip = next((str(ip) for ip in candidates if str(ip) not in occupied), "")
    ip = str(ipaddress.IPv4Address(ui.field("Decoy IPv4 address", default_ip)))
    hostname = ui.field("Decoy hostname", current.get("hostname", ""))
    personas = [current.get("os", "linux")]
    personas += [name for name in PERSONAS if name not in personas]
    os_name = personas[ui.menu("OS persona", personas)]
    services = list(current.get("services", []))
    while True:
        choice = ui.menu(f"{hostname}: {translate(ui.language, 'services')}", ["Add service", "Finish host"] +
                         [f"{s['protocol']}:{s['port']}  {s['version']}" for s in services])
        if choice == 0:
            services.append(service_form(ui, os_name))
        elif choice == 1:
            return dict(ip=ip, hostname=hostname, os=os_name, services=services)
        else:
            index = choice - 2
            action = ui.menu("Service", ["Edit", "Remove", "Back"])
            if action == 0:
                services[index] = service_form(ui, os_name, services[index])
            elif action == 1:
                del services[index]


def host_batch(host, count):
    if not 1 <= count <= 64:
        raise ValueError("Choose between 1 and 64 addresses")
    first = ipaddress.IPv4Address(host["ip"])
    return [{**host, "ip": str(first + index),
             "hostname": host["hostname"] if not index else f"{host['hostname']}-{index + 1}"}
            for index in range(count)]


def edit(path):
    config = load(path) if path.exists() else new_config()
    managed_addresses = set()
    if path == DEFAULT_PATH and config["network_mode"] == "managed":
        managed_addresses = {(config["interface"], host["ip"]) for host in config["hosts"]}

    def session(window):
        nonlocal config
        ui = Screen(window, config.get("language", DEFAULT_LANGUAGE))
        message = ""
        first = True
        while True:
            tunnel = config.get("ssh_tunnel", {})
            effective_loki = (
                f"http://127.0.0.1:{tunnel.get('local_port', 13100)}"
                if tunnel.get("enabled") else config.get("loki_url", DEFAULT_LOKI_URL)
            )
            language_label = "Language: English" if config.get("language", "en") == "en" else "Language: Russian"
            options = [
                "Network settings", "Add honeypot", f"{translate(ui.language, 'Loki URL')}: {effective_loki}",
                "SSH tunnel", language_label,
                "Save and exit", "Save and restart decoys", "Save and apply Loki delivery", "Exit",
            ]
            network_names = {n["id"]: n["name"] for n in config.get("networks", [])}
            options.extend(f"{host['ip']}  {host['hostname']}  {translate(ui.language, host['os'])}  "
                           f"({len(host['services'])} {translate(ui.language, 'services')})"
                           + (f"  [{network_names[host['network_id']]}]" if network_names else "")
                           for host in config["hosts"])
            options.append("Virtual interfaces")
            options.append("Manage networks")
            try:
                title = f"Honeypot  |  {translate(ui.language, config['network_mode'])}  |  {message}"
                if first and config["network_mode"] != "multi":
                    first = False
                    config = choose_network(ui, config, path)
                    continue
                first = False
                choice = ui.menu(title, options, main=True)
                if choice == 0:
                    config = choose_network(ui, config, path)
                elif choice == 1:
                    if config["network_mode"] == "multi":
                        host, group = grouped_host_form(ui, config)
                    else:
                        host, group = host_form(ui, config), config
                    count = 1
                    if group["network_mode"] in ("ipvlan", "macvlan"):
                        count = int(ui.field("Number of consecutive reserved IPs including the first", 1))
                    batch = host_batch(host, count)
                    if count > 1 and ui.menu(f"{host['ip']} - {batch[-1]['ip']} ({count})",
                                             ["Back", "Create decoys"]) == 0:
                        continue
                    candidate = {**config, "hosts": [*config["hosts"], *batch]}
                    config = validate(candidate)
                elif choice == 2:
                    url = ui.field("Loki HTTP(S) URL reachable from this sensor",
                                   config.get("loki_url", DEFAULT_LOKI_URL))
                    loki_push_url(url)
                    config = {**config, "loki_url": url}
                elif choice == 3:
                    config = {**config, "ssh_tunnel": tunnel_form(ui, config.get("ssh_tunnel", {}))}
                elif choice == 4:
                    languages = ["en", "ru"]
                    selected = languages[ui.menu("Select interface language", ["English (EN)", "Русский (RU)"])]
                    config = {**config, "language": selected}
                    ui.language = selected
                elif choice in (5, 6, 7):
                    if config["network_mode"] == "multi":
                        from .networks import validate_parents
                        validate_parents(config)
                    if config["hosts"] and config["network_mode"] in ("ipvlan", "macvlan"):
                        from .virtual import validate_link
                        validate_link(config)
                    if config["hosts"] and config["network_mode"] == "lan":
                        from .topology import validate_lan
                        # The running managed service removes its aliases on restart.
                        active = managed_addresses and subprocess.run(
                            ["systemctl", "is-active", "--quiet", "honeypot.service"],
                            check=False,
                        ).returncode == 0
                        validate_lan(config, releasing=managed_addresses if active else ())
                    if config["hosts"] and config["network_mode"] == "routed":
                        from .topology import route_guide
                        validate(config)
                        route_guide(config, replacing_isolated=True)
                    validate(config)
                    save(path, config)
                    return choice
                elif choice == 8:
                    return choice
                elif choice == 9 + len(config["hosts"]):
                    interface_menu(ui, config, path)
                elif choice == 10 + len(config["hosts"]):
                    config = manage_networks(ui, config)
                else:
                    index = choice - 9
                    action = ui.menu("Honeypot", ["Edit", "Remove", "Back"])
                    if action == 0:
                        hosts = config["hosts"].copy()
                        if config["network_mode"] == "multi":
                            hosts[index], _ = grouped_host_form(ui, config, hosts[index])
                            config = validate({**config, "hosts": hosts})
                        else:
                            hosts[index] = host_form(ui, config, hosts[index])
                            validate({**config, "hosts": [hosts[index]]})
                            config = {**config, "hosts": hosts}
                    elif action == 1:
                        del config["hosts"][index]
                message = ""
            except Cancel:
                message = translate(ui.language, "Cancelled")
            except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                ui.menu(str(exc), ["Back"])
                message = ""

    choice = curses.wrapper(session)
    if choice == 6:
        subprocess.run(["systemctl", "restart", "honeypot.service"], check=True)
    elif choice == 7:
        from .collector import apply_delivery
        apply_delivery(config)
    if choice in (5, 6, 7) and config["hosts"] and config["network_mode"] == "routed":
        from .topology import route_guide
        print(route_guide(config, replacing_isolated=True))
    if choice in (5, 6, 7) and config["hosts"] and config["network_mode"] == "multi":
        from .networks import groups
        from .topology import route_guide
        for group in groups(config):
            if group["network_mode"] in ("routed", "lan") and group["hosts"]:
                try:
                    guide = route_guide(group, replacing_isolated=True)
                    if guide:
                        print(f"\n{group['network_name']}\n{guide}")
                except (ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                    print(f"{group['network_name']}: {exc}. Run sudo honeypot routes after restarting.")
