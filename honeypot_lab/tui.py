import curses
import ipaddress
import subprocess

from .config import DEFAULT_LOKI_URL, PERSONAS, PORTS, load, loki_push_url, pool_addresses, save, validate


class Cancel(Exception):
    pass


class Screen:
    def __init__(self, window):
        self.window = window
        curses.curs_set(0)
        self.window.keypad(True)

    def put(self, row, value, attr=0):
        height, width = self.window.getmaxyx()
        if 0 <= row < height - 1 and width > 3:
            self.window.addnstr(row, 2, value, width - 3, attr)

    def menu(self, title, choices):
        cursor = 0
        while True:
            self.window.erase()
            self.put(1, title, curses.A_BOLD)
            lines = max(1, self.window.getmaxyx()[0] - 6)
            start = max(0, cursor - lines + 1)
            for idx, label in enumerate(choices[start:start + lines], start):
                self.put(idx - start + 3, label, curses.A_REVERSE if idx == cursor else 0)
            self.put(lines + 4, "Up/Down: move   Enter: select   Esc: back")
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

    def field(self, prompt, default="", *, secret=False):
        value = ""
        initial = "existing value" if secret and default else str(default)
        try:
            curses.curs_set(1)
            while True:
                self.window.erase()
                self.put(1, prompt, curses.A_BOLD)
                self.put(2, f"Enter keeps [{initial}]  |  Ctrl-U clears and uses empty value  |  Esc cancels")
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
    return {"network_mode": "isolated", "pool": "10.77.31.0/29", "resolve_hostname": True, "hosts": []}


def edit_network(ui, config):
    modes = ["isolated", "existing", "managed"]
    mode = modes[ui.menu("Network mode", [
        "Isolated network namespace and IPv4 pool",
        "Addresses configured on an existing Linux interface",
        "Add reserved IPv4 aliases to a Linux interface",
    ])]
    updated = {**config, "network_mode": mode}
    if mode == "isolated":
        cidr = ui.field("Isolated IPv4 subnet in CIDR notation", config.get("pool", "10.77.31.0/29"))
        pool_addresses(cidr)
        updated["pool"] = cidr
    else:
        updated["interface"] = ui.field("Linux ingress interface", config.get("interface", ""))
        if mode == "managed":
            updated["prefix_length"] = int(ui.field("Prefix for the reserved aliases", config.get("prefix_length", 32)))
    updated["resolve_hostname"] = ui.menu("Resolve source hostname using system DNS?", ["Yes", "No"]) == 0
    return updated


def service_form(ui, os_name, current=None):
    protocols = list(PORTS)
    if current is None:
        protocol = protocols[ui.menu("Service protocol", protocols)]
        current = {}
    else:
        protocol = current["protocol"]
    port = int(ui.field(f"{protocol}: TCP port", current.get("port", PORTS[protocol])))
    version = ui.field(f"{protocol}: displayed version", current.get("version", PERSONAS[os_name][protocol]))
    username = ui.field("Decoy login (optional for HTTP)", current.get("username", ""))
    password = ui.field("Decoy password", current.get("password", ""), secret=True) if username else ""
    return dict(protocol=protocol, port=port, version=version, username=username, password=password)


def host_form(ui, config, current=None):
    current = current or {}
    default_ip = current.get("ip", "")
    if not default_ip and config["network_mode"] == "isolated":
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
        choice = ui.menu(f"{hostname}: services", ["Add service", "Finish host"] +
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


def edit(path):
    config = load(path) if path.exists() else new_config()

    def session(window):
        nonlocal config
        ui = Screen(window)
        message = ""
        while True:
            options = [
                "Network settings", "Add honeypot", f"Loki URL: {config.get('loki_url', DEFAULT_LOKI_URL)}",
                "Save and exit", "Save and restart decoys", "Save and apply Loki delivery", "Exit",
            ]
            options.extend(f"{host['ip']}  {host['hostname']}  {host['os']}  ({len(host['services'])} services)"
                           for host in config["hosts"])
            try:
                title = f"Honeypot Lab  |  {config['network_mode']}  |  {message}"
                choice = ui.menu(title, options)
                if choice == 0:
                    config = edit_network(ui, config)
                elif choice == 1:
                    host = host_form(ui, config)
                    candidate = {**config, "hosts": [*config["hosts"], host]}
                    config = validate(candidate)
                elif choice == 2:
                    url = ui.field("Loki HTTP(S) URL reachable from this sensor",
                                   config.get("loki_url", DEFAULT_LOKI_URL))
                    loki_push_url(url)
                    config = {**config, "loki_url": url}
                elif choice in (3, 4, 5):
                    save(path, config)
                    return choice
                elif choice == 6:
                    return choice
                else:
                    index = choice - 7
                    action = ui.menu("Honeypot", ["Edit", "Remove", "Back"])
                    if action == 0:
                        hosts = config["hosts"].copy()
                        hosts[index] = host_form(ui, config, hosts[index])
                        config = validate({**config, "hosts": hosts})
                    elif action == 1:
                        del config["hosts"][index]
                message = ""
            except Cancel:
                message = "Cancelled"
            except (ValueError, KeyError, OSError) as exc:
                ui.menu(str(exc), ["Back"])
                message = ""

    choice = curses.wrapper(session)
    if choice == 4:
        subprocess.run(["systemctl", "restart", "honeypot-lab.service"], check=True)
    elif choice == 5:
        from .collector import apply
        apply(config.get("loki_url", DEFAULT_LOKI_URL))
