# Honeypot

English | [Русский](README.md)

## Brief description

Honeypot creates network decoys on Linux. In the TUI, configure IPs, names, Linux or Windows personas, SSH, FTP, HTTP, Telnet, SMTP and Redis services, ports and displayed versions. SSH, FTP and Telnet require test credentials. HTTP and Redis credentials are optional. SMTP runs without AUTH and accepts no mail. Alloy sends events from journald to Loki, and Grafana displays the Honeypot dashboard.

IPVLAN L2 and MACVLAN place decoys on an existing LAN segment. Use free IPs in the selected interface's subnet and ensure network policies allow additional addresses. Clients on the same subnet need no DHCP or router changes. Other subnets require an existing route. ARP checks reduce the risk of conflicts and cannot guarantee an address is free. Use addresses outside the DHCP pool or reserve them.

## Installation on one machine

On Ubuntu with systemd and APT access, download Source code from the [v0.8.0 release](https://github.com/notfounddd/honeypot/releases/tag/v0.8.0), extract it and open the directory containing `deploy/setup.sh`.

```bash
sudo sh deploy/setup.sh --local
```

The installer sets up Honeypot, Alloy, Grafana and Loki, configures local delivery and enables the services. Rerunning it preserves the decoy configuration. To upgrade, use the same command from the new archive.

## Installation on separate machines

Ubuntu A runs decoys and Alloy. Ubuntu B runs Grafana and Loki. A needs SSH access to B.

On B, download `honeypot-monitoring-v0.8.0.tar.gz` from the release and run

```bash
tar -xzf honeypot-monitoring-v0.8.0.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

The kit installs Grafana, Loki and OpenSSH Server. Grafana listens on `127.0.0.1:3000` and Loki on `127.0.0.1:3100`. If the stack already runs, use `sudo sh install.sh --provision-only` from the kit directory to add the dashboard. For a different Loki data source UID, pass it after `--provision-only`.

On A, extract Source code v0.8.0 and run

```bash
sudo sh deploy/setup.sh --remote
```

Enter B's address, an existing SSH username and port. On a trusted console on B, as that user, run the exact `python3 ./authorize-sensor.py ...` command printed by the installer from the `honeypot-monitoring` directory. Paste the printed `known_hosts` line into the installer on A. Systemd starts the tunnel after reboot and reconnects after a break. No private key needs to be transferred. If setup is interrupted, fix the cause and rerun `sudo honeypot setup-remote`.

## Launch

```bash
sudo honeypot tui
```

Use the arrow keys to navigate, Enter to select and Esc to go back. Ctrl-U clears a field. To switch language, select Language: English, then Русский (RU).

Replace both sample addresses with reserved LAN addresses or remove the examples. For a batch, enter the first address and the number of consecutive addresses. Confirm the range. Each copy inherits the services and test credentials and gets a hostname suffix such as `-2` or `-3`. The sensor supports up to 64 decoys.

1. Inspect interfaces with `ip -br -4 addr`. In **Network settings**, select IPVLAN L2 or MACVLAN and the interface connected to the intended LAN. The system detects network parameters. Confirm that the network permits additional IPs.
2. In **Add honeypot**, set a free IP in that subnet, hostname, OS persona and services with ports, versions and test credentials. Each decoy needs a unique IP and hostname.
3. Choose **Save and restart decoys**. After changing the Loki address or SSH tunnel, choose **Save and apply Loki delivery**. These actions apply separately. **Save and exit** writes the configuration, and **Exit** discards unsaved changes.

IPVLAN L2 uses the parent interface's MAC. MACVLAN uses separate MACs, requiring the switch and hypervisor to permit multiple MACs on the port. System SSH may occupy port 22 on the sensor's address. Test from another LAN machine using your decoy's IP and port.

```bash
sudo honeypot doctor
sudo honeypot --json doctor
systemctl status honeypot
sudo journalctl -u honeypot -u alloy -n 50 --no-pager
```

Run diagnostics on the sensor. For each virtual decoy, `doctor` checks namespace ownership, link type and address, nftables policies and TCP listeners. Test ping and HTTP from another LAN device. The Linux parent typically cannot reach its IPVLAN or MACVLAN children directly.

```bash
ping -c 3 DECOY_IP
curl -fsSI --max-time 5 http://DECOY_IP:80/
```

Substitute the HTTP decoy's address and port. Doctor checks services and delivery without generating test events. For remote monitoring, check `curl -fsS http://127.0.0.1:13100/ready` on A.

To open Grafana from your workstation, substitute the user and address of the Grafana machine.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Open [Honeypot](http://127.0.0.1:13000/d/honeypot). Read the initial admin password on the Grafana machine with `sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env`. Configure a contact point and notification policy in Grafana Alerting for external notifications.

In the main menu, **Loki URL** sets the direct destination. **SSH tunnel** sets the server, user, port and Loki address as seen by the server. The tunnel needs a dedicated key and a verified server key. **Language** switches between English and Russian. Select an existing decoy to edit or remove it. Select a service in the decoy to edit or remove it.

For the Routed Network mode, generate routes with `sudo honeypot dhcp-config > routes.conf`. On an existing dnsmasq server, `deploy/dhcp_apply.py` accepts the file and one client MAC. After lease renewal, a compatible client receives Option 121 routes. DHCP administrator access is required. The helper replaces its previous Honeypot setting and restarts dnsmasq.

## Implementation details

Virtual decoy events include `decoy_mac`, `network_mode`, `ingress_interface`, `network_segment`.

Each IPVLAN L2 or MACVLAN decoy runs in a separate Linux network namespace. The systemd service creates interfaces at startup and removes its owned resources at shutdown. Address assignment is preceded by an ARP check using `iputils-arping`. nftables permits inbound requests to configured services and their replies, restricting outbound connections. Ports are independent across decoys. The installer installs required packages, including iputils-arping.

Decoys emulate protocol responses. SSH uses Paramiko and executes no interactive commands. HTTP and Redis support optional authentication. Redis responds to HELLO, PING and INFO without storing data. SMTP rejects RCPT and DATA. Passwords and request contents are excluded from event logs.

Events include addresses, ports, protocol, result and login when available. Optional source hostname lookup uses system DNS. PTR names may differ from device names. Grafana displays the graph, event count, active decoy inventory and event log. Decoys disappear from the inventory about two minutes after their sensor stops.

LAN, Isolated, Existing, Managed and Routed Network modes remain available. Isolated uses a separate network namespace with a CIDR pool. Routed Network exports DHCP Option 121 routes with `sudo honeypot dhcp-config`. The `deploy/dhcp_apply.py` helper applies routes for one client on an existing dnsmasq server. This requires DHCP administration and lease renewal. The helper does not configure VMware DHCP. Access to another subnet requires routing in both directions.

Run source tests from the project directory with `python -m unittest discover -s tests -v`. [Monitoring kit](deploy/monitoring/README.md).
