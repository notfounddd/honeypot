# Honeypot

English | [Русский](README.md)

## Brief description

Honeypot creates network decoys on Linux. In the TUI, configure IPs, names, Linux or Windows personas, SSH, FTP, HTTP, Telnet, SMTP and Redis services, ports and displayed versions. SSH, FTP and Telnet require test credentials. HTTP and Redis credentials are optional. SMTP runs without AUTH and accepts no mail. Alloy sends events from journald to Loki, and Grafana displays the Honeypot dashboard.

The network wizard lets you select a local network, another existing subnet, or a new dedicated network for decoys. Local networks default to IPVLAN L2. MACVLAN is available in advanced settings. Routed networks may require a route on network equipment. Each sensor configuration uses one selected network. ARP checks reduce the risk of local address conflicts and cannot guarantee an address is free. Use reserved addresses outside the DHCP pool.

## Installation on one machine

On Linux with systemd, download the [source archive from `main`](https://github.com/notfounddd/honeypot/archive/refs/heads/main.tar.gz), extract it and open the directory containing `deploy/setup.sh`.

```bash
sudo sh deploy/setup.sh --local
```

The installer sets up Honeypot, Alloy, Grafana and Loki, configures local delivery and enables the services. Rerunning it preserves the decoy configuration. To upgrade, use the same command from the new archive.

### Linux package support

The installer detects APT or DNF and automatically checks Grafana package sources. APT also tries the independent TUNA and NJU mirrors. If access fails, it tries the next endpoint. Repository and package signatures are verified, and the bundled key is checked by SHA-256. Full installation requires systemd, Python 3.11+ and Grafana, Loki and Alloy packages. If all sources are unavailable, configure a trusted mirror and run `sudo env HONEYPOT_SYSTEM_REPOS=1 sh deploy/setup.sh --local`. Package availability depends on the distribution and architecture.

## Installation on separate machines

Linux A runs decoys and Alloy. Linux B runs Grafana and Loki. A needs SSH access to B.

Copy only the `deploy/monitoring` directory from `main` to B. It includes the key and installation scripts. The v0.10.0 archive contains the previous installer.

```bash
cd monitoring
sudo sh install.sh
```

The kit installs Grafana, Loki and OpenSSH Server. Grafana listens on `127.0.0.1:3000` and Loki on `127.0.0.1:3100`. If the stack already runs, use `sudo sh install.sh --provision-only` from the kit directory to add the dashboard. For a different Loki data source UID, pass it after `--provision-only`.

On A, extract the [source archive from `main`](https://github.com/notfounddd/honeypot/archive/refs/heads/main.tar.gz) and run

```bash
sudo sh deploy/setup.sh --remote
```

Enter B's address, an existing SSH username and port. On a trusted console on B, as that user, run the exact `python3 ./authorize-sensor.py ...` command printed by the installer from the `monitoring` directory. Paste the printed `known_hosts` line into the installer on A. Systemd starts the tunnel after reboot and reconnects after a break. No private key needs to be transferred. If setup is interrupted, fix the cause and rerun `sudo honeypot setup-remote`.

## Launch

```bash
sudo honeypot tui
```

Use the arrow keys to navigate, Enter to select and Esc to go back. Ctrl-U clears a field. To switch language, select Language: English, then Русский (RU).

For multiple networks, open **Manage networks**. The first transition preserves an existing local or routed network. Add the other networks, then select a network for each decoy under **Add honeypot**. Editing a decoy lets you move it to another network with a suitable IP. A network with decoys cannot be removed.

For Ubuntu `192.168.10.100/24`, create a LAN network using IPVLAN L2 on the Ubuntu interface and a Servers network using whole-subnet routing with CIDR `192.168.50.0/24` on the same interface. Add `192.168.10.101` and `192.168.50.50` to their respective networks. After **Save and restart decoys**, add the MikroTik route `/ip route add dst-address=192.168.50.0/24 gateway=192.168.10.100`. Run `sudo honeypot routes` to print routes for all routed networks. Check the return path and firewall rules. LAN addresses must be free and excluded from dynamic DHCP.

Existing isolated-namespace configurations with decoys remain supported in legacy mode. To switch them to multiple networks, reconfigure their decoys in supported networks. Linux may reject a mix of IPVLAN and MACVLAN on the same parent interface.

For a single network, **Network settings** offers these scenarios.

1. **Local network** — select the sensor interface and free addresses in its subnet. The wizard goes straight to interface selection and uses IPVLAN L2 with a shared MAC address. Clients in that segment need no additional route.
2. **Another existing subnet** — enter decoy addresses in the intended subnet. Individual addresses use `/32` routes. Confirm the addresses are reserved for decoys and unused.
3. **New dedicated network** — enter the network CIDR and decoy addresses. Access from other segments requires a route to the dedicated network through the sensor.

For a separate MAC per decoy, choose **Advanced settings → MACVLAN: individual MAC addresses**. Check that the switch and hypervisor allow multiple MAC addresses on one port. To retain an existing MACVLAN setup after upgrading, choose **Keep current settings**.

A fresh install from `main` starts with zero decoys. The service waits without creating decoy interfaces or opening emulated ports. Select a network, then **Add honeypot** and **Save and restart decoys**. Upgrading preserves existing decoys.

After creating decoys, select **Save and restart decoys**. For the second and third scenarios the TUI prints commands and a candidate gateway after saving. To see them again, run `sudo honeypot routes` on Linux. It prints MikroTik and Linux examples using a candidate sensor address as the next hop. Verify that address and apply the appropriate command on the router that lies on the path from clients to decoys and is directly connected to the sensor. The system does not change the router configuration.

After upgrading, run `sudo sh deploy/install.sh` and `sudo honeypot collector-apply` on the sensor to send network names to Loki. On the monitoring machine, update the dashboard with `sudo sh deploy/monitoring/install.sh --provision-only` from the repository root. For separate installations, copy `deploy/monitoring` to the monitoring machine and run `sudo sh install.sh --provision-only` inside it.

### Virtual interfaces

Run `sudo honeypot tui` and open **Virtual interfaces** to create or remove managed links. Supported types are `dummy` (local), `vlan` (VLAN tag), `ipvlan` (L2) and `macvlan` (bridge). Select a parent Ethernet interface for the last three types. Optionally enter an IPv4 address with a prefix, such as `192.168.50.10/24`.

Creation takes effect immediately. The `honeypot-interfaces` service restores links after reboot. To use a link as the decoy network parent, assign it one global IPv4 address. VLAN access depends on network configuration, and reachability of other subnets depends on routing. Check other applications before removing a link.

When upgrading an older installation, run `sudo sh deploy/install.sh` after `git pull` to install the new files.

### Choosing a route

For sensor `172.16.169.129` and decoy `192.168.50.50` in an existing subnet, the wizard suggests a host route. Verify that the router serves the clients and can reach the sensor directly. On MikroTik the command looks like this.

```routeros
/ip route add dst-address=192.168.50.50/32 gateway=172.16.169.129
```

If the entire `192.168.50.0/24` network is reserved for decoys, choose the third scenario. This Linux router example lasts until reboot.

```bash
sudo ip route add 192.168.50.0/24 via 172.16.169.129
```

Use only the applicable scenario and platform. If the wizard cannot identify a unique gateway, confirm the router with your network administrator.

If a client considers the decoy address on-link under its subnet mask, it uses ARP and does not send the packet to its router. A route on the router alone cannot provide access from that segment. Choose a separate subnet or coordinate decoy placement in that segment with the network administrator.

For an IPVLAN or MACVLAN batch, enter the first address and the number of consecutive addresses. Confirm the range. Each copy inherits the services and test credentials and gets a hostname suffix such as `-2` or `-3`. The sensor supports up to 64 decoys.

1. Inspect interfaces with `ip -br -4 addr`. In **Network settings**, select the scenario and interface connected to the intended LAN. Confirm that the network permits additional IPs.
2. In **Add honeypot**, set an IP in the selected network, hostname, OS persona and services with ports, versions and test credentials. Each decoy needs a unique IP and hostname.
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
