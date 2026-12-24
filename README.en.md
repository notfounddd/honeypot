# Honeypot 1.0.0

English | [Русский](README.md)

## Brief description

Honeypot creates network decoys on Linux. In the TUI, configure IPs, names, Linux or Windows personas, SSH, FTP, HTTP, Telnet, SMTP and Redis services, ports and displayed versions. SSH, FTP and Telnet require test credentials. HTTP and Redis credentials are optional. SMTP runs without AUTH and accepts no mail. Alloy sends events from journald to Loki, and Grafana displays the Honeypot dashboard.

The network wizard lets you select a local network, another existing subnet, or a new dedicated network for decoys. Local networks default to IPVLAN L2. MACVLAN is available in advanced settings. Routed networks may require a route on network equipment. Each sensor can host multiple configured networks. ARP checks reduce the risk of local address conflicts and cannot guarantee an address is free. Use reserved addresses outside the DHCP pool.

## Installation on one machine

On Linux with systemd, download the [v1.0.0 source archive](https://github.com/notfounddd/honeypot/archive/refs/tags/v1.0.0.tar.gz), extract it and open the directory containing `deploy/setup.sh`.

```bash
sudo sh deploy/setup.sh --local
```

The installer sets up Honeypot, Alloy, Grafana and Loki, configures local delivery and enables the services. Rerunning it preserves the decoy configuration. To upgrade, use the same command from the new archive.

### Linux package support

The installer detects APT or DNF and automatically checks Grafana package sources. APT also tries the independent TUNA and NJU mirrors. If access fails, it tries the next endpoint. Repository and package signatures are verified, and the bundled key is checked by SHA-256. Full installation requires systemd, Python 3.11+ and Grafana, Loki and Alloy packages. If all sources are unavailable, configure a trusted mirror and run `sudo env HONEYPOT_SYSTEM_REPOS=1 sh deploy/setup.sh --local`. Package availability depends on the distribution and architecture.

## Installation on separate machines

Linux A runs decoys and Alloy. Linux B runs Grafana and Loki. A needs SSH access to B.

On B, unpack the [v1.0.0 monitoring kit](https://github.com/notfounddd/honeypot/releases/download/v1.0.0/honeypot-monitoring-v1.0.0.tar.gz) and enter the extracted directory, or copy `deploy/monitoring` from the same source release. It includes the repository signing key and installation scripts.

```bash
cd honeypot-monitoring  # If you copied deploy/monitoring instead: cd monitoring
sudo sh install.sh
```

The kit installs Grafana, Loki and OpenSSH Server. Grafana listens on `127.0.0.1:3000` and Loki on `127.0.0.1:3100`. If the stack already runs, use `sudo sh install.sh --provision-only` from the kit directory to add the dashboard. For a different Loki data source UID, pass it after `--provision-only`.

On A, extract the [v1.0.0 source archive](https://github.com/notfounddd/honeypot/archive/refs/tags/v1.0.0.tar.gz) and run

```bash
sudo sh deploy/setup.sh --remote
```

Enter a unique sensor ID, B's address, an existing SSH username and port. On a trusted console on B, as that user, run the exact `python3 ./authorize-sensor.py ...` command printed by the installer from the `monitoring` directory. Paste the printed `known_hosts` line into the installer on A. Systemd starts the tunnel after reboot and reconnects after a break. No private key needs to be transferred. If setup is interrupted, fix the cause and rerun `sudo honeypot setup-remote`.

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

After creating decoys, select **Save and restart decoys**. To display router commands and a candidate gateway, explicitly run `sudo honeypot routes` on Linux. It prints MikroTik and Linux examples using a candidate sensor address as the next hop. Verify that address and apply the appropriate command on the router that lies on the path from clients to decoys and is directly connected to the sensor. The system does not change the router configuration.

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

## Connecting multiple sensors to one monitor

Install monitoring **once** on B. On each new A, run `sudo sh deploy/setup.sh --remote` from this release. Enter a different stable sensor ID (for example `branch-east` and `branch-west`), then the **same** B address. The default ID derives from the machine ID; cloned machines may share it. Never clone the sensor's private SSH key. For each sensor run its individual printed authorization command on B. The helper adds the restricted public key without replacing keys for other sensors. Reuse an existing monitoring installation; do **not** reinstall it when adding A.

Check the ID with `sudo honeypot sensor-id`. To rename one, use `sudo honeypot sensor-id --set-id branch-east`, then `sudo systemctl restart honeypot`. Old events keep their original ID. To check a new tunnel, run `curl -fsS http://127.0.0.1:13100/ready` on A using the default tunnel port. In Grafana choose **All** or an individual **Sensor**. In Explore use `{job="honeypot", sensor_id="branch-east"}`. Identical decoy IPs/hostnames on **different sensors** stay separate; this is one trusted monitoring domain, not tenant isolation.

**Upgrading from 0.10:** on B update the dashboard once with the version 1.0.0 kit (`sudo sh install.sh --provision-only`); on each A rerun the matching local/remote setup from version 1.0.0. For a manually upgraded sensor, run `sudo honeypot collector-apply` to install the new Alloy labels and restart `honeypot`. Back up configuration first. Do not copy SSH keys or replace Loki storage.

## Menu, removal and service identification

The main screen shows **Virtual interfaces → Manage networks → Network settings → Add honeypot → Language → Loki URL → SSH tunnel → Save → Exit**, followed by the configured decoys. To remove a decoy, select its row → **Remove**, then **Save → Save and restart decoys**. Save and exit writes a draft without restarting services. After the applied inventory reaches Loki, the row disappears on the next refresh (15 s by default), including the last decoy. Past interactions are retained.

A simple port scan displays names from the scanner's port table, so it can show `garcon` or `windows-icfw` even when SSH or HTTP is listening. From a separate authorized client use service detection on the configured ports; for example `nmap -sT -sV -Pn -n -p 999,1000,1002 DECOY_IP` (replace the address and ports). In the TUI, edit the service's **displayed version**. A number such as `9.8` or `10.0` uses that persona's product; a full product string is kept. Windows SSH may appear as `OpenSSH for_Windows_9.8 (protocol 2.0)`: **2.0 is the protocol version**, not the product release. Scanner databases format names differently; an OS persona does not change the underlying kernel.

Nmap 7.95 verified on nonstandard ports for both profiles:

| Service | Linux | Windows |
| --- | --- | --- |
| FTP | `ftp / vsftpd 3.0.5` | `ftp / Microsoft ftpd` |
| SMTP | `smtp / Postfix smtpd` | `smtp / Microsoft Exchange smtpd` (Nmap's label for the Microsoft ESMTP greeting) |
| Telnet | `telnet` | `telnet` |
| Redis | `redis / Redis key-value store` | Same, with and without authentication |

These are emulated services: the Exchange label does not mean Exchange is installed. A scanner need not show a build number. The Telnet greeting shows the persona; Redis reports its configured version to an ordinary client via `INFO` or `HELLO` (after `AUTH` when required). The decoys do not request the Telnet client's environment, execute OS commands, serve files, store Redis keys or relay email.

## Implementation details

Virtual decoy events include `decoy_mac`, `network_mode`, `ingress_interface`, `network_segment`.

Each IPVLAN L2 or MACVLAN decoy runs in a separate Linux network namespace. The systemd service creates interfaces at startup and removes its owned resources at shutdown. Address assignment is preceded by an ARP check using `iputils-arping`. nftables permits inbound requests to configured services and their replies, restricting outbound connections. Ports are independent across decoys. The installer installs required packages, including iputils-arping.

Decoys emulate protocol responses. SSH uses Paramiko and executes no interactive commands. HTTP and Redis support optional authentication. Redis responds to HELLO, PING and INFO without storing data. SMTP rejects RCPT and DATA. Passwords and request contents are excluded from event logs.

Events include addresses, ports, protocol, result and login when available. Optional source hostname lookup uses system DNS. PTR names may differ from device names. Grafana displays the graph, event count, active decoy inventory and event log. A stopped or disconnected sensor ages out after about two minutes. Applying an updated list clears deleted entries on the next dashboard refresh after delivery.

LAN, Isolated, Existing, Managed and Routed Network modes remain available. Isolated uses a separate network namespace with a CIDR pool. Routed Network exports DHCP Option 121 routes with `sudo honeypot dhcp-config`. The `deploy/dhcp_apply.py` helper applies routes for one client on an existing dnsmasq server. This requires DHCP administration and lease renewal. The helper does not configure VMware DHCP. Access to another subnet requires routing in both directions.

Run `python -m unittest discover -s tests -v` from the project directory. Optional integration checks: `python tests/nmap-identification.py` (Nmap on PATH; loopback only) and `python tests/loki-inventory.py /path/to/loki` (temporary Loki storage, overlapping sensor addresses and historical events). [Monitoring kit](deploy/monitoring/README.md).

[Changes in 1.0.0](CHANGELOG.md) · [Contributors: notfounddd and Mira](CONTRIBUTORS.md)
