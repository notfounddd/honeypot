# Honeypot Lab

English | [Русский](README.md)

Honeypot Lab runs multiple network decoys on one Linux host. The terminal UI configures IP addresses, hostnames, Linux or Windows personas, services, ports, displayed versions, and decoy credentials. A single address can serve multiple protocols.

## Install on Linux

Requirements are Python 3.11+, `venv`, `iproute2`, `util-linux`, and systemd. On Ubuntu:

```bash
sudo apt-get install python3 python3-venv iproute2 util-linux openssh-client
sudo sh deploy/install.sh
sudo honeypot-lab tui
sudo systemctl enable --now honeypot-lab
```

Choose **English** or **Русский** in the TUI. Open **Network settings**, then **Add honeypot**. Enter an IP address or accept the next available address in the selected pool. You can add multiple services to one honeypot. **Save and restart decoys** saves the configuration and applies it. SSH, FTP, and Telnet require test credentials. HTTP supports anonymous access or Basic Auth.

`deploy/example.json` contains two sample hosts for an isolated address pool. For a fresh install, copy it with `sudo install -o root -g honeypot-lab -m 0640 deploy/example.json /etc/honeypot-lab/config.json`. Check the configuration with `sudo honeypot-lab check`. Follow events with `journalctl -f -u honeypot-lab -o cat`.

## Network modes

| Mode | Behavior |
|---|---|
| **Isolated** | Creates a Linux network namespace and a veth pair. Select a dedicated RFC1918 IPv4 pool, for example `10.77.31.0/29`. The first usable address is reserved for the Ubuntu host side. The following addresses are available to decoys. Services in the namespace can use standard ports. |
| **Existing** | Uses only IPv4 addresses already assigned to the selected Linux interface. |
| **Managed** | Adds the specified IPv4 addresses to the selected Linux interface and removes them when the service stops. Use addresses reserved for decoys in your segment. |

For external access to an **Isolated** pool, add a route through Ubuntu on the test client or gateway. Enable forwarding only between the test network and decoy pool on Ubuntu, then add a return route to the test network through the Ubuntu-side address inside `honeypot-lab`. The pool is reachable from the Ubuntu host after a fresh install. In **Existing** and **Managed** modes, check wildcard listeners on the host. For example, a real SSH server listening on `0.0.0.0:22` already occupies port 22 on every address in the main network namespace.

Linux and Windows personas change how services present themselves, including the SSH banner, HTTP Server header, and FTP SYST response. The network stack remains Linux. SSH and Telnet can accept test credentials and display a welcome message. FTP supports login dialogue without file operations.

## Loki, Grafana, and alerting

For a separate monitoring server, download `honeypot-monitoring-v0.3.1.tar.gz` from the release assets. It contains the Grafana, Loki, and dashboard installer. [Release](https://github.com/notfounddd/honeypot/releases/tag/v0.3.1) · [Monitoring kit instructions (Russian)](deploy/monitoring/README.md)

### Decoys and a remote Loki

Install Grafana Alloy from the official Grafana package repository on the decoy machine. In the TUI, open **SSH tunnel**, enable it, and set the SSH server address, user and port, the local port, and the address of Loki from the SSH server's perspective. Keep the remote destination at `127.0.0.1:3100` if Loki runs on that server. The default local port is `13100`. Do not put Loki credentials in the URL.

Generate a dedicated key for the tunnel service:

```bash
sudo honeypot-lab tunnel-keygen
```

Add the public key printed by the command to the selected SSH user's `authorized_keys` on the monitoring server. Pin the verified server host key in `/etc/honeypot-lab/ssh/known_hosts` on the sensor. For a nonstandard SSH port, use a `known_hosts` entry such as `[monitor-host]:port`. The service checks the host key on every connection.

You can restrict the tunnel key to Loki for a dedicated SSH account:

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100" ssh-ed25519 AAAA... honeypot-lab-tunnel
```

Choose **Save and apply Loki delivery** in the TUI. It configures Alloy to use the local end of the tunnel and enables `honeypot-lab-tunnel.service`. Systemd starts the tunnel after reboot and retries five seconds after SSH exits. SSH uses the dedicated key.

A direct Loki URL remains available when the decoy machine can reach Loki over HTTPS or through a local endpoint.

```bash
sudo systemctl status honeypot-lab-tunnel
journalctl -u honeypot-lab-tunnel -u alloy -f
```

Configure Grafana to use the same Loki as a data source. To provision the dashboard and alert rule in an existing Grafana, use its Loki data source UID:

```bash
sudo sh deploy/install-monitoring.sh --grafana-only YOUR_LOKI_DATASOURCE_UID
```

In **Explore**, query `{job="honeypot-lab"}` to verify the stream. The `sensor_host` label identifies the Alloy machine. The decoy machine needs SSH access to the monitoring server or direct access to Loki. Grafana needs read access to that same Loki.

### Everything on one host

On a host that already runs Grafana, Loki, and Alloy from APT:

```bash
sudo sh deploy/install-monitoring.sh
```

The installer adds a separate Alloy stream, the **Honeypot Lab** dashboard, and the **Honeypot inbound activity** alert rule. The dashboard shows events over time, top source IPs, login outcomes, and an event log. The rule evaluates every 10 seconds, groups matching events within a one-minute window, and processes up to 100 groups per evaluation. To send notifications outside Grafana, configure a contact point and notification policy in Grafana Alerting.

Events include time, decoy name and persona, both IP addresses and ports, protocol, event type, result, and username when available. A source PTR name is included when the decoy's resolver can find one. PTR is a clue, not a device identity. With a separate namespace, DNS must be reachable from the namespace or the name must be in its hosts file. Other useful diagnostics include ICMP type and code, TCP flags, IP packet size, ARP MAC address, and HTTP method. Passwords, request bodies, and full network packets are not sent to Loki.

The sensor observes inbound traffic on the configured interface, including ICMP, ARP, UDP, and TCP to closed ports. A SYN can come from an ordinary connection or a scanner. Duplicate packets for the same flow are coalesced within one second.

## Test the example

From the Ubuntu host where the example is installed:

```bash
ping -c 1 10.77.31.2
curl -i http://10.77.31.2/
ssh demo@10.77.31.2
curl -v --user demo ftp://10.77.31.3/
telnet 10.77.31.3
```

The example decoy password is `example-decoy`. Select **Last 5 minutes** on the dashboard. Check **Honeypot inbound activity** in Grafana Alerting.
