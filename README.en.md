# Honeypot

English | [Русский](README.md)

Honeypot runs multiple network decoys on one Linux host. The terminal UI configures IP addresses, hostnames, Linux or Windows personas, services, ports, displayed versions, and decoy credentials. A single address can serve multiple protocols.

## Guided installation on Ubuntu

Download **Source code** from the [v0.4.1 release](https://github.com/notfounddd/honeypot/releases/tag/v0.4.1), extract it on Ubuntu A, and open the directory containing `deploy/setup.sh`:

```bash
sudo sh deploy/setup.sh
```

The installer offers local or remote monitoring. On a fresh install it loads the example configuration and enables the decoy and Alloy services. It preserves an existing configuration.

- **Local monitoring:** installs Honeypot, Alloy, Grafana, and Loki on Ubuntu A and configures direct delivery to Loki.
- **Remote monitoring:** installs the sensor on Ubuntu A and configures an SSH tunnel to Ubuntu B. First install the monitoring kit on B (see below), or prepare an existing Grafana setup with Loki at `127.0.0.1:3100`.

For remote monitoring, enter Ubuntu B's actual address, an existing SSH username on B, and the SSH port (default `22`). The installer creates or reuses a dedicated key and prints a complete `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'` command. Run **the command it prints** on B as that user, from the extracted `honeypot-monitoring` directory. It adds the sensor's public key and limits local forwarding to the Loki address.

Using a trusted console on B, obtain the `known_hosts` line printed by the helper and paste it unchanged into the installer on A. The installer pins the server key and starts a systemd tunnel that starts on boot and reconnects on failure. It then waits for Loki's `/ready` response. If setup is interrupted, rerun `sudo honeypot setup-remote` on A. For local setup, use `sudo honeypot setup-local`.

After setup, check the services on Ubuntu A. For remote monitoring, run:

```bash
systemctl is-enabled honeypot-tunnel
systemctl is-active honeypot-tunnel alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
```

For local monitoring, run:

```bash
systemctl is-active alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:3100/ready
```

In either mode, generate a test event on Ubuntu A.

```bash
curl -fsSI --max-time 5 http://10.77.31.2/
```

With the sample configuration, the request returns `HTTP/1.1 200 OK`. Look for the new HTTP event on the **Honeypot** dashboard or [query it directly in Loki](#3-configure-the-ssh-tunnel-from-ubuntu-a-to-ubuntu-b). If you have your own configuration, use your HTTP decoy's address and port. In remote mode the wizard prints the actual tunnel URL to check.

## Manual installation on two Ubuntu servers

- **Ubuntu A, sensor.** Honeypot runs the decoys, and Alloy forwards events.
- **Ubuntu B, monitoring.** Loki stores events, and Grafana displays the dashboard and alerts.

Replace `MONITOR_IP` with Ubuntu B's IP address and `MONITOR_USER` with the name of an existing SSH user on Ubuntu B. Ubuntu A must be able to reach Ubuntu B's SSH port.

### 1. Ubuntu B — install Grafana and Loki

Download the standalone monitoring archive while signed in to GitHub, then transfer it to Ubuntu B. This archive is all that is needed to install monitoring. [Download honeypot-monitoring-v0.4.1.tar.gz](https://github.com/notfounddd/honeypot/releases/download/v0.4.1/honeypot-monitoring-v0.4.1.tar.gz)

```bash
tar -xzf honeypot-monitoring-v0.4.1.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

The kit installs Grafana, Loki, and OpenSSH Server, enables their services at boot, and provisions the **Honeypot** dashboard and an alert rule. Loki and Grafana listen on `127.0.0.1:3100` and `127.0.0.1:3000`, respectively. [Monitoring kit instructions](deploy/monitoring/README.md)

### 2. Ubuntu A — install Honeypot and Alloy

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 python3-venv \
  iproute2 util-linux openssh-client

sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://apt.grafana.com/gpg-full.key \
  -o /etc/apt/keyrings/grafana.asc
echo 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' \
  | sudo tee /etc/apt/sources.list.d/grafana.list >/dev/null
sudo apt update
sudo apt install -y alloy

git clone --branch v0.4.1 https://github.com/notfounddd/honeypot.git
cd honeypot
sudo sh deploy/install.sh
```

Cloning requires access to the private repository. If Git on Ubuntu A needs authorization, download **Source code** from the release, unpack it on Ubuntu A, and run `sudo sh deploy/install.sh` from the extracted directory. [v0.4.1 release](https://github.com/notfounddd/honeypot/releases/tag/v0.4.1)

On a fresh Ubuntu A install, load the example with two decoys and create a dedicated tunnel key:

```bash
sudo install -o root -g honeypot -m 0640 \
  deploy/example.json /etc/honeypot/config.json
sudo honeypot tunnel-keygen
```

### 3. Configure the SSH tunnel from Ubuntu A to Ubuntu B

**On Ubuntu B**, sign in as the user you will enter in the TUI and check the connection details.

```bash
whoami
ip -br -4 addr show scope global
systemctl is-active ssh
curl -fsS --max-time 5 http://127.0.0.1:3100/ready
```

If `whoami` prints `user`, enter `user` as the SSH user. Loki on Ubuntu B should return `ready`.

**On Ubuntu A**, copy the sensor's public key and note its fingerprint.

```bash
sudo cat /etc/honeypot/ssh/id_ed25519.pub
sudo ssh-keygen -lf /etc/honeypot/ssh/id_ed25519.pub
```

**On Ubuntu B**, open the key file for the same user shown by `whoami`.

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
nano ~/.ssh/authorized_keys
```

Add the sensor key as a new line, keeping the other entries. Replace the part from `ssh-ed25519` to the end of the example with the full public key from Ubuntu A. If the key is already in the file, add the prefix to its existing line rather than creating a duplicate. The prefix permits local forwarding only to Loki on `127.0.0.1:3100`.

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100",command="/bin/false" ssh-ed25519 AAAA... honeypot-tunnel
```

Compare the key fingerprint with the output on Ubuntu A.

```bash
ssh-keygen -lf ~/.ssh/authorized_keys
```

**On Ubuntu B**, read the SSH server's public host key from a trusted console.

```bash
sudo cat /etc/ssh/ssh_host_ed25519_key.pub
```

**On Ubuntu A**, open `sudoedit /etc/honeypot/ssh/known_hosts` and add a line in the form `MONITOR_IP ssh-ed25519 AAAA...`, using Ubuntu B's actual IP and the key from its console. Substitute the same IP in the check below. For a nonstandard SSH port, use `[MONITOR_IP]:port` in both the entry and the `-F` argument.

```bash
sudo ssh-keygen -F 'MONITOR_IP' -f /etc/honeypot/ssh/known_hosts
```

**On Ubuntu A**, run `sudo honeypot tui`, select **SSH tunnel**, and enable it.

| Field | Value |
|---|---|
| SSH server | `MONITOR_IP` |
| SSH user | `MONITOR_USER`, the output of `whoami` on Ubuntu B |
| SSH server port | `22` or Ubuntu B's actual SSH port |
| Local Loki tunnel port | `13100` |
| Loki host from SSH server | `127.0.0.1` |
| Loki port on the SSH server | `3100` |

Select **Save changes**, then **Save and apply Loki delivery**. On Ubuntu A, check the tunnel and create a `HEAD` event on the example HTTP decoy.

```bash
sudo systemctl enable --now honeypot alloy
systemctl is-enabled honeypot-tunnel
systemctl is-active honeypot-tunnel alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
curl -fsSI --max-time 5 http://10.77.31.2/
```

Expect `enabled`, three `active` results, `ready` from Loki through the tunnel, and `HTTP 200` from the decoy. After a few seconds, **on Ubuntu B**, look for the received event in Loki.

```bash
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
  --data-urlencode 'query={job="honeypot",honeypot="linux-web",protocol="http"} | json | method="HEAD"' \
  --data-urlencode 'since=5m' \
  --data-urlencode 'limit=5' \
  | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["data"]["result"], indent=2))'
```

Look for `HEAD` with the current time and a `sensor_host` label naming Ubuntu A. The same event appears in the **События взаимодействия** (Interaction events) panel in Grafana.

If the tunnel does not respond, check the logs on both machines.

```bash
# Ubuntu A
sudo journalctl -u honeypot-tunnel -u alloy -n 50 --no-pager

# Ubuntu B
sudo journalctl -u ssh -n 30 --no-pager
```

| Message | What to check |
|---|---|
| `Invalid user monitor` on B | In the TUI, enter an existing user whose `authorized_keys` contains the key. |
| `Permission denied (publickey,password)` on A | Compare the username and key fingerprint in that user's `authorized_keys` on B. |
| `Host key verification failed` on A | Check the server key, IP, and SSH port in `known_hosts` on A. |
| `administratively prohibited` on A | The TUI destination must match `permitopen="127.0.0.1:3100"`; also check that the SSH server permits local forwarding. |

### 4. Open Grafana from your workstation

Open a separate SSH tunnel to Grafana through your regular SSH account on Ubuntu B. Paste the command as a single line in Bash or PowerShell.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Sign in as `admin` and select **Last 5 minutes** to find the test event. [Honeypot dashboard](http://127.0.0.1:13000/d/honeypot)

You can find the initial `admin` password **on Ubuntu B**:

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

If Loki does not respond or the event does not appear, check the services **on Ubuntu A**:

```bash
sudo journalctl -u honeypot-tunnel -u alloy -u honeypot -n 50 --no-pager
```

## Install on Linux

Requirements are Python 3.11+, `venv`, `iproute2`, `util-linux`, and systemd. On Ubuntu:

```bash
sudo apt-get install python3 python3-venv iproute2 util-linux openssh-client
sudo sh deploy/install.sh
sudo honeypot tui
sudo systemctl enable --now honeypot
```

Choose **English** or **Русский** in the TUI. Open **Network settings**, then **Add honeypot**. Enter an IP address or accept the next available address in the selected pool. You can add multiple services to one honeypot. **Save and restart decoys** saves the configuration and applies it. SSH, FTP, and Telnet require test credentials. HTTP supports anonymous access or Basic Auth.

`deploy/example.json` contains two sample hosts for an isolated address pool. For a fresh install, copy it with `sudo install -o root -g honeypot -m 0640 deploy/example.json /etc/honeypot/config.json`. Check the configuration with `sudo honeypot check`. Follow events with `journalctl -f -u honeypot -o cat`.

## Network modes

| Mode | Behavior |
|---|---|
| **Isolated** | Creates a Linux network namespace and a veth pair. Select a dedicated RFC1918 IPv4 pool, for example `10.77.31.0/29`. The first usable address is reserved for the Ubuntu host side. The following addresses are available to decoys. Services in the namespace can use standard ports. |
| **Existing** | Uses only IPv4 addresses already assigned to the selected Linux interface. |
| **Managed** | Adds the specified IPv4 addresses to the selected Linux interface and removes them when the service stops. Use addresses reserved for decoys in your segment. |

For external access to an **Isolated** pool, add a route through Ubuntu on the test client or gateway. Enable forwarding only between the test network and decoy pool on Ubuntu, then add a return route to the test network through the Ubuntu-side address inside `honeypot`. The pool is reachable from the Ubuntu host after a fresh install. In **Existing** and **Managed** modes, check wildcard listeners on the host. For example, a real SSH server listening on `0.0.0.0:22` already occupies port 22 on every address in the main network namespace.

In **Managed** mode, one interface can carry multiple decoy IPs with the same service port when that port is available on each address. After applying the configuration, check addresses with `ip -br -4 addr show dev INTERFACE`, listeners with `sudo ss -ltnp`, and conflicts with `sudo journalctl -u honeypot -n 50 --no-pager`. If some ports are occupied, the other listeners and assigned addresses stay up. For an SSH decoy on a host with system SSH on port 22, choose an unused port such as 2222.

When upgrading from v0.3.x, the installer migrates the configuration and keys to `/etc/honeypot` and switches to the new service names. Rerun the monitoring installer in `--provision-only` mode on the Grafana server to update the dashboard.

Linux and Windows personas change how services present themselves, including the SSH banner, HTTP Server header, and FTP SYST response. The network stack remains Linux. SSH and Telnet can accept test credentials and display a welcome message. FTP supports login dialogue without file operations.

## Loki, Grafana, and alerting

For a separate monitoring server, download `honeypot-monitoring-v0.4.1.tar.gz` from the release assets. It contains the Grafana, Loki, and dashboard installer. [Release](https://github.com/notfounddd/honeypot/releases/tag/v0.4.1) · [Monitoring kit instructions (Russian)](deploy/monitoring/README.md)

### Decoys and a remote Loki

Install Grafana Alloy from the official Grafana package repository on the decoy machine. In the TUI, open **SSH tunnel**, enable it, and set the SSH server address, user and port, the local port, and the address of Loki from the SSH server's perspective. Keep the remote destination at `127.0.0.1:3100` if Loki runs on that server. The default local port is `13100`. Do not put Loki credentials in the URL.

Generate a dedicated key for the tunnel service:

```bash
sudo honeypot tunnel-keygen
```

Add the public key printed by the command to the selected SSH user's `authorized_keys` on the monitoring server. Pin the verified server host key in `/etc/honeypot/ssh/known_hosts` on the sensor. For a nonstandard SSH port, use a `known_hosts` entry such as `[monitor-host]:port`. The service checks the host key on every connection.

You can restrict the tunnel key to Loki for a dedicated SSH account:

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100" ssh-ed25519 AAAA... honeypot-tunnel
```

Choose **Save and apply Loki delivery** in the TUI. It configures Alloy to use the local end of the tunnel and enables `honeypot-tunnel.service`. Systemd starts the tunnel after reboot and retries five seconds after SSH exits. SSH uses the dedicated key.

A direct Loki URL remains available when the decoy machine can reach Loki over HTTPS or through a local endpoint.

```bash
sudo systemctl status honeypot-tunnel
journalctl -u honeypot-tunnel -u alloy -f
```

Configure Grafana to use the same Loki as a data source. To provision the dashboard and alert rule in an existing Grafana, use its Loki data source UID:

```bash
sudo sh deploy/install-monitoring.sh --grafana-only YOUR_LOKI_DATASOURCE_UID
```

In **Explore**, query `{job="honeypot"}` to verify the stream. The `sensor_host` label identifies the Alloy machine. The decoy machine needs SSH access to the monitoring server or direct access to Loki. Grafana needs read access to that same Loki.

### Everything on one host

On a host that already runs Grafana, Loki, and Alloy from APT:

```bash
sudo sh deploy/install-monitoring.sh
```

The installer adds a separate Alloy stream, the **Honeypot** dashboard, and the **Honeypot inbound activity** alert rule. The dashboard shows events over time, top source IPs, login outcomes, and an event log. The rule evaluates every 10 seconds, groups matching events within a one-minute window, and processes up to 100 groups per evaluation. To send notifications outside Grafana, configure a contact point and notification policy in Grafana Alerting.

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
