# Honeypot

English | [Русский](README.md)

## Description

Honeypot runs multiple network decoys on one Linux host. The terminal UI lets you set an IP, hostname, Linux or Windows persona, SSH, FTP, HTTP, Telnet, SMTP or Redis services, ports, displayed versions and test credentials. HTTP and Redis support anonymous access or a test credential pair. SSH, FTP and Telnet require a login and password. The SMTP decoy runs without authentication. Switch the interface language between **English** and **Русский**.

## Launching the TUI and using its menus

After installation, run this on the sensor machine

```bash
sudo honeypot tui
```

Use the up and down arrow keys to move, Enter to select, and Esc to return from a submenu. In a field, Enter accepts the current value and Ctrl-U clears it. Passwords are masked with asterisks. The default language on a fresh install is English. To switch, select **Language: English**, then **Русский (RU)**.

### Main menu

| Item | What it does |
| --- | --- |
| **Network settings** | Selects the network mode and interface or subnet. It also controls source hostname lookup through system DNS. |
| **Add honeypot** | Prompts for an IPv4 address, hostname and Linux or Windows persona. Add one or more services with ports, displayed versions and test credentials where applicable. |
| **Loki URL** | Sets the HTTP(S) address of Loki reachable from the sensor. When the SSH tunnel is enabled, the main menu shows the local end of the tunnel. Disable the tunnel for direct delivery. |
| **SSH tunnel** | Enables or disables the tunnel and sets the SSH server, user, SSH port, local port, and Loki host and port as seen by the SSH server. A dedicated key and a verified server host key are required. |
| **Language** | Switches between English and Russian. The language is stored with the configuration. |
| **Save and exit** | Writes the configuration and closes the TUI. Running decoys and Alloy are not restarted. |
| **Save and restart decoys** | Writes the configuration and restarts `honeypot.service` to apply network and service changes. |
| **Save and apply Loki delivery** | Writes the configuration, applies the Loki address to Alloy, and starts or stops the SSH tunnel as configured. Decoys are not restarted. |
| **Exit** | Closes the TUI without saving the current changes. |
| **Honeypot list** | Below the main actions, each decoy is shown with its IP, hostname, OS persona and service count. Select one to edit or remove it. |

### Network and service settings

**Network settings** offers five modes.

- **Routed Network** uses a separate IPv4 pool and DHCP Option 121 routes.
- **LAN** creates a virtual interface for each decoy. Choose an active LAN interface and free addresses in its subnet. Clients on that LAN need no manual routes.
- **Isolated network namespace** creates a separate Linux network from a private IPv4 CIDR subnet such as `10.77.31.0/29`. Clients outside the sensor may need routing.
- **Addresses configured on an existing Linux interface** uses addresses already assigned to the selected interface.
- **Add reserved IPv4 aliases to a Linux interface** adds decoy addresses to the selected interface. Enter the prefix length.

Inside a decoy, select **Add service** and choose SSH, FTP, HTTP, Telnet, SMTP or Redis. Set the TCP port and displayed version. SSH, FTP and Telnet require credentials, HTTP and Redis can be anonymous, and SMTP runs without authentication. Select an existing service to edit or remove it. Choose **Finish host** to return to the main menu. Decoy IPs and hostnames must be unique, and ports cannot repeat within a decoy.

After editing decoys, choose **Save and restart decoys**. If you also changed Loki delivery, reopen the TUI and select **Save and apply Loki delivery**. Run `sudo honeypot doctor` to check the system.

In network settings, answer **Yes** to enable source hostname lookup through system DNS. Existing decoy and service menus offer **Edit**, **Remove** and **Back**. Editing a service lets you change its port, version and credentials. To change its protocol, remove it and add a new service.

### Configuring the SSH tunnel in the TUI

In **SSH tunnel**, select **On** or **Off**. When enabling it, set the fields in the submenu.

| Field | Example and purpose |
| --- | --- |
| **SSH server** | IP address or DNS name of the monitoring machine. |
| **SSH user** | An existing account on the monitoring machine. |
| **SSH server port** | Usually `22`. |
| **Local Loki tunnel port** | Usually `13100` on the sensor. |
| **Loki host from SSH server** | Usually `127.0.0.1`. |
| **Loki port on SSH server** | Usually `3100`. |

Select **Save changes** to return to the main menu, then **Save and apply Loki delivery**. See [Manual tunnel setup](#manual-tunnel-setup) for key preparation. The two-machine installer creates a key and prints the commands to authorize it.

### Routed Network via DHCP

Use the `main` branch after v0.6.0. Upgrade the sensor with `sudo sh deploy/install.sh`. In `sudo honeypot tui` select **Network settings → Routed network with DHCP route advertisement**. Enter the pool `10.77.31.0/29`, interface `ens33` and decoy addresses in the pool. The first usable address is reserved. Select **Save and restart decoys**.

Ubuntu assigns local virtual addresses and filters traffic with nftables. No IP forwarding or NAT is needed. Reserve the sensor IP in DHCP. Clients and sensor must share a LAN and gateway. Generate the routes on the sensor.

```bash
sudo honeypot dhcp-config > routes.conf
cat routes.conf
```

Copy `routes.conf` and `deploy/dhcp_apply.py` to an existing dnsmasq DHCP server loading `/etc/dnsmasq.d/*.conf`. The helper supports one client and replaces its previous Honeypot setting. Substitute the client MAC. Check that the client has no other Option 121 routes to preserve. The helper validates the file and restarts dnsmasq. It does not configure VMware DHCP. Do not start a second DHCP server on VMnet8.

```bash
sudo python3 dhcp_apply.py 02:00:00:00:00:01 < routes.conf
```

After lease renewal, an Option 121 client automatically receives /32 routes via the sensor and retains the original default gateway. Each export supports up to 27 decoys. Repeat export and application when addresses change. To undo, run `sudo python3 dhcp_apply.py --remove` on the DHCP server and renew the lease. Verify on the client

```bash
ip route get 10.77.31.2
ip route show default
ping -c 3 10.77.31.2
```

### SMTP and Redis

SMTP defaults to port 25. The decoy sends a greeting and responds to session commands including EHLO, HELO, MAIL, NOOP, RSET and QUIT. It rejects RCPT and DATA, accepts no mail, does not relay messages and does not offer AUTH.

Redis defaults to port 6379. The decoy supports RESP2/RESP3 negotiation through HELLO, PING and synthetic INFO. If you configure a test credential pair, AUTH is required. A classic password-only AUTH uses `default` as the username. The decoy stores no data and executes no arbitrary commands. Logs can include the command name and login, but omit passwords and request contents.

The sensor needs no additional packages for these protocols. The example configuration includes anonymous Redis at `10.77.31.2:6379` and SMTP at `10.77.31.3:2525` in Isolated mode.

### Monitoring

Alloy sends events to Loki, and Grafana displays the **Honeypot** dashboard. The graph at the top left shows events over time and the total appears on the right. The inventory below includes quiet decoys, and the event log is at the bottom. Events include addresses and ports, protocol, result, login when available, and the source PTR name when it can be resolved. A PTR name may differ from the device name. Decoys disappear from the inventory about two minutes after their sensor stops. Passwords are not sent to Loki.

To receive notifications outside Grafana, configure a contact point and notification policy in **Grafana Alerting**. The kit includes the **Honeypot inbound activity** rule.

### Source tests

From the source directory with the Python dependencies installed, run:

```bash
python -m unittest discover -s tests -v
```

## One Linux / Ubuntu machine

These steps use Ubuntu with systemd and APT access. Download **Source code** from the [v0.6.0 release](https://github.com/notfounddd/honeypot/releases/tag/v0.6.0), extract it and open the directory containing `deploy/setup.sh`.

```bash
sudo sh deploy/setup.sh --local
```

The installer sets up Honeypot, Alloy, Grafana and Loki and configures direct delivery to Loki. On a fresh install it loads the example configuration and enables the decoy and Alloy services. Rerunning it preserves the decoy configuration.

### Configure addresses and services

1. Check interface addresses with `ip -br -4 addr`.
2. Run `sudo honeypot tui` and open **Network settings**. The first option is **LAN: virtual interface for each honeypot**. Enter the name of the interface connected to the intended LAN. If several adapters share the subnet, choose the one through which the intended clients are reachable.
3. Edit each example decoy and replace its IP with a free IPv4 address in the selected interface's subnet. Choose addresses outside the DHCP allocation range or reserve them for the decoys. You can remove the examples and add your own. Set the hostname, OS persona, services, ports, versions and test credentials.
4. Select **Save and restart decoys**. Check it with `systemctl status honeypot`.

In `network_mode: lan`, each decoy gets a Linux `hp-<hex IP>` interface with a /32 address and a local route. Clients on the same LAN need no manual routes. Other subnets need normal routing in both directions. The VM network must allow peer communication and the selected addresses. This mode checks the standard Linux setting `arp_ignore=0`. Examples left in **Isolated** mode use a separate network and addresses in `10.77.31.0/29`.

The service loads nftables rules for the decoy addresses and blocks inbound traffic outside ICMP and the configured TCP services. Check that the existing firewall allows ICMP and the configured ports. If the system SSH server owns port 22, choose a free port such as 2222 for the decoy. The system SSH service can stay running.

### Verify

`doctor` checks systemd services, the applied Alloy route or SSH tunnel, and Loki readiness. Local Grafana health is informational. The command emits no test event and exits with code 1 if a required check fails. Use the second form for machine-readable output.

```bash
sudo honeypot doctor
sudo honeypot --json doctor
```

```bash
systemctl is-active honeypot alloy loki grafana-server
curl -fsS --max-time 5 http://127.0.0.1:3100/ready
sudo journalctl -u honeypot -u alloy -n 50 --no-pager
```

From another LAN machine, replace `DECOY_IP` and the port with the HTTP decoy's address and port. For the isolated example, you can request `http://10.77.31.2/` from the sensor itself.

```bash
ping -c 1 DECOY_IP
curl -fsSI --max-time 5 http://DECOY_IP:80/
```

For the Isolated example, run the Redis and SMTP checks on the sensor. For LAN mode, substitute your decoy addresses and ports. If `redis-cli` is installed, check both protocol versions and INFO.

```bash
timeout 5s redis-cli -2 -h 10.77.31.2 -p 6379 PING
timeout 5s redis-cli -3 -h 10.77.31.2 -p 6379 PING
timeout 5s redis-cli -h 10.77.31.2 -p 6379 INFO server
```

Expect `PONG` and synthetic server information. The SMTP check uses the Python standard library and sends no message body.

```bash
python3 - <<'PY'
import smtplib

with smtplib.SMTP("10.77.31.3", 2525, timeout=5) as smtp:
    print("EHLO", smtp.ehlo()[0])
    print("MAIL", smtp.mail("sender@example.test")[0])
    print("RCPT", smtp.rcpt("recipient@example.test")[0])
    print("DATA", smtp.docmd("DATA")[0])
PY
```

Expect codes 250, 250, 550 and 554 respectively. The requests create dashboard events.

On Ubuntu, open [Grafana](http://127.0.0.1:3000/d/honeypot). From your workstation, open an SSH tunnel using the sensor's user and address.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 SENSOR_USER@SENSOR_IP
```

Open the [Honeypot dashboard](http://127.0.0.1:13000/d/honeypot) and select **Last 5 minutes**. On the machine running Grafana, read the initial `admin` password with

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

### Upgrade

Extract the new source release and rerun `sudo sh deploy/setup.sh --local` from its directory. The installer preserves the existing decoy configuration. If Grafana and Loki were installed separately and Loki already listens on `127.0.0.1:3100`, upgrade the running stack with these commands.

```bash
sudo apt install -y nftables
sudo sh deploy/install.sh
sudo sh deploy/monitoring/install.sh --provision-only
sudo honeypot setup-local
sudo systemctl restart honeypot
```

## Two Linux / Ubuntu machines

Ubuntu A runs the decoys and Alloy. Ubuntu B stores events in Loki and displays them in Grafana. A must be able to reach B's SSH port.

### Ubuntu B — monitoring

Download `honeypot-monitoring-v0.6.0.tar.gz` from the [release](https://github.com/notfounddd/honeypot/releases/tag/v0.6.0), transfer it to B and run

```bash
tar -xzf honeypot-monitoring-v0.6.0.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

The kit installs Grafana, Loki and OpenSSH Server, enables their services at boot and provisions the dashboard and alert rule. Grafana listens on `127.0.0.1:3000` and Loki on `127.0.0.1:3100`. If B already runs Grafana and Loki, skip package installation and run `sudo sh install.sh --provision-only` from the kit directory to add the dashboard. For a different Loki data source UID, pass it after `--provision-only`.

### Ubuntu A — sensor and SSH tunnel

Extract the v0.6.0 source on A, open the directory containing `deploy/setup.sh` and run

```bash
sudo sh deploy/setup.sh --remote
```

Enter B's address, an existing SSH username on B and the SSH port, which defaults to 22. The installer creates or reuses a dedicated key and prints a complete command like `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'`.

On a trusted console on B, sign in as the specified user. From the extracted `honeypot-monitoring` directory, run **the exact command printed by the installer**. The helper adds the public key to `authorized_keys` and restricts forwarding to Loki. Obtain the printed `known_hosts` line through the trusted B console and paste it unchanged into the installer on A. The installer pins the server key, starts the tunnel and waits for Loki's `/ready` response. Systemd starts the tunnel after reboot and reconnects after a break. No private key or password needs to be transferred.

Configure decoy addresses with `sudo honeypot tui` using the LAN instructions in the first section. If setup is interrupted, fix the cause and rerun `sudo honeypot setup-remote`. To upgrade the sensor, extract the new release and rerun `sudo sh deploy/setup.sh --remote`. On B, update the kit with `sudo sh install.sh --provision-only` from the new kit directory.

### Verify and troubleshoot

On A, run `sudo honeypot doctor` to check the configuration, services, Alloy route, tunnel and Loki readiness. Use `sudo honeypot --json doctor` for JSON output. The command emits no test event. Create a separate event to verify delivery.

On A, check the tunnel and services.

```bash
systemctl is-enabled honeypot-tunnel
systemctl is-active honeypot-tunnel alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
sudo journalctl -u honeypot-tunnel -u alloy -u honeypot -n 50 --no-pager
```

Expect `enabled`, three `active` results and `ready`. Create an HTTP event by requesting a decoy address. On B, check the stream, then open the dashboard through SSH as in the first section, using B's address and user.

```bash
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
  --data-urlencode 'query={job="honeypot",protocol="http"} | json | method="HEAD"' \
  --data-urlencode 'since=5m' \
  --data-urlencode 'limit=10'
```

Look for a recent event and the `sensor_host` label naming A. For `Permission denied (publickey)`, check the user and that user's `authorized_keys` on B. For `Host key verification failed`, compare the server key, address and port. For `administratively prohibited`, check that SSH permits forwarding to `127.0.0.1:3100`. On B, inspect SSH logs with `sudo journalctl -u ssh -n 50 --no-pager`.

### Manual tunnel setup

On A, create the dedicated key and inspect its public key and fingerprint.

```bash
sudo honeypot tunnel-keygen
sudo cat /etc/honeypot/ssh/id_ed25519.pub
sudo ssh-keygen -lf /etc/honeypot/ssh/id_ed25519.pub
```

On B, sign in as the intended SSH user. Open the key file and add A's public key with a forwarding restriction, keeping the other entries.

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
nano ~/.ssh/authorized_keys
```

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100",command="/bin/false" ssh-ed25519 AAAA... honeypot-tunnel
```

Compare the fingerprint with `ssh-keygen -lf ~/.ssh/authorized_keys`. Through a trusted console on B, read `sudo cat /etc/ssh/ssh_host_ed25519_key.pub`. On A, open `sudoedit /etc/honeypot/ssh/known_hosts` and add the verified key as `HOST ssh-ed25519 AAAA...`. For a nonstandard port, use `[HOST]:PORT`. In the TUI, enable **SSH tunnel** and enter B's address, user and port, local port 13100 and destination `127.0.0.1:3100`. Select **Save and apply Loki delivery**. A direct Loki URL is also available in the TUI.

[Monitoring kit instructions](deploy/monitoring/README.md)
