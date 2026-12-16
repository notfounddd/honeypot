#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run install.sh with sudo." >&2
    exit 1
fi

cd "$(dirname "$0")/.."
home=/opt/honeypot-lab
config=/etc/honeypot-lab
state=/var/lib/honeypot-lab
if ! id honeypot-lab >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin honeypot-lab
fi
if ! id honeypot-lab-tunnel >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin honeypot-lab-tunnel
fi
install -d -m 0755 "$home"
install -d -m 0750 -o root -g honeypot-lab "$config"
install -d -m 0750 -o root -g honeypot-lab-tunnel "$config/ssh"
install -d -m 0700 -o honeypot-lab -g honeypot-lab "$state"
if [ ! -x "$home/venv/bin/python" ]; then
    python3 -m venv "$home/venv"
fi
# Build from a snapshot so setuptools leaves the checkout clean.
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
install -m 0644 pyproject.toml "$build/"
install -d -m 0755 "$build/honeypot_lab"
install -m 0644 honeypot_lab/*.py "$build/honeypot_lab/"
install -m 0644 honeypot_lab/alloy.alloy "$build/honeypot_lab/"
"$home/venv/bin/python" -m pip install --force-reinstall "$build"
install -m 0644 deploy/honeypot-lab.service deploy/honeypot-lab-tunnel.service /etc/systemd/system/
ln -sfn "$home/venv/bin/honeypot-lab" /usr/local/bin/honeypot-lab
systemctl daemon-reload
printf '%s\n' 'Installed. Run sudo honeypot-lab tui, then sudo systemctl enable --now honeypot-lab.'
