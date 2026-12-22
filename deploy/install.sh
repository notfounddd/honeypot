#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run install.sh with sudo." >&2
    exit 1
fi

cd "$(dirname "$0")/.."
python=${HP_PYTHON:-python3}
"$python" -c 'import sys, venv, curses; sys.exit(sys.version_info < (3, 11))' || {
    echo 'Python 3.11+ with venv and curses is required.' >&2
    exit 1
}
if [ "${HONEYPOT_OFFLINE:-0}" = 1 ]; then
    export PIP_NO_INDEX=1
fi
if [ "${HP_STANDALONE:-0}" = 1 ] && [ -f /etc/systemd/system/honeypot.service ]; then
    echo 'This sensor already uses systemd. Use --sensor-only or the original installation mode.' >&2
    exit 1
fi
home=/opt/honeypot
config=/etc/honeypot
state=/var/lib/honeypot
if ! id honeypot >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$state" --shell "$(command -v nologin || echo /bin/false)" honeypot
fi
if ! id honeypot-tunnel >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /nonexistent --shell "$(command -v nologin || echo /bin/false)" honeypot-tunnel
fi
install -d -m 0755 "$home"
install -d -m 0750 -o root -g honeypot "$config"
install -d -m 0750 -o root -g honeypot-tunnel "$config/ssh"
install -d -m 0700 -o honeypot -g honeypot "$state"
if [ ! -x "$home/venv/bin/python" ]; then
    "$python" -m venv "$home/venv"
fi
# Build from a snapshot so setuptools leaves the checkout clean.
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
install -m 0644 pyproject.toml "$build/"
install -d -m 0755 "$build/honeypot"
install -m 0644 honeypot/*.py "$build/honeypot/"
install -m 0644 honeypot/alloy.alloy "$build/honeypot/"
"$home/venv/bin/python" -m pip install --force-reinstall "$build"
[ -d /usr/local/bin ] || install -d /usr/local/bin
ln -sfn "$home/venv/bin/honeypot" /usr/local/bin/honeypot
if [ "${HP_STANDALONE:-0}" = 1 ]; then
    install -m 0755 deploy/foreground.sh /usr/local/bin/honeypot-foreground
    exit 0
fi
install -m 0644 deploy/honeypot.service deploy/honeypot-tunnel.service /etc/systemd/system/
systemctl daemon-reload
sh deploy/migrate-installation.sh
printf '%s\n' 'Installed. Run sudo honeypot tui, then sudo systemctl enable --now honeypot.'
