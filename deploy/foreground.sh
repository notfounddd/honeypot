#!/bin/sh
set -eu
[ "$(id -u)" -eq 0 ] || { echo 'Run with sudo.' >&2; exit 1; }
if [ -f /etc/systemd/system/honeypot.service ]; then
    echo 'This installation uses systemd. Use systemctl instead.' >&2
    exit 1
fi
hp=/opt/honeypot/venv/bin/honeypot
export HONEYPOT_STATE=/var/lib/honeypot PYTHONUNBUFFERED=1
exec 9>/run/honeypot-foreground.lock
flock -n 9 || { echo 'A foreground sensor is already running.' >&2; exit 1; }
"$hp" check
trap '"$hp" network-down' EXIT
"$hp" network-up
"$hp" --service-user honeypot run &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; exit 0' INT TERM HUP
wait "$pid"
