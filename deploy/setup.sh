#!/bin/sh
set -eu

usage() {
    printf '%s\n' "Usage: sudo sh $0 [--local|--remote|--sensor-only|--standalone]"
}

if [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi
if [ "$(id -u)" -ne 0 ] || [ "$#" -gt 1 ]; then
    usage >&2
    exit 1
fi

case "${1:-}" in
    --local) mode=local ;;
    --sensor-only) mode=sensor-only ;;
    --standalone) mode=standalone ;;
    --remote) mode=remote ;;
    "")
        printf '%s\n' 'Где устанавливаем мониторинг?' \
            '  1. На этой машине / On this machine' \
            '  2. На другой машине / On another machine'
        printf '%s' 'Выбор / Choice [1/2]: '
        IFS= read -r choice
        case "$choice" in
            1) mode=local ;;
            2) mode=remote ;;
            *) usage >&2; exit 2 ;;
        esac
        ;;
    *) usage >&2; exit 2 ;;
esac
if [ "$mode" = remote ] && [ ! -t 0 ]; then
    echo 'Remote setup needs a terminal to enter the SSH server and its verified host key.' >&2
    exit 2
fi

cd "$(dirname "$0")/.."
if [ "$mode" = standalone ]; then
    for tool in ip nft arping setpriv useradd flock; do
        command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 1; }
    done
    HP_STANDALONE=1 sh deploy/install.sh
    if [ ! -e /etc/honeypot/config.json ]; then
        install -o root -g honeypot -m 0640 deploy/default.json /etc/honeypot/config.json
    fi
    echo 'Configure with sudo honeypot tui, choose Save and exit, then run sudo honeypot-foreground.'
    exit 0
fi
hp_dir="$PWD/deploy/monitoring"
. "$hp_dir/packages.sh"
hp_detect
was_active=false
if systemctl is-active --quiet honeypot; then
    was_active=true
fi
if [ "$mode" = sensor-only ]; then
    if [ "$hp_family" = apt ] && [ "${HONEYPOT_OFFLINE:-0}" != 1 ]; then apt-get update; fi
    hp_sensor_base
else
    if [ "$mode" = local ]; then
        if [ "$hp_family" = preinstalled ]; then
            sh deploy/monitoring/install.sh --provision-only
        else
            sh deploy/monitoring/install.sh
        fi
    else
        hp_prepare
    fi
    hp_sensor_deps
fi
for tool in ip nft arping setpriv useradd flock; do
    command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 1; }
done
if [ "$mode" != sensor-only ]; then
    command -v alloy >/dev/null && [ -f /etc/alloy/config.alloy ] || {
        echo "Install Grafana Alloy with /etc/alloy/config.alloy first." >&2; exit 1;
    }
fi
HP_PYTHON="$hp_python" sh deploy/install.sh

if [ ! -e /etc/honeypot/config.json ]; then
    install -o root -g honeypot -m 0640 deploy/default.json /etc/honeypot/config.json
    echo 'No decoys configured. Create your first decoy with sudo honeypot tui.'
fi
if [ "$mode" = sensor-only ]; then
    if ! grep -q "^// BEGIN HONEYPOT" /etc/alloy/config.alloy 2>/dev/null; then
        touch /etc/honeypot/sensor-only
    fi
    systemctl enable --now honeypot
    echo 'Sensor installed. Configure decoys with sudo honeypot tui. Logs: sudo journalctl -u honeypot -f'
else
    honeypot "setup-$mode"
fi
if [ "$was_active" = true ]; then
    systemctl restart honeypot
fi
