#!/bin/sh
set -eu

usage() {
    printf '%s\n' "Usage: sudo sh $0 [--local|--remote]"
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
was_active=false
if systemctl is-active --quiet honeypot; then
    was_active=true
fi
if [ "$mode" = local ]; then
    sh deploy/monitoring/install.sh
else
    sh deploy/monitoring/setup-grafana-apt.sh
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y alloy python3 python3-venv iproute2 iputils-arping nftables util-linux openssh-client
sh deploy/install.sh

if [ ! -e /etc/honeypot/config.json ]; then
    install -o root -g honeypot -m 0640 deploy/default.json /etc/honeypot/config.json
    echo 'No decoys configured. Create your first decoy with sudo honeypot tui.'
fi
honeypot "setup-$mode"
if [ "$was_active" = true ]; then
    systemctl restart honeypot
fi
