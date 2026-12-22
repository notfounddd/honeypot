#!/bin/sh
set -eu

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl
if [ ! -f /etc/apt/sources.list.d/grafana.list ]; then
    key=$(mktemp)
    trap 'rm -f -- "$key"' EXIT
    curl -fsSL https://apt.grafana.com/gpg-full.key -o "$key"
    install -d -m 0755 /etc/apt/keyrings
    install -m 0644 "$key" /etc/apt/keyrings/grafana.asc
    printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' \
        > /etc/apt/sources.list.d/grafana.list
    apt-get update
fi
