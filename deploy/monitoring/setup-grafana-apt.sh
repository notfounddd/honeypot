#!/bin/sh
set -eu

# Public repository key from https://apt.grafana.com/gpg.key
# Fingerprint B53AE77BADB630A683046005963FA27710458545
cd "$(dirname "$0")"
printf '%s  %s\n' 3d4029689bc7e4444ec00abafa07f21e9c812b41f1123ab5bbe6f8c3e3f7ff8c grafana.asc | sha256sum -c -
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl
list=/etc/apt/sources.list.d/grafana.list
if [ ! -e "$list" ] && [ ! -e /etc/apt/sources.list.d/grafana.sources ]; then
    install -d -m 0755 /etc/apt/keyrings
    install -m 0644 grafana.asc /etc/apt/keyrings/honeypot-grafana.asc
    entry='deb [signed-by=/etc/apt/keyrings/honeypot-grafana.asc] https://apt.grafana.com stable main'
    printf '%s\n' "$entry" > "$list"
    if ! apt-get -o APT::Update::Error-Mode=any -o Dir::Etc::sourcelist="$list" \
        -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update; then
        if [ "$(cat "$list")" = "$entry" ]; then rm -f -- "$list"; fi
        echo 'Grafana repository unavailable. Use an approved package mirror with HONEYPOT_SYSTEM_REPOS=1 or install the sensor with --sensor-only.' >&2
        exit 1
    fi
fi
