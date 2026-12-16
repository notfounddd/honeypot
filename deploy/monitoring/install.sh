#!/bin/sh
set -eu

usage() {
    printf '%s\n' "Usage: sudo sh $0 [--provision-only [existing-loki-datasource-uid]]"
}

if [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi

provision_only=false
if [ "${1:-}" = "--provision-only" ]; then
    provision_only=true
    shift
fi
existing_uid=${1:-}
if [ "$#" -gt 1 ] || { [ "$provision_only" = false ] && [ "$#" -gt 0 ]; }; then
    usage >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    usage >&2
    exit 1
fi

cd "$(dirname "$0")"
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT

installed() {
    [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = installed ]
}

wait_ready() {
    url=$1
    attempts=30
    until curl -fsS --max-time 2 "$url" >/dev/null 2>&1; do
        attempts=$((attempts - 1))
        if [ "$attempts" -le 0 ]; then
            printf 'Service did not become ready at %s. Check: journalctl -u loki -u grafana-server\n' "$url" >&2
            return 1
        fi
        sleep 2
    done
}

if [ "$provision_only" = false ]; then
    loki_dropin=/etc/systemd/system/loki.service.d/honeypot-monitoring.conf
    grafana_dropin=/etc/systemd/system/grafana-server.service.d/honeypot-monitoring.conf
    if { installed loki && [ ! -f "$loki_dropin" ]; } ||
       { installed grafana && [ ! -f "$grafana_dropin" ]; }; then
        echo "Grafana or Loki is already installed. Use --provision-only to keep its service configuration." >&2
        exit 1
    fi

    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl openssl python3
    if [ ! -f /etc/apt/sources.list.d/grafana.list ]; then
        install -d -m 0755 /etc/apt/keyrings
        curl -fsSL https://apt.grafana.com/gpg-full.key -o "$staging/grafana.asc"
        install -m 0644 "$staging/grafana.asc" /etc/apt/keyrings/grafana.asc
        printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' \
            > /etc/apt/sources.list.d/grafana.list
        apt-get update
    fi

    # Install loopback listeners and the initial password before package post-install scripts start services.
    install -d -m 0755 /etc/loki /etc/grafana "$(dirname "$loki_dropin")" "$(dirname "$grafana_dropin")"
    install -m 0644 loki.yaml /etc/loki/honeypot-monitoring.yaml
    install -m 0644 loki.service.conf "$loki_dropin"
    install -m 0644 grafana.service.conf "$grafana_dropin"
    admin_env=/etc/grafana/honeypot-monitoring-admin.env
    if [ ! -s "$admin_env" ]; then
        password=$(openssl rand -hex 18)
        (umask 077; printf 'GF_SECURITY_ADMIN_PASSWORD=%s\n' "$password" > "$admin_env")
    fi
    systemctl daemon-reload
    DEBIAN_FRONTEND=noninteractive apt-get install -y grafana loki openssh-server
    /usr/bin/loki -config.file=/etc/loki/honeypot-monitoring.yaml -verify-config=true
    systemctl daemon-reload
    systemctl enable --now ssh
    systemctl enable loki grafana-server
    systemctl restart loki
    wait_ready http://127.0.0.1:3100/ready
fi

python3 provision.py "$staging" --datasource-uid "${existing_uid:-qeeqbox-loki}" >/dev/null
install -d -m 0755 /var/lib/grafana/dashboards/honeypot-lab /etc/grafana/provisioning/alerting \
    /etc/grafana/provisioning/datasources /etc/grafana/provisioning/dashboards
if [ -z "$existing_uid" ] && ! grep -rqE 'uid["]?:[[:space:]]*"?qeeqbox-loki"?' /etc/grafana/provisioning/datasources; then
    install -m 0644 "$staging/datasource.yaml" /etc/grafana/provisioning/datasources/honeypot-lab.yaml
fi
install -m 0644 "$staging/dashboard.json" /var/lib/grafana/dashboards/honeypot-lab/main.json
install -m 0644 "$staging/dashboards.yaml" /etc/grafana/provisioning/dashboards/honeypot-lab.yaml
install -m 0644 "$staging/alert-rules.yaml" /etc/grafana/provisioning/alerting/honeypot-lab.yaml
systemctl restart grafana-server

if [ "$provision_only" = false ]; then
    wait_ready http://127.0.0.1:3000/api/health
    printf '%s\n' 'Grafana and Loki are ready. Grafana user: admin.' \
        'Initial password: sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env'
fi
