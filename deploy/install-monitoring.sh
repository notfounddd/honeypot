#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run install-monitoring.sh with sudo." >&2
    exit 1
fi

cd "$(dirname "$0")/.."
grafana_only=false
if [ "${1:-}" = "--grafana-only" ]; then
    grafana_only=true
    shift
fi
existing_uid=${1:-}
if [ "$#" -gt 1 ] || { [ -n "$existing_uid" ] && [ "$grafana_only" != true ]; }; then
    echo "Usage: $0 [--grafana-only [existing-loki-datasource-uid]]" >&2
    exit 2
fi

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
python3 deploy/monitoring.py "$staging" --datasource-uid "${existing_uid:-qeeqbox-loki}" >/dev/null
if [ "$grafana_only" = false ]; then
    honeypot-lab collector-apply
fi

install -d -m 0755 /var/lib/grafana/dashboards/honeypot-lab /etc/grafana/provisioning/alerting \
    /etc/grafana/provisioning/datasources /etc/grafana/provisioning/dashboards
if [ -z "$existing_uid" ] && ! grep -rqE 'uid["]?:[[:space:]]*"?qeeqbox-loki"?' /etc/grafana/provisioning/datasources; then
    install -m 0644 "$staging/datasource.yaml" /etc/grafana/provisioning/datasources/honeypot-lab.yaml
fi
install -m 0644 "$staging/dashboard.json" /var/lib/grafana/dashboards/honeypot-lab/main.json
install -m 0644 "$staging/dashboards.yaml" /etc/grafana/provisioning/dashboards/honeypot-lab.yaml
install -m 0644 "$staging/alert-rules.yaml" /etc/grafana/provisioning/alerting/honeypot-lab.yaml
systemctl restart grafana-server
