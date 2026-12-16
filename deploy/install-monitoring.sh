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

if [ "$grafana_only" = false ]; then
    honeypot-lab collector-apply
fi
exec sh deploy/monitoring/install.sh --provision-only "$@"
