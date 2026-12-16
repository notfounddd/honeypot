#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run install-monitoring.sh with sudo." >&2
    exit 1
fi

cd "$(dirname "$0")/.."
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
python3 deploy/monitoring.py "$staging" >/dev/null
alloy=/etc/alloy/config.alloy
test -f "$alloy"
awk '
    /^\/\/ BEGIN HONEYPOT LAB$/ { inside = 1; next }
    /^\/\/ END HONEYPOT LAB$/ { inside = 0; next }
    !inside { print }
' "$alloy" > "$staging/combined.alloy"
printf '\n// BEGIN HONEYPOT LAB\n' >> "$staging/combined.alloy"
cat "$staging/alloy.honeypot-lab.alloy" >> "$staging/combined.alloy"
printf '\n// END HONEYPOT LAB\n' >> "$staging/combined.alloy"
alloy validate "$staging/combined.alloy"

install -d -m 0755 /var/lib/grafana/dashboards/honeypot-lab /etc/grafana/provisioning/alerting
if ! grep -rqE 'uid["]?:[[:space:]]*"?qeeqbox-loki"?' /etc/grafana/provisioning/datasources; then
    install -m 0644 "$staging/datasource.yaml" /etc/grafana/provisioning/datasources/honeypot-lab.yaml
fi
install -m 0644 "$staging/dashboard.json" /var/lib/grafana/dashboards/honeypot-lab/main.json
install -m 0644 "$staging/dashboards.yaml" /etc/grafana/provisioning/dashboards/honeypot-lab.yaml
install -m 0644 "$staging/alert-rules.yaml" /etc/grafana/provisioning/alerting/honeypot-lab.yaml
# Keep the previous file available if the existing Alloy service fails to reload.
cp -p "$alloy" "$staging/original.alloy"
cat "$staging/combined.alloy" > "$alloy"
usermod -aG systemd-journal alloy
if ! systemctl restart alloy; then
    cat "$staging/original.alloy" > "$alloy"
    systemctl restart alloy
    exit 1
fi
systemctl restart grafana-server
