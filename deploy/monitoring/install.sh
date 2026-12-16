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

dashboard=/var/lib/grafana/dashboards/honeypot/main.json
provider=/etc/grafana/provisioning/dashboards/honeypot.yaml
alerts=/etc/grafana/provisioning/alerting/honeypot.yaml
datasource=/etc/grafana/provisioning/datasources/honeypot.yaml
old_dashboard=/var/lib/grafana/dashboards/honeypot-lab/main.json
old_provider=/etc/grafana/provisioning/dashboards/honeypot-lab.yaml
old_alerts=/etc/grafana/provisioning/alerting/honeypot-lab.yaml
old_datasource=/etc/grafana/provisioning/datasources/honeypot-lab.yaml

# Previous releases wrote JSON (valid YAML) into provisioning files.
# Check identifiers before replacing any existing files.
check_owned() {
    python3 - "$1" "$2" "$3" <<'PY'
import json, sys
from pathlib import Path
kind, filename, name = sys.argv[1:]
path = Path(filename)
try:
    if path.is_symlink():
        raise ValueError("symbolic link")
    value = json.loads(path.read_text(encoding="utf-8"))
    if kind == "dashboard":
        ok = value.get("uid") == name
    elif kind == "provider":
        entries = value.get("providers", [])
        ok = (len(entries) == 1 and entries[0].get("name") == name
              and entries[0].get("type") == "file"
              and entries[0].get("options", {}).get("path") == f"/var/lib/grafana/dashboards/{name}")
    elif kind == "alerts":
        groups = value.get("groups", [])
        ok = (len(groups) == 1 and groups[0].get("name") == "honeypot-activity"
              and len(groups[0].get("rules", [])) == 1
              and groups[0]["rules"][0].get("uid") == "honeypot-activity")
    else:
        entries = value.get("datasources", [])
        ok = (len(entries) == 1 and entries[0].get("name") == "Honeypot Loki"
              and entries[0].get("type") == "loki"
              and entries[0].get("uid") == "qeeqbox-loki"
              and entries[0].get("url") == "http://127.0.0.1:3100")
    if not ok:
        raise ValueError("unexpected contents")
except (OSError, ValueError, TypeError, KeyError) as error:
    print(f"Refusing to overwrite {filename}: {error}", file=sys.stderr)
    sys.exit(1)
PY
}

for path in "$dashboard" "$provider" "$alerts" "$datasource" \
    "$old_dashboard" "$old_provider" "$old_alerts" "$old_datasource"; do
    if [ -L "$path" ]; then
        echo "Refusing to replace symbolic link $path" >&2
        exit 1
    fi
done
[ ! -e "$dashboard" ] || check_owned dashboard "$dashboard" honeypot
[ ! -e "$provider" ] || check_owned provider "$provider" honeypot
[ ! -e "$alerts" ] || check_owned alerts "$alerts" honeypot
[ ! -e "$datasource" ] || check_owned datasource "$datasource" honeypot
[ ! -e "$old_dashboard" ] || check_owned dashboard "$old_dashboard" honeypot-lab
[ ! -e "$old_provider" ] || check_owned provider "$old_provider" honeypot-lab
[ ! -e "$old_alerts" ] || check_owned alerts "$old_alerts" honeypot
[ ! -e "$old_datasource" ] || check_owned datasource "$old_datasource" honeypot

if [ -e "$old_provider" ] && [ ! -e "$old_dashboard" ]; then
    echo "Legacy dashboard file is missing; inspect the old Grafana provider before migrating." >&2
    exit 1
fi
if [ -d "$(dirname "$old_dashboard")" ] && \
   [ -n "$(find "$(dirname "$old_dashboard")" -mindepth 1 ! -name main.json -print -quit)" ]; then
    echo "The legacy dashboard directory contains other files; move them before migrating." >&2
    exit 1
fi
if [ -d "$(dirname "$dashboard")" ] && \
   [ -n "$(find "$(dirname "$dashboard")" -mindepth 1 ! -name main.json -print -quit)" ]; then
    echo "The Honeypot dashboard directory contains other files; move them before provisioning." >&2
    exit 1
fi
if [ -e "$old_datasource" ] && [ -e "$datasource" ]; then
    echo "Both legacy and current datasource files exist; resolve the duplicate before migrating." >&2
    exit 1
fi

install -d -m 0755 "$(dirname "$dashboard")" "$(dirname "$provider")" \
    "$(dirname "$alerts")" "$(dirname "$datasource")"
install -d -m 0700 /var/backups/honeypot-monitoring
backup=$(mktemp -d /var/backups/honeypot-monitoring/upgrade-XXXXXXXX)
for path in "$dashboard" "$provider" "$alerts" "$datasource" \
    "$old_dashboard" "$old_provider" "$old_alerts" "$old_datasource"; do
    if [ -e "$path" ]; then
        install -d -m 0700 "$backup$(dirname "$path")"
        cp -a -- "$path" "$backup$path"
    fi
done

rollback() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        echo "Provisioning failed; restoring files from $backup" >&2
        for path in "$dashboard" "$provider" "$alerts" "$datasource" \
            "$old_dashboard" "$old_provider" "$old_alerts" "$old_datasource"; do
            if [ -e "$backup$path" ]; then
                install -d "$(dirname "$path")"
                cp -a -- "$backup$path" "$path"
            else
                rm -f -- "$path"
            fi
        done
        systemctl restart grafana-server || true
    fi
    rm -rf -- "$staging"
    exit "$status"
}
trap rollback EXIT

if [ -e "$old_datasource" ]; then
    mv -- "$old_datasource" "$datasource"
elif [ -z "$existing_uid" ] && [ ! -e "$datasource" ] && \
     ! grep -rqF 'qeeqbox-loki' "$(dirname "$datasource")"; then
    install -m 0644 "$staging/datasource.yaml" "$datasource"
fi
if [ -e "$old_alerts" ]; then
    rm -f -- "$old_alerts"
fi
if [ -e "$old_dashboard" ]; then
    # Leave the old provider active for one restart with deletion enabled.
    # This removes the missing provisioned dashboard from Grafana's database.
    python3 - "$old_provider" <<'PY'
import json, sys
from pathlib import Path
provider = {"name": "honeypot-lab", "folder": "Honeypots", "type": "file",
            "disableDeletion": False, "editable": True,
            "options": {"path": "/var/lib/grafana/dashboards/honeypot-lab"}}
Path(sys.argv[1]).write_text(json.dumps({"apiVersion": 1, "providers": [provider]}), encoding="utf-8")
PY
    rm -f -- "$old_dashboard"
fi
install -m 0644 "$staging/dashboard.json" "$dashboard"
install -m 0644 "$staging/dashboards.yaml" "$provider"
install -m 0644 "$staging/alert-rules.yaml" "$alerts"
systemctl restart grafana-server
systemctl is-active --quiet grafana-server
wait_ready "${GRAFANA_HEALTH_URL:-http://127.0.0.1:3000/api/health}"
if [ -e "$old_provider" ]; then
    rm -f -- "$old_provider"
    systemctl restart grafana-server
    systemctl is-active --quiet grafana-server
    wait_ready "${GRAFANA_HEALTH_URL:-http://127.0.0.1:3000/api/health}"
fi
trap 'rm -rf -- "$staging"' EXIT
printf 'Provisioning backup: %s\n' "$backup"

if [ "$provision_only" = false ]; then
    printf '%s\n' 'Grafana and Loki are ready. Grafana user: admin.' \
        'Initial password: sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env'
fi
