#!/bin/sh
set -eu

legacy=/etc/honeypot-lab
legacy_unit=/etc/systemd/system/honeypot-lab.service
legacy_tunnel=/etc/systemd/system/honeypot-lab-tunnel.service
config=/etc/honeypot
alloy=/etc/alloy/config.alloy

if [ ! -f "$legacy/config.json" ] || { [ ! -f "$legacy_unit" ] && [ ! -f "$legacy_tunnel" ]; }; then
    exit 0
fi

running_or_enabled() {
    systemctl is-active --quiet "$1" || systemctl is-enabled --quiet "$1"
}

if [ ! -f "$config/config.json" ]; then
    install -o root -g honeypot -m 0640 "$legacy/config.json" "$config/config.json"
fi
for name in known_hosts id_ed25519.pub; do
    if [ -f "$legacy/ssh/$name" ] && [ ! -e "$config/ssh/$name" ]; then
        install -o root -g honeypot-tunnel -m 0640 "$legacy/ssh/$name" "$config/ssh/$name"
    fi
done
if [ -f "$legacy/ssh/id_ed25519" ] && [ ! -e "$config/ssh/id_ed25519" ]; then
    install -o honeypot-tunnel -g honeypot-tunnel -m 0600 \
        "$legacy/ssh/id_ed25519" "$config/ssh/id_ed25519"
fi
if [ -d /var/lib/honeypot-lab/ssh-keys ]; then
    keys=/var/lib/honeypot/ssh-keys
    install -d -o honeypot -g honeypot -m 0700 "$keys"
    for key in /var/lib/honeypot-lab/ssh-keys/*.rsa; do
        if [ -f "$key" ] && [ ! -e "$keys/${key##*/}" ]; then
            install -o honeypot -g honeypot -m 0600 "$key" "$keys/"
        fi
    done
fi
honeypot check

decoys=false
tunnel=false
delivery=false
if running_or_enabled honeypot-lab.service; then decoys=true; fi
if running_or_enabled honeypot-lab-tunnel.service; then tunnel=true; fi
if [ "$tunnel" = true ] || { [ -f "$alloy" ] && grep -qx '// BEGIN HONEYPOT LAB' "$alloy"; }; then
    delivery=true
fi

install -d -m 0700 /var/backups/honeypot
backup=$(mktemp -d /var/backups/honeypot/rename.XXXXXX)
if [ "$delivery" = true ] && [ -f "$alloy" ]; then
    cp -p "$alloy" "$backup/alloy.conf"
fi

rollback() {
    systemctl disable --now honeypot.service honeypot-tunnel.service || true
    for unit in "$legacy_unit" "$legacy_tunnel"; do
        if [ -f "$backup/${unit##*/}" ]; then mv -- "$backup/${unit##*/}" "$unit"; fi
    done
    systemctl daemon-reload
    if [ "$decoys" = true ]; then systemctl enable --now honeypot-lab.service || true; fi
    if [ "$tunnel" = true ]; then systemctl enable --now honeypot-lab-tunnel.service || true; fi
    if [ -f "$backup/alloy.conf" ]; then
        cp -p "$backup/alloy.conf" "$alloy"
        systemctl restart alloy || true
    fi
}
trap 'status=$?; if [ "$status" -ne 0 ]; then rollback; fi' EXIT

if [ -f "$legacy_unit" ]; then systemctl stop honeypot-lab.service; fi
if [ -f "$legacy_tunnel" ]; then systemctl stop honeypot-lab-tunnel.service; fi
if [ "$decoys" = true ]; then systemctl enable --now honeypot.service; fi
if [ "$delivery" = true ]; then honeypot collector-apply; fi

for unit in "$legacy_unit" "$legacy_tunnel"; do
    if [ -f "$unit" ]; then
        systemctl disable "${unit##*/}"
        mv -- "$unit" "$backup/"
    fi
done
if [ "$(readlink /usr/local/bin/honeypot-lab || true)" = /opt/honeypot-lab/venv/bin/honeypot-lab ]; then
    mv -- /usr/local/bin/honeypot-lab "$backup/legacy-cli"
fi
systemctl daemon-reload
trap - EXIT
printf 'Migrated previous configuration and SSH keys. Service backup: %s\n' "$backup"
