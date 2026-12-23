#!/bin/sh
set -eu

cd "$(dirname "$0")"
printf '%s  %s\n' 3d4029689bc7e4444ec00abafa07f21e9c812b41f1123ab5bbe6f8c3e3f7ff8c grafana.asc | sha256sum -c -
keyfile=/etc/pki/rpm-gpg/RPM-GPG-KEY-honeypot-grafana
repo=/etc/yum.repos.d/honeypot-grafana.repo
primary=https://rpm.grafana.com
alternate=https://packages.grafana.com/oss/rpm

repo_for() {
    cat <<EOF
# Managed by Honeypot
[honeypot-grafana]
name=Grafana
baseurl=$1
repo_gpgcheck=1
gpgcheck=1
enabled=1
gpgkey=file://$keyfile
sslverify=1
EOF
}

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
if [ -L "$repo" ]; then
    echo "Refusing to replace symbolic link $repo" >&2
    exit 1
fi
if [ -e "$repo" ]; then
    repo_for "$primary" > "$tmp/primary"
    repo_for "$alternate" > "$tmp/alternate"
    if ! cmp -s "$repo" "$tmp/primary" && ! cmp -s "$repo" "$tmp/alternate"; then
        echo "Refusing to overwrite unmanaged $repo" >&2
        exit 1
    fi
fi
install -d -m 0755 /etc/pki/rpm-gpg /etc/yum.repos.d
install -m 0644 grafana.asc "$keyfile"
rpm --import "$keyfile"
selected=
for url in "$primary" "$alternate"; do
    echo "Checking Grafana DNF source: $url"
    repo_for "$url" > "$tmp/honeypot-grafana.repo"
    # Use a separate cache and only this repository during the probe.
    if dnf --setopt=reposdir="$tmp" --setopt=cachedir="$tmp/cache" \
        --disablerepo='*' --enablerepo=honeypot-grafana makecache --refresh -y; then
        selected=$url
        break
    fi
    rm -rf -- "$tmp/cache"
done
if [ -z "$selected" ]; then
    echo 'No reachable, signed Grafana RPM source. Check network/proxy access or use a trusted system mirror with HONEYPOT_SYSTEM_REPOS=1.' >&2
    exit 1
fi
repo_for "$selected" > "$tmp/selected"
install -m 0644 "$tmp/selected" "$repo"
echo "Using Grafana DNF source: $selected"
