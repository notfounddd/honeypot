#!/bin/sh
set -eu

cd "$(dirname "$0")"
printf '%s  %s\n' 3d4029689bc7e4444ec00abafa07f21e9c812b41f1123ab5bbe6f8c3e3f7ff8c grafana.asc | sha256sum -c -
key=/etc/apt/keyrings/honeypot-grafana.asc
install -d -m 0755 /etc/apt/keyrings
install -m 0644 grafana.asc "$key"

entry_for() {
    printf 'deb [signed-by=%s] %s stable main\n' "$key" "$1"
}

# Only replace a recognized Grafana source.
list=/etc/apt/sources.list.d/honeypot-grafana.list
legacy=/etc/apt/sources.list.d/grafana.list
primary=https://apt.grafana.com
alternate=https://packages.grafana.com/oss/deb
tuna=https://mirrors.tuna.tsinghua.edu.cn/grafana/apt
nju=https://mirrors.nju.edu.cn/grafana/apt
is_managed_entry() {
    for candidate in "$primary" "$alternate" "$tuna" "$nju"; do
        if [ "$1" = "$(entry_for "$candidate")" ]; then return 0; fi
    done
    return 1
}
is_legacy_source() {
    [ -f "$legacy" ] && [ ! -L "$legacy" ] || return 1
    value=$(cat "$legacy")
    is_managed_entry "$value" ||
    printf '%s\n' "$value" | grep -Eq '^deb \[signed-by=/etc/apt/keyrings/grafana\.(asc|gpg)\] https://apt\.grafana\.com stable main$'
}
if is_legacy_source; then
    if [ -e "$list" ]; then
        echo 'Both legacy and current Honeypot Grafana sources exist; resolve the duplicate.' >&2
        exit 1
    fi
    list=$legacy
fi
if [ -L "$list" ]; then
    echo "Refusing to replace symbolic link $list" >&2
    exit 1
fi
if [ -e "$list" ]; then
    current=$(cat "$list")
    if ! is_managed_entry "$current" &&
       ! { [ "$list" = "$legacy" ] && is_legacy_source; }; then
        echo "Refusing to replace unmanaged source $list" >&2
        exit 1
    fi
fi

tmp=$(mktemp -d)
chmod 0755 "$tmp"
trap 'rm -rf -- "$tmp"' EXIT
selected=
probe_apt() {
    apt-get -o APT::Update::Error-Mode=any \
        -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false \
        -o Acquire::Retries=1 -o Acquire::https::Timeout=15 \
        -o Dir::Etc::sourcelist="$tmp/probe.list" -o Dir::Etc::sourceparts=- \
        -o Dir::State::lists="$tmp/lists" -o APT::Get::List-Cleanup=0 update || return 1
    for package in grafana loki alloy; do
        apt-cache -o Dir::Etc::sourcelist="$tmp/probe.list" -o Dir::Etc::sourceparts=- \
            -o Dir::State::lists="$tmp/lists" -o Dir::Cache::pkgcache= \
            -o Dir::Cache::srcpkgcache= madison "$package" | grep -q . || return 1
    done
}
for url in "$primary" "$alternate" "$tuna" "$nju"; do
    echo "Checking Grafana APT source: $url"
    mkdir -p "$tmp/lists"
    entry_for "$url" > "$tmp/probe.list"
    # Isolate the probe from other configured repositories and cached indexes.
    if probe_apt; then
        selected=$url
        break
    fi
    # A failed probe must not leave indexes that could satisfy the next probe.
    rm -rf -- "$tmp/lists"
done
if [ -z "$selected" ]; then
    echo 'No reachable, signed Grafana APT source with the required packages. Check network/proxy access or use a trusted system mirror with HONEYPOT_SYSTEM_REPOS=1.' >&2
    exit 1
fi
install -d -m 0755 /etc/apt/sources.list.d
if [ -e "$list" ]; then cp -p -- "$list" "$tmp/previous"; fi
entry_for "$selected" > "$tmp/entry"
install -m 0644 "$tmp/entry" "$list"
if ! apt-get update; then
    if [ -e "$tmp/previous" ]; then
        install -m 0644 "$tmp/previous" "$list"
    else
        rm -f -- "$list"
    fi
    echo 'System APT update failed; restored the previous Honeypot source.' >&2
    exit 1
fi
echo "Using Grafana APT source: $selected"
