#!/bin/sh
# Package management helpers. Source with hp_dir set to deploy/monitoring.
# HONEYPOT_OFFLINE=1 uses package-manager caches and configured local repositories.
# HONEYPOT_SYSTEM_REPOS=1 uses only repositories already configured by the operator.
# HONEYPOT_PREINSTALLED=1 skips package management entirely.

hp_detect() {
    command -v systemctl >/dev/null 2>&1 || {
        echo 'Honeypot requires systemd.' >&2
        return 1
    }
    [ -d /run/systemd/system ] || {
        echo 'A running systemd system is required.' >&2
        return 1
    }
    hp_detect_packages
}

hp_detect_packages() {
    hp_python=python3
    hp_ssh_service=sshd
    if [ "${HONEYPOT_PREINSTALLED:-0}" = 1 ]; then
        hp_family=preinstalled
    elif command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
        hp_family=apt
        hp_ssh_service=ssh
    elif command -v dnf >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1; then
        hp_family=dnf
    else
        echo 'No supported package manager. Install dependencies manually and set HONEYPOT_PREINSTALLED=1.' >&2
        return 1
    fi
    if [ "$hp_family" = preinstalled ]; then
        if [ "$(systemctl show -p LoadState --value ssh.service 2>/dev/null || true)" = loaded ]; then
            hp_ssh_service=ssh
        fi
    fi
    if command -v "$hp_python" >/dev/null 2>&1 &&
       "$hp_python" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
        :
    elif command -v python3.11 >/dev/null 2>&1; then
        hp_python=python3.11
    elif command -v "$hp_python" >/dev/null 2>&1 && [ "$hp_family" != preinstalled ]; then
        hp_python=python3.11
    elif [ "$hp_family" = dnf ] && [ -r /etc/os-release ] &&
         grep -Eq '^ID="?(rhel|rocky|almalinux|centos)"?$' /etc/os-release; then
        hp_python=python3.11
    elif [ "$hp_family" = preinstalled ]; then
        echo 'Python 3.11 or newer is required.' >&2
        return 1
    fi
}

hp_installed() {
    case "$hp_family" in
        apt) [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)" = installed ] ;;
        dnf) rpm -q -- "$1" >/dev/null 2>&1 ;;
        preinstalled) command -v "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

hp_install() {
    case "$hp_family" in
        apt)
            if [ "${HONEYPOT_OFFLINE:-0}" = 1 ]; then
                DEBIAN_FRONTEND=noninteractive apt-get --no-download install -y "$@"
            else
                DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
            fi
            ;;
        dnf)
            if [ "${HONEYPOT_OFFLINE:-0}" = 1 ]; then
                dnf --cacheonly install -y "$@"
            else
                dnf install -y "$@"
            fi
            ;;
        preinstalled) : ;;
        *) echo 'Call hp_detect first.' >&2; return 1 ;;
    esac
}

hp_prepare() {
    [ "$hp_family" != preinstalled ] || return 0
    if [ "${HONEYPOT_OFFLINE:-0}" = 1 ]; then return 0; fi
    if [ "${HONEYPOT_SYSTEM_REPOS:-0}" = 1 ]; then
        if [ "$hp_family" = apt ]; then apt-get update; fi
        return 0
    fi
    case "$hp_family" in
        apt) sh "$hp_dir/setup-grafana-apt.sh" ;;
        dnf) sh "$hp_dir/setup-grafana-dnf.sh" ;;
        *) echo 'Call hp_detect first.' >&2; return 1 ;;
    esac
}

hp_monitor_deps() {
    case "$hp_family" in
        apt) hp_install ca-certificates curl openssl "$hp_python" openssh-server ;;
        dnf)
            hp_install ca-certificates openssl "$hp_python" openssh-server
            if ! command -v curl >/dev/null 2>&1; then hp_install curl; fi
            ;;
        preinstalled) : ;;
        *) return 1 ;;
    esac
}

hp_monitor_packages() {
    hp_install grafana loki
}

hp_sensor_base() {
    case "$hp_family" in
        apt)
            if [ "$hp_python" = python3.11 ]; then
                hp_install python3.11 python3.11-venv iproute2 iputils-arping nftables util-linux openssh-client
            else
                hp_install python3 python3-venv iproute2 iputils-arping nftables util-linux openssh-client
            fi
            ;;
        dnf)
            if [ "$hp_python" = python3.11 ]; then
                hp_install python3.11 python3.11-pip iproute iputils nftables util-linux shadow-utils openssh-clients
            else
                hp_install python3 python3-pip iproute iputils nftables util-linux shadow-utils openssh-clients
            fi
            ;;
        preinstalled) : ;;
        *) return 1 ;;
    esac
}

hp_sensor_deps() {
    hp_sensor_base || return 1
    hp_install alloy
}
