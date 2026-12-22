#!/bin/sh
set -eu
hp_dir="$PWD/deploy/monitoring"
. "$hp_dir/packages.sh"
fp=$(gpg --batch --show-keys --with-colons "$hp_dir/grafana.asc" | awk -F: '$1=="fpr"{print $10; exit}')
test "$fp" = B53AE77BADB630A683046005963FA27710458545
printf '%s  %s\n' 3d4029689bc7e4444ec00abafa07f21e9c812b41f1123ab5bbe6f8c3e3f7ff8c "$hp_dir/grafana.asc" | sha256sum -c -
hp_detect
test "$hp_family" = apt
test "$hp_ssh_service" = ssh
hp_install() { echo "$*"; }
hp_sensor_base | grep -q 'python3-venv iproute2 iputils-arping'
hp_family=dnf
hp_python=python3.11
hp_sensor_base | grep -q 'python3.11-pip iproute iputils'
hp_sensor_deps | grep -qx alloy
hp_monitor_packages | grep -qx 'grafana loki'
HONEYPOT_PREINSTALLED=1
hp_detect
test "$hp_family" = preinstalled
test -z "$(hp_sensor_base)"
