#!/bin/sh
# Run only in a fresh, disposable mount and network namespace on a Linux test runner.
set -eu
mount -t tmpfs tmpfs /run
ip link set lo up
ip netns add client
ip link add lab0 type veth peer name peer0 netns client
ip addr add 192.0.2.1/24 dev lab0
ip link set lab0 up
ip -n client addr add 192.0.2.10/24 dev peer0
ip -n client link set peer0 up
export PYTHONUNBUFFERED=1
for mode in ipvlan macvlan; do
    cat > test.json <<EOF
{"network_mode":"$mode","interface":"lab0","resolve_hostname":false,"hosts":[
{"ip":"192.0.2.2","hostname":"first","os":"linux","services":[{"protocol":"http","port":80,"version":"test"}]},
{"ip":"192.0.2.3","hostname":"second","os":"windows","services":[{"protocol":"http","port":80,"version":"test"}]}]}
EOF
    python3 -m honeypot --config test.json network-up
    python3 -m honeypot --config test.json --service-user nobody run > events &
    pid=$!
    for i in 2 3; do
        ip netns exec client ping -c 1 -W 3 192.0.2.$i
        ip netns exec client curl --noproxy '*' -fsS --retry 5 --retry-connrefused --retry-delay 1 --max-time 3 http://192.0.2.$i/
    done
    python3 - <<'PY'
import json
from honeypot.doctor import virtual_check
config = json.load(open("test.json"))
for host in config["hosts"]:
    result = virtual_check(host, config["network_mode"])
    print(result)
    assert result["status"] == "healthy"
PY
    if ip netns exec hpv-c0000202 ping -c 1 -W 1 192.0.2.10; then exit 1; fi
    grep -q '192.0.2.10' events
    grep -q 'decoy_mac' events
    kill "$pid"
    wait "$pid"
    python3 -m honeypot network-down
    test ! -e /run/netns/hpv-c0000202
    test ! -e /run/netns/hpv-c0000203
done
