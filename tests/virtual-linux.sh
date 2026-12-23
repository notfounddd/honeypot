#!/bin/sh
# Run only in a fresh, disposable mount and network namespace on a Linux test runner.
set -eu
mount -t tmpfs tmpfs /run
ip link set lo up
PYTHONPATH=. python3 tests/interfaces-linux.py
# A new installation must stay idle with no decoy network or listeners.
python3 -m honeypot --config default.json network-up
python3 -m honeypot --config default.json --service-user nobody run &
idle=$!
sleep 1
kill -0 "$idle"
test "$(cat /proc/$idle/comm)" = sleep
test -z "$(ip netns list)"
test -z "$(ip -o link show | grep -v ' lo:' || true)"
test -z "$(ss -H -lnt)"
kill "$idle"
wait "$idle" || test "$?" = 143
python3 -m honeypot network-down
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

# Local L2 and routed decoys must run together on the same sensor.
cat > test-multi.json <<'EOF'
{"network_mode":"multi","resolve_hostname":false,"networks":[
 {"id":"aaaaaaaaaaaaaaaa","name":"LAN","network_mode":"ipvlan","interface":"lab0"},
 {"id":"bbbbbbbbbbbbbbbb","name":"Servers","network_mode":"routed","interface":"lab0","pool":"192.168.50.0/24","route_scope":"subnet"}],
 "hosts":[
 {"network_id":"aaaaaaaaaaaaaaaa","ip":"192.0.2.2","hostname":"first","os":"linux","services":[{"protocol":"http","port":80,"version":"test"}]},
 {"network_id":"bbbbbbbbbbbbbbbb","ip":"192.168.50.50","hostname":"second","os":"linux","services":[{"protocol":"http","port":80,"version":"test"}]}]}
EOF
python3 -m honeypot --config test-multi.json network-up
ip -n client route add 192.168.50.0/24 via 192.0.2.1
python3 -m honeypot --config test-multi.json --service-user nobody run > multi-events &
pid=$!
for address in 192.0.2.2 192.168.50.50; do
    ip netns exec client curl --noproxy '*' -fsS --retry 10 --retry-connrefused --retry-delay 1 --max-time 3 "http://$address/"
done
grep -q '"network_name":"LAN"' multi-events
grep -q '"network_name":"Servers"' multi-events
python3 -m honeypot --config test-multi.json routes | grep -F 'gateway=192.0.2.1'
kill "$pid"
wait "$pid"
python3 -m honeypot network-down
ip -n client route del 192.168.50.0/24 via 192.0.2.1

# The existing client namespace acts as the upstream router for a second LAN.
ip netns add workstation
ip -n client link add inside type veth peer name eth0 netns workstation
ip -n client addr add 198.51.100.1/24 dev inside
ip -n client link set inside up
ip -n workstation addr add 198.51.100.10/24 dev eth0
ip -n workstation link set eth0 up
ip -n workstation route add default via 198.51.100.1
ip netns exec client sysctl -qw net.ipv4.ip_forward=1
ip route add default via 192.0.2.10
for scope in hosts subnet; do
    cat > test.json <<EOF
{"network_mode":"routed","route_scope":"$scope","interface":"lab0","pool":"192.168.50.0/24",
 "hosts":[{"ip":"192.168.50.50","hostname":"demo","os":"linux","services":[{"protocol":"http","port":80,"version":"test"}]}]}
EOF
    python3 -m honeypot --config test.json network-up
    python3 -m honeypot --config test.json routes > guide
    dest=192.168.50.50/32
    if [ "$scope" = subnet ]; then dest=192.168.50.0/24; fi
    grep -F "sudo ip route add $dest via 192.0.2.1" guide
    ip -n client route add "$dest" via 192.0.2.1
    ip netns exec workstation ping -c 1 -W 3 192.168.50.50
    ip -n client route del "$dest" via 192.0.2.1
    python3 -m honeypot network-down
done
