#!/bin/bash
# Run inside a disposable mount and network namespace, as root.
set -euo pipefail
binary=$1
# udp (default) or tcp. Both use the kernel offload where ovpn is loaded.
protocol=${2:-udp}
case $protocol in
    udp) server_proto=udp4 client_proto=udp4 ;;
    tcp) server_proto=tcp4-server client_proto=tcp-client ;;
    *) printf 'Unknown protocol %s\n' "$protocol"; exit 2 ;;
esac
mount -t tmpfs tmpfs /run
mount -t sysfs sysfs /sys
mkdir -m 0700 /run/mustela-openvpn
work=$(mktemp -d)
client=
server=
feeder=
cleanup() {
    [[ -z $feeder ]] || kill "$feeder" 2>/dev/null || :
    [[ -z $client ]] || kill "$client" 2>/dev/null || :
    [[ -z $server ]] || kill "$server" 2>/dev/null || :
    if [[ -n $client ]]; then wait "$client" 2>/dev/null || :; fi
    if [[ -n $server ]]; then wait "$server" 2>/dev/null || :; fi
    ip netns delete mustela-smoke 2>/dev/null || :
    rm -rf -- "$work"
}
trap cleanup EXIT
failure() {
    printf 'OpenVPN 3 smoke failed at %s\n' "$stage"
    if [[ -f /run/mustela-openvpn/core-ready ]]; then
        printf 'Ready DNS: '; tr '\n' ' ' </run/mustela-openvpn/core-ready; printf '\n'
    fi
    ip route get 198.51.100.1 2>/dev/null || :
    cat "$work/client.log" "$work/server.log" 2>/dev/null || :
}
stage=setup
trap failure ERR
if ip link add dco-test type ovpn 2>/dev/null; then
    ip link del dco-test
    MUSTELA_REQUIRE_OVPN=1
    printf '%s\n' 'Kernel ovpn available. Requiring offload and tunnel traffic.'
else
    printf '%s\n' 'Kernel ovpn unavailable. Testing userspace fallback.'
fi

ip netns add mustela-smoke
ip link add smoke-in type veth peer name smoke-out
ip link set smoke-out netns mustela-smoke
ip addr add 192.0.2.2/30 dev smoke-in
ip link set smoke-in up
ip link set lo up
ip route add default via 192.0.2.1
ip -n mustela-smoke addr add 192.0.2.1/30 dev smoke-out
ip -n mustela-smoke link set smoke-out up
ip -n mustela-smoke link set lo up
# Behind the gateway, as a real server is, so only its host route keeps it out of the tunnel.
ip -n mustela-smoke addr add 203.0.113.1/32 dev lo

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1     -subj "/CN=Mustela VPN Smoke CA" -addext 'basicConstraints=critical,CA:true'     -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
for peer in server client; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes         -subj "/CN=$peer" -keyout "$work/$peer.key" -out "$work/$peer.csr" 2>/dev/null
    printf 'basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=%sAuth\n' "$peer" > "$work/$peer.ext"
    openssl x509 -req -in "$work/$peer.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key"         -CAcreateserial -days 1 -extfile "$work/$peer.ext" -out "$work/$peer.crt" 2>/dev/null
done

ip netns exec mustela-smoke openvpn --local 203.0.113.1 --proto $server_proto --port 1194     --dev smoke-tun --dev-type tun --topology subnet --server 10.67.0.0 255.255.255.0     --dh none --ca "$work/ca.crt" --cert "$work/server.crt" --key "$work/server.key"     --disable-dco --push 'dhcp-option DNS 10.67.0.1' --verb 3 > "$work/server.log" 2>&1 &
server=$!
for _ in $(seq 1 30); do
    if grep -q 'Initialization Sequence Completed' "$work/server.log"; then break; fi
    kill -0 "$server"
    sleep .1
done

{
    printf '%s\n' client 'dev mustela0' 'dev-type tun' nobind 'remote-cert-tls server' 'tls-version-min 1.2' 'redirect-gateway def1' "remote 203.0.113.1 1194 $client_proto"
    for item in ca:ca.crt cert:client.crt key:client.key; do
        printf '<%s>\n' "${item%%:*}"
        cat "$work/${item#*:}"
        printf '</%s>\n' "${item%%:*}"
    done
} > "$work/client.ovpn"
# The kill switch's rules (core/src/kill_switch.rs): only the client's marked packets reach the server.
stage=kill-switch
nft -f - <<RULES
table inet mustela_killswitch {
    chain outbound { type filter hook output priority filter; policy drop;
        oifname { "lo", "mustela0" } accept;
        ip daddr 203.0.113.1 meta mark 42427 $protocol dport 1194 accept;
    }
}
RULES
# The service's routing rules for those packets (core/src/route_guard.rs): never into the tunnel itself.
ip rule add priority 11028 fwmark 42427 lookup main suppress_ifgroup 42425
ip rule add priority 11028 fwmark 42427 unreachable
# Another program, even root's, does not get through the opening.
other_program_blocked() { ! timeout 2 bash -c "echo stray > /dev/$protocol/203.0.113.1/1194" 2>/dev/null; }
other_program_blocked
stage=connect
# As the service does: the profile and its end marker, then standard input
# stays open until the service asks the client to stop.
mkfifo "$work/input"
{ cat "$work/client.ovpn"; echo '</mustela-profile>'; exec sleep 600; } > "$work/input" 2>/dev/null &
feeder=$!
"$binary" --openvpn3-client < "$work/input" > "$work/client.log" 2>&1 &
client=$!
for _ in $(seq 1 100); do
    if [[ -e /run/mustela-openvpn/core-ready ]]; then break; fi
    if ! kill -0 "$client" 2>/dev/null; then
        wait "$client" || :
        failure
        exit 1
    fi
    sleep .1
done
stage=provider-DNS
grep -Fx '10.67.0.1' /run/mustela-openvpn/core-ready
stage=connected-gateway
grep -Fx 'remote 203.0.113.1' /run/mustela-openvpn/core-ready
stage=full-tunnel-route
ip route get 198.51.100.1 | grep -F 'dev mustela0'
if ip route get 198.51.100.1 mark 42427 2>/dev/null; then failure; exit 1; fi
stage=data-channel-offload
if [[ ${MUSTELA_REQUIRE_OVPN:-0} == 1 ]]; then
    ip -d -j link show dev mustela0 | grep -Eq '"info_kind"[[:space:]]*:[[:space:]]*"ovpn"'
    ip netns exec mustela-smoke ping -w 4 -c 1 10.67.0.2
fi
stage=kill-switch-connected
other_program_blocked
stage=network-return
# A stand-in resolvectl records what the client sets on the recreated link.
mkdir "$work/bin"
printf '#!/bin/sh\necho "$@" >> %s\n' "$work/resolvectl.log" > "$work/bin/resolvectl"
chmod +x "$work/bin/resolvectl"
mount --bind "$work/bin/resolvectl" "$(command -v resolvectl)"
echo '00000000-0000-4000-8000-000000000000 default' > /run/mustela-openvpn-status
# The link going down takes the server's host route with it. The client must notice the
# network's return and reconnect, long before OpenVPN's own ping timeout.
connections=$(grep -c 'CONNECTED' "$work/client.log")
ip link set smoke-in down
sleep 1
ip link set smoke-in up
ip route add default via 192.0.2.1
for _ in $(seq 1 100); do
    if (( $(grep -c 'CONNECTED' "$work/client.log") > connections )); then break; fi
    sleep .1
done
(( $(grep -c 'CONNECTED' "$work/client.log") > connections ))
ip route get 203.0.113.1 | grep -F 'dev smoke-in'
ip route get 198.51.100.1 | grep -F 'dev mustela0'
stage=dns-return
for _ in $(seq 1 20); do
    if grep -q domain "$work/resolvectl.log" 2>/dev/null; then break; fi
    sleep .1
done
grep -Fx 'dns mustela0 10.67.0.1' "$work/resolvectl.log"
grep -Fx 'domain mustela0 ~.' "$work/resolvectl.log"
stage=graceful-stop
# Closing standard input asks the client to disconnect.
kill "$feeder"
feeder=
for _ in $(seq 1 30); do
    if ! kill -0 "$client" 2>/dev/null; then break; fi
    sleep .1
done
if kill -0 "$client" 2>/dev/null; then
    stage=graceful-stop-timeout
    failure
    exit 1
fi
if wait "$client"; then
    client=
else
    status=$?
    client=
    stage="graceful-stop-exit-$status"
    failure
    exit 1
fi
stage=normal-route-restored
test ! -e /sys/class/net/mustela0
ip route get 198.51.100.1 | grep -F 'dev smoke-in'
