#!/bin/bash
# Live handoff smoke test: host2 hands every tunnel and its conntrack table to a fresh copy of itself while
# lighthouse1 pings it and streams data down a tcp connection host2 opened. host2's inbound rules allow icmp
# alone, so that data is only let in by conntrack. host2 sends nothing but acks for what it received, so a
# flow conntrack forgot never recovers: the stream only survives if conntrack moved over too.
#
# Needs build/linux-amd64/{nebula,nebula-cert} from `make bin-docker`.

set -e -o pipefail

cd "$(dirname "$0")"
ROOT="$(cd ../../.. && pwd)"
WORK="$PWD/build-handoff"
NETWORK="nebula-handoff-smoke"
IMAGE="nebula:handoff-smoke"
LOGS="$PWD/logs-handoff"

cleanup() {
    set +e
    docker kill lighthouse1-handoff host2-handoff >/dev/null 2>&1
    docker network rm "$NETWORK" >/dev/null 2>&1
}
trap cleanup EXIT

rm -rf "$WORK" "$LOGS"
mkdir -p "$WORK" "$LOGS"
cp "$ROOT/build/linux-amd64/nebula" "$ROOT/build/linux-amd64/nebula-cert" "$WORK/"
# The "upgraded" binary the running host2 hands off to
cp "$ROOT/build/linux-amd64/nebula" "$WORK/nebula-new"
chmod 0755 "$WORK"/nebula*

docker network rm "$NETWORK" >/dev/null 2>&1 || true
for candidate in 172.29.0.0/24 10.97.0.0/24 192.168.231.0/24; do
    if docker network create --subnet "$candidate" "$NETWORK" >/dev/null 2>&1; then
        break
    fi
done
SUBNET="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NETWORK")"
PREFIX="${SUBNET%/*}"
PREFIX="${PREFIX%.*}"
LIGHTHOUSE_IP="$PREFIX.2"
HOST2_IP="$PREFIX.3"

(
    cd "$WORK"
    ./nebula-cert ca -curve "${CURVE:-25519}" -name "Handoff Smoke"
    ./nebula-cert sign -name lighthouse1 -groups lighthouse -ip 192.168.100.1/24
    ./nebula-cert sign -name host2 -groups host -ip 192.168.100.2/24

    HOST=lighthouse1 AM_LIGHTHOUSE=true ../genconfig.sh >lighthouse1.yml </dev/null

    HOST=host2 LIGHTHOUSES="192.168.100.1 $LIGHTHOUSE_IP:4242" \
        INBOUND='[{"port": "any", "proto": "icmp", "host": "any"}]' \
        ../genconfig.sh >host2.yml <<EOF
handoff:
  enabled: true
  binary: /nebula/nebula-new
logging:
  level: info
EOF
)

cat >"$WORK/Dockerfile" <<'EOF'
FROM ubuntu:jammy
RUN apt-get update && apt-get install -y iputils-ping ncat procps
ADD . /nebula
WORKDIR /nebula
EOF
docker build -q -t "$IMAGE" "$WORK" >/dev/null

# The container's init stays up after the original nebula exits, the way systemd would with the new MAINPID
RUN_ARGS=(--rm --init --network "$NETWORK" --device /dev/net/tun:/dev/net/tun --cap-add NET_ADMIN --entrypoint /bin/bash)
docker run --name lighthouse1-handoff --ip "$LIGHTHOUSE_IP" "${RUN_ARGS[@]}" "$IMAGE" \
    -c './nebula -config lighthouse1.yml' >"$LOGS/lighthouse1" 2>&1 &
sleep 1
docker run --name host2-handoff --ip "$HOST2_IP" "${RUN_ARGS[@]}" "$IMAGE" \
    -c './nebula -config host2.yml & sleep infinity' >"$LOGS/host2" 2>&1 &
sleep 3

docker exec lighthouse1-handoff ping -c1 -W2 192.168.100.2
OLD_PID="$(docker exec host2-handoff pgrep -o -x 'nebula|nebula-new')"

# host2 connects out to lighthouse1, which streams one line every 20ms for 8s
docker exec -d lighthouse1-handoff bash -c 'for i in $(seq 1 400); do echo $i; sleep 0.02; done | ncat -l --send-only 9000'
sleep 0.5
docker exec host2-handoff bash -c 'timeout 30 ncat --recv-only 192.168.100.1 9000 >/tmp/recv' &
STREAM=$!
docker exec lighthouse1-handoff ping -q -i 0.01 -c 800 -W1 192.168.100.2 >"$LOGS/ping" 2>&1 &
PING=$!

sleep 3
handshakes() { grep -c -E 'Handshake message (sent|received)' "$LOGS/lighthouse1" "$LOGS/host2" | awk -F: '{s+=$2} END {print s}'; }
HANDSHAKES_BEFORE="$(handshakes)"
echo " *** handing off host2 (pid $OLD_PID)"
docker exec host2-handoff kill -USR2 "$OLD_PID"

wait $STREAM || { echo "tcp stream through host2 broke"; STREAM_FAILED=1; }
wait $PING || true
sleep 1

NEW_PID="$(docker exec host2-handoff pgrep -o -x 'nebula|nebula-new' || true)"
RECEIVED="$(docker exec host2-handoff sh -c 'wc -l </tmp/recv')"

echo
echo " *** results"
cat "$LOGS/ping"
echo "old pid $OLD_PID, new pid $NEW_PID, lines received $RECEIVED/400"
grep -h -E 'Handoff|handoff|Took over' "$LOGS/host2" || true

FAIL=0
[ -n "$NEW_PID" ] && [ "$NEW_PID" != "$OLD_PID" ] || { echo "FAIL: host2 was not replaced"; FAIL=1; }
[ "$(docker exec host2-handoff pgrep -c -x 'nebula|nebula-new')" = 1 ] || { echo "FAIL: expected exactly one nebula"; FAIL=1; }
[ "$RECEIVED" = 400 ] || { echo "FAIL: tcp stream lost data"; FAIL=1; }
[ -z "$STREAM_FAILED" ] || FAIL=1
grep -q 'Handoff complete' "$LOGS/host2" || { echo "FAIL: parent did not complete the handoff"; FAIL=1; }
# No tunnel may be re-established, the whole point is to keep the existing ones
[ "$(handshakes)" = "$HANDSHAKES_BEFORE" ] || { echo "FAIL: a handshake happened during the handoff"; FAIL=1; }
docker exec lighthouse1-handoff ping -c1 -W2 192.168.100.2 >/dev/null || { echo "FAIL: host2 unreachable after handoff"; FAIL=1; }

exit $FAIL
