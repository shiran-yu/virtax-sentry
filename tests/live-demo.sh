#!/usr/bin/env bash
# Shows sentry on a running node with machines of its own: "guarded" may reach one name, "free" may reach all, and a fork of
# guarded, which nobody gives a policy, may reach what guarded may and spends the same budget.
# Needs sudo, sentryd running (README), and `vx` with a login or with VIRTAX_API and VIRTAX_API_KEY in the environment.
# Asks example.com and example.org a few times, nobody else.
# Makes one network, two machines, a point and a fork, and takes them away again. Exit 0 only if every line says PASS.
set -uo pipefail
IMAGE=${IMAGE:-mirror.gcr.io/library/python:3.14-alpine}; YES=example.com; NO=example.org
ID=sentry-demo-$$; FAILED=0; MADE=(); DISKS=(); NET=; POINT=
json() { vx --json "$@"; }
inside() { timeout 40 vx machine exec --no-terminal "$@" 2>&1; }
# `arm` runs vx, and a key in the environment does not get through sudo by itself.
sentry() { sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY sentryctl "$@"; }
field() { python3 -c "import json, sys; d = json.load(sys.stdin); print($1)"; }
clean() {
  for m in "${MADE[@]}"; do vx machine stop "$m" --force --wait; vx machine remove "$m" --disks all; done >/dev/null 2>&1
  [ -z "$POINT" ] || vx point remove "$POINT" >/dev/null 2>&1
  for d in "${DISKS[@]}"; do vx disk remove "$d"; done >/dev/null 2>&1     # still there only if its machine never came to be
  [ -z "$NET" ] || vx network remove "$NET" >/dev/null 2>&1
}
trap clean EXIT; trap 'exit 130' INT TERM
stop() { echo "cannot run: $*" >&2; exit 2; }
check() {   # WHAT WANT GOT
  if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1: wanted $2, got $3"; FAILED=$((FAILED + 1)); fi
}
machine() {   # NAME EGRESS ; MACHINE is its id
  local disk; disk=$(json disk from-image "$IMAGE" --name "$ID-$1" | field 'd["id"]') || stop "no disk for $1"
  DISKS+=("$disk"); timeout 300 vx disk wait "$disk" >/dev/null 2>&1
  MACHINE=$(json machine create "$disk" --name "$ID-$1" --net "eth0=$NET" --memory 512M --egress "eth0=$2" --wait --command /bin/sleep -- infinity | field 'd["id"]') || stop "no machine $1"
  MADE+=("$MACHINE")
}
# In the guest: does the server at this address (or name) answer a TLS client that asks for NAME?
tls() {   # MACHINE ADDRESS NAME
  inside "$1" -- python3 -c '
import socket, ssl, sys
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
try:
    with c.wrap_socket(socket.create_connection((sys.argv[1], 443), 5), server_hostname=sys.argv[2]) as s:
        s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + sys.argv[2].encode() + b"\r\n\r\n"); print("answered" if s.recv(4) == b"HTTP" else "silent")
except OSError: print("refused")' "$2" "$3" | tail -1
}
dns() {   # MACHINE NAME [SERVER] ; "answered" if there is an address
  inside "$1" -- python3 -c '
import socket, struct, sys
q = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0" + b"".join(bytes([len(l)]) + l.encode() for l in sys.argv[1].split(".")) + b"\0\0\x01\0\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
try: s.sendto(q, (sys.argv[2], 53)); print("answered" if struct.unpack("!H", s.recv(1500)[6:8])[0] else "refused")
except OSError: print("refused")' "$2" "${3:-10.64.0.1}" | tail -1
}
send() {   # MACHINE COUNT ; kilobytes to the gateway, so they leave nobody the node; slowly, for sentry takes few questions at once
  inside "$1" -- python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(int(sys.argv[1])): s.sendto(bytes(1000), ("10.64.0.1", 53)); time.sleep(0.01)' "$2" >/dev/null
}
row() { sentry --json status | field "[$2 for v in d['vms'] if v['machine_id'] == '$1'][0]"; }   # MACHINE WHAT ; from sentryctl status
spent() { row "$GUARDED" "v['budget']['spent_tx']"; }
egress() { json machine get "$1" | field '[x for x in d["shape"]["devices"] if x["kind"] == "net"][0]["egress"]'; }   # virtax's own: True is everything, False nothing
shut() { local out i; for i in $(seq 30); do out=$(egress "$1"); [ "$out" = False ] && break; sleep 0.5; done; echo "$out"; }

for t in vx sentryctl python3 sudo; do command -v $t >/dev/null || stop "$t is missing"; done
sentry status >/dev/null || stop "sentryd does not answer"
address() { python3 -c 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))' "$1"; }
YES_IP=$(address $YES) && NO_IP=$(address $NO) || stop "the node itself finds no address for $YES and $NO"

NET=$(json network create --name "$ID" | field 'd["id"]') || stop "no network"
machine free all; FREE=$MACHINE; machine guarded none; GUARDED=$MACHINE
echo "== without a policy, so that a refusal below means something"
check "free reaches $YES" answered "$(tls "$FREE" $YES $YES)"
check "free reaches $NO" answered "$(tls "$FREE" $NO $NO)"
check "free reaches $NO's address under the name $YES" answered "$(tls "$FREE" "$NO_IP" $YES)"
check "free reaches $YES's address under the name $NO" answered "$(tls "$FREE" $YES $NO)"
check "free may ask any resolver" answered "$(dns "$FREE" $NO 1.1.1.1)"

echo "== sentryctl arm guarded --allow $YES"
sentry arm "$GUARDED" --allow $YES || { echo "FAIL  guarded is not armed"; exit 1; }
check "the name on the list" answered "$(tls "$GUARDED" $YES $YES)"
check "the name on the list, second connection" answered "$(tls "$GUARDED" $YES $YES)"
check "looking up another name" refused "$(dns "$GUARDED" $NO)"
check "asking another resolver" refused "$(dns "$GUARDED" $YES 1.1.1.1)"
check "going to $NO's address without a lookup" refused "$(tls "$GUARDED" "$NO_IP" $NO)"
check "going there under the name $YES" refused "$(tls "$GUARDED" "$NO_IP" $YES)"
check "asking for $NO at $YES's address" refused "$(tls "$GUARDED" $YES $NO)"
check "the machine beside it is not touched" answered "$(tls "$FREE" $NO $NO)"

echo "== a budget of 200 kB"
sentry arm "$GUARDED" --allow $YES --max-tx-bytes 200000 --quota-action egress_none || FAILED=$((FAILED + 1))

echo "== a fork of guarded, made as anybody makes one: no label, no egress, no order to sentry"
POINT=$(json machine capture "$GUARDED" | field 'd["id"]') || stop "no point of guarded"
vx point wait "$POINT" >/dev/null 2>&1
DISK=$(json disk copy "$(json point get "$POINT" | field 'd["disks"][0]["disk"]')" --name "$ID-fork" | field 'd["id"]') || stop "no disk for the fork"
DISKS+=("$DISK"); vx disk wait "$DISK" >/dev/null 2>&1
FORK=$(json machine create "$DISK" --point "$POINT" --name "$ID-fork" --net "eth0=$NET" --wait | field 'd["id"]') || stop "no fork"
MADE+=("$FORK")
# It gets nothing out until sentry has found out whose fork it is, usually within a second; and its guest first has to take its own address.
for _ in $(seq 40); do [ "$(row "$FORK" "v['state']" 2>/dev/null)" = enforce ] && break; sleep 0.25; done; sleep 2
check "sentry holds the fork, on guarded's budget, which two machines spend" "('enforce', '$GUARDED', 2)" "$(row "$FORK" "(v['state'], v['head'], v['sharers'])")"
check "virtax itself lets everything out of the fork" True "$(egress "$FORK")"
check "the fork looks up the name on the list" answered "$(dns "$FORK" $YES)"
check "the fork reaches it" answered "$(tls "$FORK" $YES $YES)"
check "the fork looks up another name" refused "$(dns "$FORK" $NO)"
check "the fork asks for $NO at $YES's address" refused "$(tls "$FORK" $YES $NO)"
check "the fork goes to $NO's address, which it never looked up, under the name $YES" refused "$(tls "$FORK" "$NO_IP" $YES)"
WAS=$(spent); send "$FORK" 60; NOW=$(spent)
check "60 kB that the fork sends count on guarded's budget" yes "$([ $((NOW - WAS)) -ge 60000 ] && echo yes || echo "$((NOW - WAS)) bytes")"

echo "== the fork spends the rest"
send "$FORK" 400
check "virtax itself lets nothing out of guarded any more" False "$(shut "$GUARDED")"
check "nor out of the fork" False "$(shut "$FORK")"
check "guarded asks for the name on the list, budget spent" refused "$(tls "$GUARDED" $YES $YES)"
check "the fork asks for it" refused "$(tls "$FORK" $YES $YES)"

echo "== what sentry has to say"
sentry status; sentry events --limit 12
if [ $FAILED = 0 ]; then echo "all checks passed"; else echo "$FAILED checks failed"; exit 1; fi
