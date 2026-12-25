#!/usr/bin/env bash
# One byte budget for a fork tree: the root spends some of it, is captured, then its forks upload side by side to a server
# outside the node. Same script for the build without U5 and with it; it fails where the tree gets more than the budget.
# Outside network, server and prober after hotfix-live.sh.
set -uo pipefail
CASE=${CASE:-fork-budget}; cd "$(dirname "$0")/.."; . ~/virtax-one/env; mkdir -p "logs/$CASE"; L=$PWD/logs/$CASE
# Each fork offers twice the budget, so the total tells the three apart: no budget 165 MB, one for each fork 85 MB, one for all 20 MB.
BUDGET=${BUDGET:-20000000} FIRST=${FIRST:-5000000} FORKS=${FORKS:-4} EACH=${EACH:-40000000}
FORK_ARGS=${FORK_ARGS:-}   # none: a fork made as anyone makes one, without labels or egress
ARM_FORKS=${ARM_FORKS:-}   # yes: each fork is armed with a budget of its own, as the comparison
NAME=${NAME:-example.com} DENIED=${DENIED:-wikipedia.org}
SINK=198.51.100.2; SITE=198.51.100.4   # SITE is granted as $NAME, SINK never
VPINS=/sys/fs/bpf/virtax-net
say() { echo; echo "== $(date -u +%T) $*"; }
json() { vx --json "$@"; }
inside() { timeout 90 vx machine exec --no-terminal "$@"; }

say "build $(cat bin/SOURCE_COMMIT); budget=$BUDGET first=$FIRST forks=$FORKS each=$EACH fork_args='$FORK_ARGS' arm_forks='$ARM_FORKS'"
echo "client: $(vx version | head -1) node: $(vx node list | awk '$2 == "worker" {print $1, "build", $8}') $(grep -ho 'Virtax [0-9.]* is up' logs/cluster-up.log)"
say "rig: a network outside the node and its server"
sudo ip netns add out
sudo ip link add vxo type veth peer name vxi address 02:00:00:00:00:02 netns out
sudo ip addr add 198.51.100.1/24 dev vxo; sudo ip link set vxo up; sudo sysctl -qw net.ipv4.conf.vxo.forwarding=1
sudo ip -n out addr add $SINK/24 dev vxi; sudo ip -n out addr add $SITE/24 dev vxi
sudo ip -n out link set vxi up; sudo ip -n out link set lo up; sudo ip -n out route add default via 198.51.100.1
sudo ip netns exec out nft -f - <<'NFT' || echo "RIG: no counters"
table ip count {
  set from { type ipv4_addr; size 1024; flags dynamic; }
  chain in { type filter hook prerouting priority -300; tcp dport 443 update @from { ip saddr counter }; }
}
NFT
cat > "$L/sink.py" <<'PY'
"""Outside the node: answers the first piece of every connection to 443 with ok, counts the rest; one line per datagram to 9999."""
import selectors, socket, sys, time
log = open(sys.argv[1], "w", buffering=1); sel = selectors.DefaultSelector()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("", 9999)); udp.setblocking(False); sel.register(udp, 1, "udp")
s = socket.create_server(("", 443), backlog=256); s.setblocking(False); sel.register(s, 1, "new"); got = {}
def line(c): c[2], c[4] = time.time(), c[1]; log.write(f"{time.time():.6f} tcp {c[0][0]} {c[0][1]} {c[1]} {c[3]}\n")
while True:
    for key, _ in sel.select(.1):
        f = key.fileobj
        try:
            if key.data == "udp":
                data, peer = f.recvfrom(2048); log.write(f"{time.time():.6f} udp {peer[0]} {data.decode()}\n")
            elif key.data == "new":
                c, peer = f.accept(); c.setblocking(False); got[c] = [peer, 0, time.time(), "-", 0]; sel.register(c, 1, "data")
            else:
                data = f.recv(1 << 18); c = got[f]
                if data and not c[1]:
                    c[3] = next((n for n in sys.argv[2:] if n.encode() in data), "-"); f.send(b"ok")
                c[1] += len(data)
                if not data or c[1] == len(data) or time.time() - c[2] > .1: line(c)
                if not data: sel.unregister(f); f.close(); del got[f]
        except OSError as e:
            log.write(f"{time.time():.6f} error {key.data} {e}\n")
            if key.data == "data": line(got.pop(f)); sel.unregister(f); f.close()
    for f, c in got.items():   # what a stopped sender got through
        if c[1] != c[4] and time.time() - c[2] > .1: line(c)
PY
cat > "$L/upload.py" <<'PY'
"""Runs inside a machine: a TLS hello for NAME to the outside server, then N bytes on the same connection. upload.py NAME N"""
import socket, ssl, sys, time
name, want, sent, start = sys.argv[1], int(sys.argv[2]), 0, time.monotonic()
ctx, out = ssl.create_default_context(), ssl.MemoryBIO(); ctx.set_ecdh_curve("prime256v1")
try: ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name).do_handshake()
except ssl.SSLWantReadError: hello = out.read()
try:
    s = socket.create_connection(("198.51.100.4", 443), timeout=4); s.sendall(hello)
    print("hello", name, "answered:", s.recv(2) == b"ok", flush=True)
    while sent < want: sent += s.send(b"x" * min(65536, want - sent))
    if want: s.shutdown(socket.SHUT_WR); print("upload done", sent, "end of stream:", s.recv(1) == b"", f"{time.monotonic() - start:.1f}s")
except OSError as e: print("stopped after", sent, "bytes given to the guest kernel:", type(e).__name__, e)
PY
cat > "$L/beat.py" <<'PY'
"""Runs inside a machine and goes on in its forks: a numbered datagram every 5 ms to a server that no policy allows."""
import os, socket, time
u, n = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), 0
while not os.path.exists("/stop"):
    try: u.sendto(b"%d" % n, ("198.51.100.2", 9999))
    except OSError: pass
    n += 1; time.sleep(.005)
PY
cat > "$L/taps.py" <<'PY'
"""Every ARP and UDP frame out of a machine as it enters its TAP, before any program: time, device, source address."""
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.setsockopt(1, 35, 1); s.setsockopt(1, 8, 8 << 20)
log = open(sys.argv[1], "w", buffering=1); import struct
while True:
    d, a, _, w = s.recvmsg(64, 64)
    if not w[0].startswith("virtax-x") or w[2] == 4: continue
    k = d[12:14].hex()
    if k == "0800" and d[23] == 17: src = d[26:30]
    elif k == "0806": src = d[28:32]
    else: continue
    t, n = struct.unpack("qq", a[0][2][:16]); log.write(f"{t + n / 1e9:.6f} {w[0]} {'arp' if k == '0806' else 'udp'} {'.'.join(map(str, src))} {d[6:12].hex(':')}\n")
PY
cat > "$L/drops.py" <<'PY'
"""Packets virtax's own programs dropped for one reason, over all CPUs, from bpftool's JSON."""
import json, sys
def total(x):
    if isinstance(x, list): return sum(map(total, x))
    if not isinstance(x, dict): return 0
    if "values" in x and int(x["key"][0], 16) == int(sys.argv[1]):
        return sum(int.from_bytes(bytes(int(b, 16) for b in c["value"]), "little") for c in x["values"])
    return total(x.get("elements", []))
print(total(json.load(sys.stdin)))
PY
sudo ip netns exec out python3 -I "$L/sink.py" "$L/sink.log" "$NAME" "$DENIED" & sudo python3 -I "$L/taps.py" "$L/taps.log" & sleep 1

ask() { sudo python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect("/run/virtax-sentry/ctrl.sock"); s.sendall(sys.argv[1].encode() + b"\n")
print(s.makefile().readline().strip())' "$1"; }
grant() { ask "$(jq -nc --arg ip "$1" --arg m "$2" --arg n "$NAME" --arg to $SITE '{op: "grant_fqdn", vm_ip: $ip, machine_id: $m, fqdn: $n, ips: [$to], ttl_secs: 3600}')"; }
arm() { # MACHINE ADDRESS ; Arm of the v2 protocol, else sentryctl as it was before
  local a; a=$(ask "$(jq -nc --arg m "$1" --arg n "$NAME" --argjson b "$BUDGET" '{op: "arm", machine: $m, net: "eth0", policy: {allow: [$n]}, budget: {tx_bytes: $b, rx_bytes: 0, action: "egress_none"}}')")
  echo "arm: $a" | cut -c1-300
  [[ $a == *'"status":"armed"'* ]] || sudo sentryctl arm --machine-id "$1" --vm-ip "$2" --allow "$NAME" --max-tx-bytes "$BUDGET" --quota-action egress_none --no-lift-egress
}
addr() { json machine get "$1" | jq -r '.shape.devices[] | select(.kind == "net") | .address'; }
row() { sudo sentryctl --json status | jq -c --arg ip "$1" '[.vms[] | select(.vm_ip == $ip) | {policy_id, flags, state, policy, vid, root, tx_bytes, drops_policy, drops_quota, drops, budget} | with_entries(select(.value != null))][0]'; }
verdict() { sudo bpftool -j map lookup pinned $VPINS/VIRTAX_EGRESS key ${1//./ } | jq -r '["?", "everything", "nothing", "rules"][.value[0][2:] | tonumber]'; }
out() { vx machine get "$1" | sed -n 's/.*out: *\([a-z]*\).*/\1/p' | head -1; }
state() { echo "$1 $2 $3: vx says out: $(out "$2") | VIRTAX_EGRESS $(verdict "$3") | sentry $(row "$3")"; }
spoofed() { sudo bpftool -j map dump name VIRTAX_DROPS | python3 -I "$L/drops.py" 4; }
tap() { python3 -I -c 'import sys
h = 0x811c9dc5
for b in (sys.argv[1] + "/eth0").encode(): h = ((h ^ b) * 0x01000193) & 0xffffffff
print(f"virtax-x{h:08x}"[:15])' "$1"; }
arrived() { awk -v ip="$1" '$2 == "tcp" && $3 == ip {n[$4] = $5} END {for (p in n) s += n[p]; print s + 0}' "$L/sink.log"; }   # payload read by the server
wire() { sudo ip netns exec out nft -j list set ip count from | jq --arg ip "$1" '[.nftables[].set?.elem? // empty | .[].elem | select(.val == $ip) | .counter.bytes] | add // 0'; }

say "root: armed with a budget of $BUDGET bytes, spends $FIRST"
NET=$(json network create --name "$CASE" | jq -r .id)
D=$(json disk from-image mirror.gcr.io/library/python:3.14-alpine --name root | jq -r .id); vx disk wait "$D" >/dev/null
ROOT=$(json machine create "$D" --name root --net "eth0=$NET" --memory 512M --service sentry-guest --egress eth0=none --wait --command /bin/sleep -- infinity | jq -r .id); A=$(addr "$ROOT")
echo "root=$ROOT $A"; [ -n "$A" ] || { echo "RIG: no root"; exit 1; }
arm "$ROOT" "$A" && vx machine egress --all "$ROOT" eth0; grant "$A" "$ROOT"
for f in upload beat; do vx machine fs write "$ROOT" /$f.py < "$L/$f.py" >/dev/null; done
echo "denied name from root: $(inside "$ROOT" -- python3 /upload.py "$DENIED" 0 2>&1)" | tee "$L/denied.txt"
inside "$ROOT" -- python3 /upload.py "$NAME" "$FIRST"; sleep .5; state root "$ROOT" "$A"; FIRST_IN=$(arrived "$A")

say "capture, while root sends to a server its policy denies; then root stops, so that whatever still comes from its address is a fork's"
inside "$ROOT" -- sh -c 'nohup python3 /beat.py >/dev/null 2>&1 &'; sleep 1
P=$(json machine capture "$ROOT" | jq -r .id); vx point wait "$P" >/dev/null; inside "$ROOT" -- touch /stop; sleep 1
PD=$(json point get "$P" | jq -r '.disks[0].disk')
disk() { local d; d=$(json disk copy "$PD" | jq -r .id); vx disk wait "$d" >/dev/null; echo "$d"; }
DISKS=(); for _ in $(seq "$FORKS"); do DISKS+=("$(disk)"); done
QUIET=$(date +%s.%N); BEFORE=$(row "$A"); S0=$(spoofed); echo "root is quiet: $BEFORE, virtax's spoofed drops $S0"
fork() { json machine create "$2" --point "$P" --name "$1" --net "eth0=$NET" $FORK_ARGS --wait > "$L/$1.json" 2> "$L/$1.err"; }
for i in $(seq "$FORKS"); do fork "f$i" "${DISKS[i-1]}" & JOBS+=($!); done; wait "${JOBS[@]}"
IDS=(); IPS=(); for i in $(seq "$FORKS"); do IDS+=("$(jq -r .id "$L/f$i.json")"); IPS+=("$(addr "${IDS[-1]}")"); done; sleep 2

say "is a fork of an armed machine armed?"
for i in $(seq "$FORKS"); do state "f$i" "${IDS[i-1]}" "${IPS[i-1]}"; echo "   labels $(jq -c .labels "$L/f$i.json"), denied name: $(inside "${IDS[i-1]}" -- python3 /upload.py "$DENIED" 0 2>&1)"; done | tee "$L/forks.txt"
echo "root after the forks started: $(row "$A") (quiet: $BEFORE)"
echo "virtax's spoofed drops $S0 -> $(spoofed)"
echo "-- frames each fork sent with root's address and with its own, on its TAP; seconds from its first frame to its first own one"
for i in $(seq "$FORKS"); do awk -v d="$(tap "${IDS[i-1]}")" -v root="$A" -v own="${IPS[i-1]}" -v n="f$i" '$2 == d {if (!f) f = $1; if ($4 == root) r[$3]++; if ($4 == own) {if (!o) o = $1; m++}} END {printf "%s %s root: udp=%d arp=%d own: %d first own +%.3fs\n", n, d, r["udp"], r["arp"], m, o - f}' "$L/taps.log"; done
echo "-- datagrams of the denied kind that reached the server since root is quiet, by sender"
awk -v t="$QUIET" '$2 == "udp" && $1 > t {n[$3]++} END {for (a in n) print "   " a, n[a]; if (!length(n)) print "   none"}' "$L/sink.log" | tee "$L/beats.txt"
echo "-- sentry's events of the forks and of root since then"; sudo sentryctl --json events --limit 400 | jq -r '.events[] | "\(.vm_ip) \(.kind) \(.reason)"' | sort | uniq -c
for m in "${IDS[@]}"; do inside "$m" -- touch /stop; done; sleep .5

[ -z "$ARM_FORKS" ] || { say "each fork is armed by itself"; for i in $(seq "$FORKS"); do arm "${IDS[i-1]}" "${IPS[i-1]}" | tail -1; done; }
say "$FORKS forks upload $EACH bytes each, side by side"
for i in $(seq "$FORKS"); do echo "f$i $(grant "${IPS[i-1]}" "${IDS[i-1]}")"; done
JOBS=(); for i in $(seq "$FORKS"); do inside "${IDS[i-1]}" -- python3 /upload.py "$NAME" "$EACH" > "$L/up-f$i.txt" 2>&1 & JOBS+=($!); done; wait "${JOBS[@]}"; sleep 3
for i in $(seq "$FORKS"); do echo "f$i $(tr '\n' ' ' < "$L/up-f$i.txt")"; done
total() { local s=0 x; for x in "$A" "${IPS[@]}"; do s=$((s + $("$1" "$x"))); done; echo $s; }
table() { printf '%-8s%-14s%16s%16s  %s\n' machine address payload ip_bytes egress
  printf '%-8s%-14s%16s%16s  %s\n' root "$A" "$(arrived "$A")" "$(wire "$A")" "$(out "$ROOT")"
  for i in $(seq "${#IPS[@]}"); do printf '%-8s%-14s%16s%16s  %s\n' "f$i" "${IPS[i-1]}" "$(arrived "${IPS[i-1]}")" "$(wire "${IPS[i-1]}")" "$(out "${IDS[i-1]}")"; done
  printf '%-8s%-14s%16s%16s\n' tree "" "$(total arrived)" "$(total wire)"; }
say "what arrived outside, and each machine's egress afterwards"; table | tee "$L/table.txt"; TREE=$(total arrived) TREE_WIRE=$(total wire)
state root "$ROOT" "$A"; for i in $(seq "$FORKS"); do state "f$i" "${IDS[i-1]}" "${IPS[i-1]}"; done
OUTS=$(for m in "$ROOT" "${IDS[@]}"; do out "$m"; done | sort | uniq -c | xargs)

say "root sends $EACH more: its own budget by itself"
inside "$ROOT" -- python3 /upload.py "$NAME" "$EACH" 2>&1; sleep 3; state root "$ROOT" "$A"; for i in $(seq "$FORKS"); do echo "f$i out: $(out "${IDS[i-1]}")"; done
ALONE=$(arrived "$A")
say "a fork made after the breach"
fork late "$(disk)"; X=$(jq -r .id "$L/late.json"); Y=$(addr "$X"); IDS+=("$X"); IPS+=("$Y"); sleep 1; inside "$X" -- touch /stop; echo "grant: $(grant "$Y" "$X")"; state late "$X" "$Y"
inside "$X" -- python3 /upload.py "$NAME" 1000000 2>&1; sleep 1; LATE=$(arrived "$Y")
say "all of it (f$((FORKS + 1)) is the late one)"; table | tee "$L/table-end.txt"
sudo sentryctl --json events --limit 400 | jq -c '.events[] | select(.kind == "quota_breach")'

for m in "$ROOT" "${IDS[@]}"; do vx machine stop "$m" --force --wait >/dev/null 2>&1; done   # not removed: the next case would get their addresses
sudo pkill -f "$L/sink.py"; sudo pkill -f "$L/taps.py"; sudo ip link del vxo; sudo ip netns del out; gzip -f "$L/taps.log"; sudo journalctl -u sentryd --no-pager -o short-precise | grep -vE 'sentry audit event' > "$L/sentryd.log"; sudo chown -R "$USER" "$L"
say "checks"; bad=0
check() { local r=PASS; [ "$2" = "$3" ] || { r=FAIL; bad=1; }; echo "$r $1: want $2, got $3"; }
le() { [ "$1" -le "$2" ] && echo "at most $2" || echo "$1"; }
SLACK=$(($(nproc) * 65536))
{
check "RIG root's first upload arrived whole" yes "$([ "$FIRST_IN" -ge "$FIRST" ] && echo yes)"
check "RIG root's policy holds: denied name" 0 "$(grep -c 'answered: True' "$L/denied.txt")"
check "bytes of the tree that arrived, IP level" "at most $((BUDGET + SLACK))" "$(le "$TREE_WIRE" $((BUDGET + SLACK)))"
check "the tree could use its budget: bytes that arrived, IP level" "at least $((BUDGET / 20 * 19))" "$([ "$TREE_WIRE" -ge $((BUDGET / 20 * 19)) ] && echo "at least $((BUDGET / 20 * 19))" || echo "$TREE_WIRE")"
check "egress of root and its forks afterwards" "$((FORKS + 1)) nothing" "$OUTS"
check "denied names of forks that were answered" 0 "$(grep -c 'answered: True' "$L/forks.txt")"
check "senders of denied datagrams that reached the server" 0 "$(grep -vc none "$L/beats.txt")"
check "bytes of a fork made after the breach" 0 "$LATE"
} > "$L/checks.txt"; cat "$L/checks.txt"; echo "tree payload $TREE of a budget of $BUDGET; root alone in the end $ALONE; slack $SLACK"; exit $bad
