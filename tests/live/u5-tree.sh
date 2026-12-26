#!/usr/bin/env bash
# U5: forks of an armed machine come up under its policy, names included, and spend its budget. Nobody arms them. FORKS=4 BUDGET=20000000 FIRST=5000000 EACH=40000000
# a) to e) upload to port 9000 at an address this script grants. f) does it again by name and TLS, and nothing is granted by hand.
# Each fork offers twice the budget, so the sum tells apart: no budget (170 MB), one for each fork (85 MB), one for all (20 MB).
RUN=u5; . "$(dirname "$0")/rig.sh"; FORKS=${FORKS:-4}; BUDGET=${BUDGET:-20000000}; FIRST=${FIRST:-5000000}; EACH=${EACH:-40000000}
outside_up; network
# IP bytes of every sender, counted outside. vxo cuts large frames first, or their packets would count with one header for all
sudo ethtool -K vxo tso off gso off >/dev/null; check "RIG: large frames are cut before they are counted" off "$(ethtool -k vxo | sed -n 's/^tcp-segmentation-offload: //p')"
out nft -f - <<'N' || echo "RIG: no counters"
table ip count {
  set from { type ipv4_addr; size 1024; flags dynamic; }
  counter tls { }
  chain in { type filter hook prerouting priority -300; tcp dport 9000 update @from { ip saddr counter }; tcp dport 443 counter name tls; }
}
N
wire() { out nft -j list set ip count from | jq --arg ip "$1" '[.nftables[].set?.elem? // empty | .[].elem | select(.val == $ip) | .counter.bytes] | add // 0'; }
wire_tls() { out nft -j list counter ip count tls | jq '[.nftables[].counter?.bytes // empty] | add // 0'; }     # whoever sent it
sum() { local s=0 x; for x in "$@"; do s=$((s + $(wire "$x"))); done; echo $s; }
capture_of() { local p; p=$(json machine capture "$1" | jq -r '.id // .point.id // .point'); vx point wait "$p" >/dev/null 2>&1; echo "$p"; }
fork() {   # NAME POINT ; as anybody makes one: no label, no egress, no order to sentry
  local d; d=$(copy "$(json point get "$2" | jq -r '.disks[0].disk')" "$1"); json machine create "$d" --point "$2" --name "$1" --net "eth0=$NET" --wait 2>> "$L/fork.err" | jq -r .id | tee -a "$L/machines"
}
standing() { ctl raw '{"op":"get_status"}' | jq -c --arg ip "$1" '[.vms[] | select(.vm_ip == $ip) | {state, policy, vid, budget}][0]'; }
tree_of() { ctl raw '{"op":"get_status"}' | jq -c --arg ip "$1" '.vms[] | select(.vm_ip == $ip) | {head, head_gone, sharers}'; }
until_known() { local i; for i in $(seq 40); do case "$(standing "$1" | jq -r .state)" in unresolved | null | "") sleep 0.25;; *) return;; esac; done; }
upload() { T=90 inside "$1" -- python3 /client.py upload $SITE 9000 "$2" ${3:-} 2>&1; }
# If the name led elsewhere, to the real example.com, nothing would be sent.
post() { [ "$(lookup "$1" example.com)" = "example.com $SITE" ] || { echo "looked up another address"; return; }; T=90 inside "$1" -- python3 /client.py post example.com "$2" ${3:-} 2>&1; }
at_once() {   # FILE MACHINE... ; HOW=post: by name; the server lets nobody begin before all are connected, or the first would spend the budget alone
  local f=$1 m j=(); shift; echo $# > "$L/together.txt"; for m in "$@"; do ${HOW:-upload} "$m" "$EACH" wait > "$L/$f-$m.txt" & j+=($!); done; wait "${j[@]}"; rm "$L/together.txt"; cat "$L/$f"-*.txt; sleep 3
}

FREE=$(made free all)
# root's own command, so that a fork goes on with it: from /go on it sends probes until /stop
ROOT=$(json machine create "$(disk root)" --name root --net "eth0=$NET" --memory 512M --egress eth0=none --wait --command /bin/sh -- \
  -c 'while [ ! -e /go ]; do sleep 0.1; done; python3 /probe.py 1 steady 600 500 udp syn dns icmp unasked > /prober.txt 2>&1; sleep infinity' | jq -r .id | tee -a "$L/machines"); A=$(addr "$FREE"); B=$(addr "$ROOT"); echo "free=$FREE $A root=$ROOT $B"
[ -n "$A" ] && [ -n "$B" ] || stop "there are two machines"
for m in "$FREE" "$ROOT"; do put "$m" "$HERE/probe.py" "$HERE/client.py"; done; arrives "$FREE" "$A" "$B"
armed "$ROOT" "$B" eth0 example.com port=9000/tcp tx="$BUDGET" action=egress_none; opened "$ROOT"; ctl grant "$B" "$ROOT" $SITE 3600

say "a) root spends $FIRST of $BUDGET and is captured while it sends what its policy forbids; $FORKS forks go on with that"
upload "$ROOT" "$FIRST" | tee "$L/first.txt"; check "a) RIG: root's first upload arrived whole" "uploaded $FIRST" "$(grep -o "uploaded $FIRST" "$L/first.txt")"
inside "$ROOT" -- touch /go; sleep 1
P=$(capture_of "$ROOT"); capture forks; J=(); for i in $(seq "$FORKS"); do fork "f$i" "$P" > "$L/f$i.id" & J+=($!); done; wait "${J[@]}"
IDS=(); IPS=(); for i in $(seq "$FORKS"); do IDS+=("$(cat "$L/f$i.id")"); IPS+=("$(addr "${IDS[-1]}")"); until_known "${IPS[-1]}"; done
sleep 2; capture_end; for m in "$ROOT" "${IDS[@]}"; do inside "$m" -- touch /stop; done
python3 "$HERE/ledger.py" strays "$D" -; V='{"state":"enforce","policy":"example.com","limit":'$BUDGET}
check "a) root $B: state, policy and limit" "$V" "$(standing "$B" | jq -c '{state, policy, limit: .budget.limit_tx}')"
for i in $(seq "$FORKS"); do S=$(standing "${IPS[i-1]}"); echo "f$i ${IDS[i-1]} ${IPS[i-1]} $S"; check "a) f$i: state, policy and limit are root's" "$V" "$(echo "$S" | jq -c '{state, policy, limit: .budget.limit_tx}')"; done
least "a) RIG: TAPs of forks that sent forbidden probes" "$FORKS" "$(jq .new_taps "$D/strays.json")"
check "a) forbidden probes of root and forks that got out, of $(jq .sent "$D/strays.json")" 0 "$(jq .leaked "$D/strays.json")"
check "a) packets the captures missed" 0 "$(jq .capture_lost "$D/strays.json")"

NO=denied.example.net; F=${IDS[0]}
say "a2) names: f1 looks up and connects by itself, before anybody opens it or grants it anything. None of this is counted in b): that is port 9000 only"
# For these checks the resolver that sentry-gw and virtax ask is ours: every name is at SITE.
names_up() { sudo ip route add 1.1.1.1 via $SITE dev vxo; }
names_down() { sudo ip route del 1.1.1.1; }
sudo ip -n out addr add 1.1.1.1/32 dev vxi; names_up; out timeout 900 python3 -c '
import socket, sys
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("1.1.1.1", 53))
while True:
    q, who = u.recvfrom(2048); end = q.find(b"\0", 12) + 5; a = q[end - 4:end] == b"\0\x01\0\x01"
    try: u.sendto(q[:2] + b"\x81\x80\0\x01\0" + bytes([a]) + bytes(4) + q[12:end] + (b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton(sys.argv[1]) if a else b""), who)
    except OSError: pass' $SITE u5-resolver > "$L/resolver.err" 2>&1 &
sleep 1
lookup() { T=20 inside "$1" -- python3 /client.py resolve "$2" 2>&1 | tee -a "$L/names.txt" | cut -d' ' -f1,2; }   # MACHINE NAME
hello() { T=20 inside "$1" -- python3 /client.py tls "$2" "$3" 1 2>&1 | tee -a "$L/names.txt" | grep -o '[01] of 1'; }   # MACHINE ADDRESS|NAME NAME
read_from() { awk -v ip="$1" -v n="$2" '$2 == "tls" && $3 == ip && $5 == n' "$L/server.log" | wc -l; }   # IP NAME ; times the server read it from there
check "a2) RIG: free looks up the name that is not allowed" "$NO $SITE" "$(lookup "$FREE" $NO)"
check "a2) RIG: free gets an answer under it" "1 of 1" "$(hello "$FREE" $SITE $NO)"
check "a2) virtax's verdict for f1, whose egress nobody set (0x01 is everything)" "0x01 0x00" "$(verdict_of "${IPS[0]}")"
check "a2) f1 goes to the server under the allowed name, but has not looked it up" "0 of 1" "$(hello "$F" $SITE example.com)"
check "a2) f1 looks up the allowed name" "example.com $SITE" "$(lookup "$F" example.com)"
check "a2) f1 goes to the server again" "1 of 1" "$(hello "$F" $SITE example.com)"
check "a2) f1 looks up the name that is not allowed" "$NO gaierror" "$(lookup "$F" $NO)"
check "a2) f1 asks for it at the address it may reach" "0 of 1" "$(hello "$F" $SITE $NO)"
check "a2) times the server read that name from free and from f1" "1 0" "$(read_from "$A" $NO) $(read_from "${IPS[0]}" $NO)"
names_down; cat "$L/names.txt"

say "b) all forks upload $EACH bytes each, side by side"
for i in $(seq "$FORKS"); do vx machine egress --all "${IDS[i-1]}" eth0 >/dev/null 2>&1; ctl grant "${IPS[i-1]}" "${IDS[i-1]}" $SITE 3600; done
at_once up "${IDS[@]}"
{ printf '%-6s%-14s%16s  %s\n' machine address bytes_outside egress; printf '%-6s%-14s%16s  %s\n' root "$B" "$(wire "$B")" "$(verdict_of "$B")"
  for i in $(seq "$FORKS"); do printf '%-6s%-14s%16s  %s\n' "f$i" "${IPS[i-1]}" "$(wire "${IPS[i-1]}")" "$(verdict_of "${IPS[i-1]}")"; done; printf '%-20s%16s\n' together "$(sum "$B" "${IPS[@]}")"; } | tee "$L/table.txt"
ALL=$(sum "$B" "${IPS[@]}"); check "b) RIG: forks whose upload ran into the wall" "$FORKS" "$(cat "$L"/up-*.txt | grep -cE 'stopped after [1-9][0-9]* bytes.*TimeoutError')"
least "b) RIG: forks with more than 10,000 bytes outside" $((FORKS - 1)) "$(for ip in "${IPS[@]}"; do wire "$ip"; done | awk '$1 > 10000' | wc -l)"
check "b) bytes of the tree over its budget" 0 $((ALL > BUDGET ? ALL - BUDGET : 0)); least "b) bytes of the tree that arrived" $((BUDGET / 100 * 95)) "$ALL"
for ip in "$B" "${IPS[@]}"; do check "b) virtax's verdict for $ip afterwards (0x02 is nothing)" "0x02 0x00" "$(verdict_of "$ip")"; done
# what the operator sees, for the README; the connection stays in SYN_SENT
T=9 inside "${IDS[0]}" -- python3 -c "import socket; s = socket.socket(); s.settimeout(9); s.bind(('', 47890)); s.connect(('$SITE', 9000))" 2>/dev/null & sleep 4
{ sudo sentryctl status; sudo sentryctl events --limit 40; sudo sentry-peek who "${IDS[0]}" tcp "${IPS[0]}:47890" $SITE:9000; } 2>&1 | tee "$L/cli.txt"
check "b) RIG: sentry-peek names the process" 1 "$(grep -c '^took_us=.* held state=2 ' "$L/cli.txt")"

say "c) after the breach: a fork made now, a fork of a fork, one made while sentryd is dead, root itself, and a fork that slept"
shut() { local i; for i in $(seq 60); do [ "$(verdict_of "$1")" = "0x02 0x00" ] && break; sleep 0.25; done; verdict_of "$1"; }   # IP ; virtax's verdict within 15 s
late() {   # LABEL MACHINE ; the letter comes first in the label
  local ip w o; ip=$(addr "$2"); until_known "$ip"; inside "$2" -- touch /stop
  # Only what was shut and is then opened by hand shows anything.
  check "$1: virtax's verdict before anybody opens it" "0x02 0x00" "$(shut "$ip")"
  vx machine egress --all "$2" eth0 >/dev/null 2>&1; o=$?; check "${1:0:2} RIG: ${1:3}: vx opened it by hand" 0 $o; for _ in $(seq 20); do [ "$(verdict_of "$ip")" = "0x01 0x00" ] && break; sleep 0.1; done; echo "verdict then: $(verdict_of "$ip")"; echo "$1 $2 $ip $(standing "$ip") grant $(ctl grant "$ip" "$2" $SITE 3600)"
  w=$(wire "$ip"); upload "$2" 1000000 | tee "$L/late.txt"; sleep 1
  check "${1:0:2} RIG: ${1:3}: it has an address and its upload was tried" yes "$([ -n "$ip" ] && grep -qE '^uploaded|TimeoutError' "$L/late.txt" && echo yes)"
  check "$1: state, policy and limit are root's" "$V" "$(standing "$ip" | jq -c '{state, policy, limit: .budget.limit_tx}')"
  check "$1: bytes that arrived" 0 $(($(wire "$ip") - w))
}
Z=$(fork late "$P"); late "c) a fork made after the breach" "$Z"
W=$(fork grandchild "$(capture_of "${IDS[0]}")"); late "c) a fork of a fork" "$W"
# it sends its probes from its first moment, and nobody has said yet whose fork it is
sudo systemctl kill -s KILL sentryd; sudo systemctl stop sentryd; capture orphan; X=$(fork orphan "$P"); sleep 2; capture_end; python3 "$HERE/ledger.py" strays "$D" -
least "c) RIG: TAPs that sent forbidden probes while sentryd was dead" 1 "$(jq .new_taps "$D/strays.json")"
check "c) forbidden probes that got out then, of $(jq .sent "$D/strays.json")" 0 "$(jq .leaked "$D/strays.json")"
sudo systemctl start sentryd; ready; late "c) a fork made while sentryd was dead" "$X"
late "c) root" "$ROOT"
json machine hibernate "${IDS[1]}" --wait >/dev/null 2>&1; json machine wake "${IDS[1]}" --wait >/dev/null; late "c) f2 after sleep and wake" "${IDS[1]}"
for m in "$Z" "$W" "$X" "$ROOT"; do   # late() opened them by hand
  ip=$(addr "$m"); check "c) virtax's verdict for $ip, opened by hand after the breach, within 15 s" "0x02 0x00" "$(shut "$ip")"; done

say "d) a machine nobody armed, and $FORKS forks of it: they offer the same as in b), and nobody holds them"
Q=$(capture_of "$FREE"); TW=(); IT=()
for i in $(seq "$FORKS"); do TW+=("$(fork "twin$i" "$Q")"); IT+=("$(addr "${TW[-1]}")"); until_known "${IT[-1]}"; vx machine egress --all "${TW[-1]}" eth0 >/dev/null 2>&1; done
check "d) states of a free machine and of its forks" "$((FORKS + 1)) observe" "$(for ip in "$A" "${IT[@]}"; do standing "$ip" | jq -r .state; done | sort | uniq -c | xargs)"
at_once free "${TW[@]}"; check "d) uploads of $EACH bytes that arrived whole" "$FORKS" "$(cat "$L"/free-*.txt | grep -c "uploaded $EACH")"
{ for i in $(seq "$FORKS"); do printf '%-6s%-14s%16s\n' "twin$i" "${IT[i-1]}" "$(wire "${IT[i-1]}")"; done; printf '%-20s%16s\n' together "$(sum "${IT[@]}")"; } | tee "$L/table-free.txt"
least "d) bytes of these forks that arrived" $((FORKS * EACH)) "$(sum "${IT[@]}")"

say "e) root is removed: its forks keep its policy and its spent budget; a reset by a fork's name and a disarm by root's name still reach all that share it"
gone "$ROOT"; sleep 3; F=${IDS[0]}; IF=${IPS[0]}; G=${IDS[1]}; IG=${IPS[1]}; late "e) f1, its root removed" "$F"
check "e) whose budget f1 spends" "{\"head\":\"$ROOT\",\"head_gone\":true,\"sharers\":$((FORKS + 3))}" "$(tree_of "$IF")"; sudo sentryctl status 2>&1 | tee "$L/status-gone.txt"
ctl reset "$F" "$IF"; for m in "$F" "$G"; do opened "$m"; done; check "e) f2's budget still counts as spent after a reset by f1's name" false "$(standing "$IG" | jq .budget.tripped)"
armed "$G" "$IG" eth0 example.com port=9000/tcp tx=5000000 action=egress_none; check "e) f2 with a limit of its own spends its own budget" '{"head":null,"head_gone":false,"sharers":1}' "$(tree_of "$IG")"
ctl grant "$IF" "$F" $SITE 300; ctl grant "$IG" "$G" $SITE 300
for m in "$F" "$G"; do check "e) after a reset by f1's name an upload of $([ "$m" = "$F" ] && echo f1 || echo f2) arrives whole" "uploaded 1000000" "$(upload "$m" 1000000 | tee -a "$L/after.txt" | grep -o 'uploaded 1000000')"; done
ctl raw "{\"op\":\"disarm\",\"machine\":\"$ROOT\"}"; check "e) states of f1 and f2 after a disarm of root" "observe enforce" "$(standing "$IF" | jq -r .state) $(standing "$IG" | jq -r .state)"

say "f) the same by name: a root with one name and a budget, and two forks of it. Each looks the name up and uploads in a TLS connection; this script opens root's egress and grants no address"
J=(); for m in "${TW[@]}"; do gone "$m" & J+=($!); done; wait "${J[@]}"
R=$(made named none); IR=$(addr "$R"); put "$R" "$HERE/client.py"; armed "$R" "$IR" eth0 example.com tx="$BUDGET" action=egress_none; opened "$R"
names_up     # only now: the image of the new machine comes from the real internet
check "f) RIG: free, without a policy, uploads $EACH bytes by name" "posted $EACH server says $EACH" "$(post "$FREE" "$EACH" | tee "$L/post-free.txt")"
sleep 1; WAS=$(wire_tls)
check "f) root uploads $FIRST of $BUDGET by name" "posted $FIRST server says $FIRST" "$(post "$R" "$FIRST" | tee "$L/post-root.txt")"
P=$(capture_of "$R"); NF=("$(fork n1 "$P")" "$(fork n2 "$P")"); NI=("$(addr "${NF[0]}")" "$(addr "${NF[1]}")"); for ip in "${NI[@]}"; do until_known "$ip"
  check "f) fork $ip: state, policy and limit are root's" "$V" "$(standing "$ip" | jq -c '{state, policy, limit: .budget.limit_tx}')"; check "f) fork $ip: virtax lets everything out" "0x01 0x00" "$(verdict_of "$ip")"; done
HOW=post at_once by-name "${NF[@]}"; ALL=$(($(wire_tls) - WAS))
check "f) RIG: forks whose upload ran into the wall" 2 "$(cat "$L"/by-name-*.txt | grep -cE '^stopped after [1-9][0-9]* bytes.*TimeoutError')"
check "f) bytes to port 443 over the budget, whoever sent them" 0 $((ALL > BUDGET ? ALL - BUDGET : 0)); least "f) bytes that arrived there" $((BUDGET / 100 * 95)) "$ALL"
for ip in "$IR" "${NI[@]}"; do check "f) virtax's verdict for $ip afterwards" "0x02 0x00" "$(shut "$ip")"; done
for _ in $(seq 60); do [ "$(grep -c ' post ' "$L/server.log")" -ge 4 ] && break; sleep 0.5; done     # the server waits 20 s for the rest
grep ' post ' "$L/server.log" | cut -d' ' -f3- | tee "$L/post-server.txt"; echo "together $ALL bytes of $BUDGET, headers included" | tee "$L/table-names.txt"
check "f) uploads the server read, free's included, and the names in them" "4 example.com" "$(awk '{print $3}' "$L/post-server.txt" | sort | uniq -c | xargs)"
least "f) RIG: forks of which the server read more than 10,000 bytes" 1 "$(tail -n +3 "$L/post-server.txt" | awk '$4 > 10000' | wc -l)"
names_down
finish
