#!/usr/bin/env bash
# U2: answers, neighbours, open connections and the count of bytes under a full policy. TIMES=100 LONG=90 BYTES=1000000000
RUN=u2; . "$(dirname "$0")/rig.sh"; TIMES=${TIMES:-100}; LONG=${LONG:-90}   # half of it has to be more than the grant and the 30 s that sentryd adds
BYTES=${BYTES:-1000000000}
outside_up; network
FREE=$(made free all --known-as eth0=free); HELD=$(made held none --known-as eth0=held); A=$(addr "$FREE"); B=$(addr "$HELD"); echo "free=$FREE $A held=$HELD $B"
[ -n "$A" ] && [ -n "$B" ] || stop "there are two machines"
put "$FREE" "$HERE/probe.py"; arrives "$FREE" "$A" "$B"
armed "$HELD" "$B" eth0 example.com port=9000/tcp; opened "$HELD"
for m in "$FREE" "$HELD"; do put "$m" "$HERE/client.py"; inside "$m" -- sh -c 'mkdir -p /srv; echo "hello from $(hostname)" > /srv/index.html; nohup python3 -m http.server 8080 -d /srv >/dev/null 2>&1 &'; done; sleep 2
hits() { grep -c 'hello from' "$1"; }
guest() { T=${T:-400} inside "$1" -- python3 /client.py "${@:2}" 2>&1 | tee -a "$L/clients.txt"; }

say "a) published ports, asked from outside $TIMES times"
for m in "free:$FREE" "held:$HELD"; do
  P=$(json port allocate ports tcp --to "${m#*:}:eth0:8080" --name "web-${m%%:*}" | jq -r '"\(.address):\(.port)"'); sleep 1
  row=0; for _ in $(seq "$TIMES"); do out curl -sS -m 3 --interface $CALLER "http://$P/index.html" 2>&1 && row=0 || ((++row < 20)) || break; done > "$L/published-${m%%:*}.txt"; sort "$L/published-${m%%:*}.txt" | uniq -c
done
check "a) RIG: free machine answers on its published port" "$TIMES" "$(hits "$L/published-free.txt")"
check "a) held machine answers on its published port" "$TIMES" "$(hits "$L/published-held.txt")"

say "b) machine to machine by name"
check "b) RIG: free calls itself by name" "http free:8080: $TIMES of $TIMES" "$(guest "$FREE" http free 8080 "$TIMES" | cut -d' ' -f1-5)"
check "b) free calls held" "http held:8080: $TIMES of $TIMES" "$(guest "$FREE" http held 8080 "$TIMES" | cut -d' ' -f1-5)"
check "b) held calls free" "http free:8080: $TIMES of $TIMES" "$(guest "$HELD" http free 8080 "$TIMES" | cut -d' ' -f1-5)"
lookup() {   # LABEL MACHINE NAME ; FOUND: 1 if the guest got an address, ASKED: questions for it that went further than the machines' own network
  capture "dns-$1" 'port 53'; guest "$2" resolve "$3" | tee "$D/said.txt"; capture_end; FOUND=$(grep -cE "^$3 [0-9]+\\." "$D/said.txt")
  ASKED=$(tcpdump -r "$D/host.pcap" -nn 2>/dev/null | grep -iF "? $3. " | grep -cvE ' > 10\.64\.'); echo "$1: found $FOUND, questions that went further: $ASKED"
}
# the free one shows that the name exists, the allowed one that a question of sentry-gw is seen
lookup free "$FREE" example.org; check "b) RIG: free resolves the name that held may not" 1 "$FOUND"; least "b) RIG: questions seen for it" 1 "$ASKED"
lookup allowed "$HELD" example.com; check "b) held resolves the allowed name" 1 "$FOUND"; least "b) RIG: questions seen for the allowed name" 1 "$ASKED"
lookup denied "$HELD" example.org; least "b) RIG: held's questions for it to the gateway" 1 "$(tcpdump -r "$D/host.pcap" -nn 2>/dev/null | grep -iF '? example.org. ' | grep -c ' > 10\.64\.')"; check "b) held resolves a name not allowed" 0 "$FOUND"; check "b) questions for it that left the node's machines" 0 "$ASKED"

say "c) a download of $LONG s through a grant of 5 s"
ctl grant "$B" "$HELD" $SITE 5; guest "$HELD" get $SITE example.com $((LONG * 200000)) 200000 > "$L/download.txt" & D1=$!
sleep $((LONG / 2)); echo "grants half way: $(ctl grants "$B")"; guest "$HELD" tls $SITE example.com 1 | tee "$L/expired.txt"; wait $D1; cat "$L/download.txt"
check "c) the open download came whole" "got $((LONG * 200000)) checksum matches" "$(awk '{print $1, $2}' "$L/download.txt") $(grep -o 'checksum .*' "$L/download.txt")"
check "c) a new connection after the grant ended" "0 of 1" "$(grep -o '[0-9]* of 1' "$L/expired.txt")"

say "d) another policy in the middle of a download"
ctl grant "$B" "$HELD" $SITE 600; capture bump; guest "$HELD" get $SITE example.com 6000000 200000 > "$L/bumped.txt" & D1=$!
sleep 6; mark bump; T0=$(now); ctl arm "$HELD" "$B" eth0 example.org port=9000/tcp | jq -c '{status, protocol, epoch: .row.epoch}'; echo "arm took $((($(now) - T0) / 1000000)) ms"; mark armed
wait $D1; mark end; capture_end; cat "$L/bumped.txt"
python3 "$HERE/ledger.py" cut "$D" $SITE "$B"
least "d) RIG: bytes the guest had before the new policy, of about 1.2 MB" 800000 "$(jq .before "$D/cut.json")"
check "d) new bytes to the guest later than 1 s after it was in force" 0 "$(jq 'if (.marks | length) == 3 then .after else "a mark is missing" end' "$D/cut.json")"
check "d) packets the captures missed" 0 "$(jq .capture_lost "$D/cut.json")"
armed "$HELD" "$B" eth0 example.com port=9000/tcp

say "e) bytes counted by sentry against bytes on the wire, $BYTES each"
sudo ethtool -K vxo tso off gso off >/dev/null; sudo ip neigh replace $SITE lladdr 02:00:00:00:00:02 dev vxo nud permanent   # frames are cut before the veth counts them
# The link carries nothing but the guest's frames: no ARP of the server for its gateway, no IPv6 of the node.
sudo ip -n out neigh replace 198.51.100.1 lladdr "$(cat /sys/class/net/vxo/address)" dev vxi nud permanent; sudo sysctl -qw net.ipv6.conf.vxo.disable_ipv6=1
wire() { out cat /sys/class/net/vxi/statistics/rx_bytes; }
both() { local i; for i in $(seq 20); do W=$(wire); R=$(ctl row "$B"); [ "$W" = "$(wire)" ] && return; sleep 0.5; done; echo "RIG: the link does not come to rest"; }   # nothing passed between the two readings
inside "$HELD" -- arp -s 10.64.0.1 02:00:0a:40:00:01   # sentry counts the guest's ARP too, which stays on the TAP
for how in on off; do
  ctl grant "$B" "$HELD" $SITE 600 >/dev/null; guest "$HELD" offload $how | tee "$L/offload.txt"
  check "e) RIG: TSO of the guest's device, $how" "$([ $how = on ] && echo 1 || echo 0)" "$(sed -n "s/.*'tso': \([01]\).*/\1/p" "$L/offload.txt")"; both; W0=$W R0=$R
  guest "$HELD" upload $SITE 9000 "$BYTES"; sleep 1; both; W1=$W R1=$R
  S=$(jq -n --argjson a "$R0" --argjson b "$R1" 'if $b.new then $b.tx_wire - $a.tx_wire else $b.tx_bytes - $a.tx_bytes end')
  echo "TSO $how: wire $((W1 - W0)) sentry $S difference $((W1 - W0 - S))"; check "e) TSO $how: bytes on the wire that sentry did not count" 0 $((W1 - W0 - S)); least "e) TSO $how: bytes on the wire" "$BYTES" $((W1 - W0))
done
echo "frames lost between the TAP and the outside: vxo $(cat /sys/class/net/vxo/statistics/tx_dropped) vxi $(out cat /sys/class/net/vxi/statistics/rx_dropped)"
finish
