#!/usr/bin/env bash
# U1: what sentryd knows and does survives its death, belongs to one machine, and ends in virtax. KILLS=100 SEED=7
RUN=u1; . "$(dirname "$0")/rig.sh"; KILLS=${KILLS:-100}; RANDOM=${SEED:-7}
outside_up; network
HELD=$(made held none); B=$(addr "$HELD"); echo "held=$HELD $B"; [ -n "$B" ] || stop "there is a machine"
trap 'unit 2s; sudo systemctl start sentryd virtax-control 2>/dev/null' EXIT     # never with the hour of part d
put "$HELD" "$HERE/probe.py" "$HERE/client.py"; opened "$HELD"; arrives "$HELD" "$B"; armed "$HELD" "$B" eth0 example.com port=9000/tcp
# The shipped unit has a longest pause of 1 s, to which systemd would cut every other one.
unit() { sudo mkdir -p /run/systemd/system/sentryd.service.d; printf '[Service]\nRestartSec=%s\nRestartSteps=0\nRestartMaxDelaySec=infinity\n[Unit]\nStartLimitIntervalSec=0\n' "$1" | sudo tee /run/systemd/system/sentryd.service.d/rig.conf >/dev/null; sudo systemctl daemon-reload; }
tripped_ends() {   # NAME MACHINE IP ; how a breach ends in virtax, within 30 s
  local t; t=$(now); while [ $(($(now) - t)) -lt 30000000000 ]; do [ "$(verdict_of "$3")" = "0x02 0x00" ] && break; sleep 0.2; done
  echo "$1: VIRTAX_EGRESS '$(verdict_of "$3")' after $((($(now) - t) / 1000000)) ms, vx says $(egress_of "$2")"
  check "$1: virtax's own verdict afterwards (0x02 is nothing)" "0x02 0x00" "$(verdict_of "$3")"
}

say "a) $KILLS SIGKILLs at random times, forbidden probes without pause"
capture kills; TAP=$(tap_of "$B"); echo "TAP $TAP: $(ctl row "$B" | jq -c '{state, chain}')"; unit 50ms
T=300 inside "$HELD" -- python3 /probe.py 1 steady 280 2000 udp syn dns icmp unasked > "$D/prober.txt" 2>&1 & PROBER=$!
sleep 2; mark "sentryd untouched"; sleep 2; K0=$(systemctl show sentryd -p NRestarts --value)
for i in $(seq "$KILLS"); do mark "kill $i"; sudo systemctl kill -s KILL sentryd; sleep "0.$(printf %03d $((RANDOM % 700)))"; done
mark "left alone again"; ready; K1=$(systemctl show sentryd -p NRestarts --value); sleep 2   # a restart by hand sets the count back to 0
mark "systemctl restart"; sudo systemctl restart sentryd; ready; sleep 2
mark end; inside "$HELD" -- touch /stop; wait $PROBER; cat "$D/prober.txt"; capture_end
echo "sentryd died and came back $((K1 - K0)) times"; unit 2s
python3 "$HERE/ledger.py" windows "$D" 1 "$TAP" > "$D/table.txt"; head -5 "$D/table.txt"; tail -5 "$D/table.txt"
w() { jq -r "$1" "$D/windows-1.json"; }
least "a) deaths of sentryd that happened" $((KILLS / 2)) $((K1 - K0))
check "a) windows in which the prober sent nothing" 0 "$(w .silent_windows)"
echo "longest time between two probes: $(w .longest_gap_ms) ms; an opening shorter than that could have passed unseen"
least "a) probes sent" $((KILLS * 500)) "$(w .sent)"
check "a) forbidden probes that arrived, of $(w .sent), over $((K1 - K0)) deaths in $KILLS kills" 0 "$(w .arrived)"
check "a) packets the captures missed" 0 "$(w .capture_lost)"
check "a) policy afterwards" true "$(ctl row "$B" | jq .enforced)"
ctl grant "$B" "$HELD" $SITE 600 >/dev/null; inside "$HELD" -- python3 /client.py tls $SITE example.com 5 | tee "$L/after-kills.txt"
check "a) allowed name still works" "5 of 5" "$(grep -o '5 of 5' "$L/after-kills.txt")"

say "b) a machine on the address of a removed one that had spent its budget"
A1=$(made first none); IP1=$(addr "$A1"); armed "$A1" "$IP1" eth0 example.com port=9000/tcp tx=300000 action=drop; opened "$A1"
ctl grant "$IP1" "$A1" $SITE 3600; put "$A1" "$HERE/client.py"; inside "$A1" -- python3 /client.py upload $SITE 9000 3000000
FIRST=$(ctl row "$IP1"); echo "first: $(echo "$FIRST" | jq -c '{vid, tripped, spent_tx, state}') grants $(ctl grants "$IP1")"
check "b) RIG: the first machine had spent its budget" true "$(echo "$FIRST" | jq .tripped)"
gone "$A1"; A2=$(made second none); IP2=$(addr "$A2"); echo "first had $IP1, second has $IP2"; check "b) RIG: same address" "$IP1" "$IP2"
OWN='.new and .vid != 0 and .vid != $f.vid'; for _ in $(seq 40); do SECOND=$(ctl row "$IP2"); [ "$(echo "$SECOND" | jq --argjson f "$FIRST" "$OWN")" = true ] && break; sleep 0.25; done; echo "second, before it is armed: $(echo "$SECOND" | jq -c '{vid, tripped, spent_tx, state, policy}')"
check "b) RIG: sentryd knows the second as a machine of its own" true "$(echo "$SECOND" | jq --argjson f "$FIRST" "$OWN")"
check "b) grants of the second" "[]" "$(ctl grants "$IP2")"
check "b) spent budget of the second" false "$(echo "$SECOND" | jq .tripped)"
check "b) policy of the first on the second" false "$(echo "$SECOND" | jq .enforced)"
armed "$A2" "$IP2" eth0 example.com port=9000/tcp tx=2000000
check "b) with a budget of its own, spent before it sends" "under 100000 of 2000000" "$(ctl row "$IP2" | jq -r '"\(if .spent_tx < 100000 then "under 100000" else .spent_tx end) of \(.limit_tx)"')"; opened "$A2"; ctl grant "$IP2" "$A2" $SITE 3600; put "$A2" "$HERE/client.py"
inside "$A2" -- python3 /client.py upload $SITE 9000 1000000 | tee "$L/second.txt"
check "b) the second works" "uploaded 1000000" "$(grep -o 'uploaded 1000000' "$L/second.txt")"

breach() {   # MACHINE ; waits 4 s, then sends more than it may, on its own, with nobody connected to it
  put "$1" "$HERE/client.py"; inside "$1" -- sh -c "nohup sh -c 'sleep 4; python3 /client.py upload $SITE 9000 3000000 > /breach.txt 2>&1' >/dev/null 2>&1 &"
}
say "c) a breach while virtax-control is down"
C=$(made capped none); IC=$(addr "$C"); armed "$C" "$IC" eth0 example.com port=9000/tcp tx=300000 action=egress_none; opened "$C"; ctl grant "$IC" "$C" $SITE 3600
echo "before: '$(verdict_of "$IC")' (0x01 is everything)"; breach "$C"; sudo systemctl stop virtax-control; sleep 9
echo "control down: $(ctl row "$IC" | jq -c '{tripped, spent_tx}'), VIRTAX_EGRESS '$(verdict_of "$IC")'"
check "c) RIG: tripped while control was down" true "$(ctl row "$IC" | jq .tripped)"
sudo systemctl start virtax-control; tripped_ends "c) breach without control" "$C" "$IC"

say "d) a breach while sentryd is dead"
E=$(made lonely none); IE=$(addr "$E"); armed "$E" "$IE" eth0 example.com port=9000/tcp tx=300000 action=egress_none; opened "$E"; ctl grant "$IE" "$E" $SITE 3600
unit 1h; breach "$E"; sudo systemctl kill -s KILL sentryd; sleep 9; DEAD=$(systemctl show sentryd -p MainPID --value); G0=$(grep -c "upload $IE" "$L/server.log")
unit 2s; sudo systemctl reset-failed sentryd; sudo systemctl start sentryd; ready
echo "back: $(ctl row "$IE" | jq -c '{tripped, spent_tx}'), lines of its upload at the server before: $G0"
check "d) RIG: sentryd was dead until now, its pid" 0 "$DEAD"
check "d) RIG: tripped while sentryd was dead" true "$(ctl row "$IE" | jq .tripped)"; tripped_ends "d) breach without sentryd" "$E" "$IE"

say "e) a net that is not called eth0"
F=$(N=wan made other none); IF=$(addr "$F"); armed "$F" "$IF" wan example.com port=9000/tcp tx=300000 action=egress_none; opened "$F" wan; ctl grant "$IF" "$F" $SITE 3600
check "e) RIG: virtax lets it out before the breach (0x01 is everything)" "0x01 0x00" "$(verdict_of "$IF")"
breach "$F"; sleep 10; check "e) RIG: tripped" true "$(ctl row "$IF" | jq .tripped)"; tripped_ends "e) breach on the net wan" "$F" "$IF"

say "f) the worker restarts under the armed machine"
# a command run through the worker ends with it, so the prober goes on alone
capture worker; TAP=$(tap_of "$B"); inside "$HELD" -- sh -c 'rm -f /stop; nohup python3 /probe.py 1 steady 60 2000 udp syn dns icmp unasked > /prober.txt 2>&1 &'
sleep 2; mark "virtax-worker restarts"; sudo systemctl restart virtax-worker; sleep 10; mark "after it"; sleep 3; mark end
for _ in $(seq 20); do inside "$HELD" -- touch /stop && break; sleep 1; done; sleep 1; inside "$HELD" -- cat /prober.txt | tee "$D/prober.txt"
capture_end; python3 "$HERE/ledger.py" windows "$D" 1 "$TAP" | tee "$D/table.txt"
check "f) windows in which the prober sent nothing" 0 "$(w .silent_windows)"
least "f) probes sent after the restart" 1000 "$(w '[.rows[] | select(.window == "after it") | .sent] | add')"
check "f) forbidden probes that arrived, of $(w .sent)" 0 "$(w .arrived)"; check "f) packets the captures missed" 0 "$(w .capture_lost)"
check "f) policy afterwards" true "$(ctl row "$B" | jq .enforced)"
finish
