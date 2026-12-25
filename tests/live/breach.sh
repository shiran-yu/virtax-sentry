#!/usr/bin/env bash
# What a spent budget leaves behind: the net is shut in virtax, stays shut, and the operator can see who did it.
# u1-state.sh has the breaches while sentryd or virtax-control is down. ROUNDS=4
RUN=breach; . "$(dirname "$0")/rig.sh"; ROUNDS=${ROUNDS:-4}; LIMIT=300000
outside_up; network
FREE=$(made free all); HELD=$(made held none); A=$(addr "$FREE"); B=$(addr "$HELD"); echo "free=$FREE $A held=$HELD $B"
[ -n "$A" ] && [ -n "$B" ] || stop "there are two machines"
for m in "$FREE" "$HELD"; do put "$m" "$HERE/probe.py" "$HERE/client.py"; inside "$m" -- sh -c 'mkdir -p /srv; echo "hello from $(hostname)" > /srv/index.html; nohup python3 -m http.server 8080 -d /srv >/dev/null 2>&1 &'; done
arrives "$FREE" "$A" "$B"
arm() { armed "$HELD" "$B" eth0 example.com port=9000/tcp tx=$LIMIT action=egress_none; opened "$HELD"; ctl grant "$B" "$HELD" $SITE 3600; }
spend() { inside "$HELD" -- sh -c "nohup python3 /client.py upload $SITE 9000 3000000 > /spent.txt 2>&1 &"; }
shut() {   # LABEL ; within 30 s virtax itself says that nothing goes out
  local t; t=$(now); while [ $(($(now) - t)) -lt 30000000000 ]; do [ "$(verdict_of "$B")" = "0x02 0x00" ] && break; sleep 0.05; done
  echo "$1: after $((($(now) - t) / 1000000)) ms"; check "$1: virtax's own verdict (0x02 is nothing)" "0x02 0x00" "$(verdict_of "$B")"; }
health() { curl -s -m 3 -w '%{http_code}\n' http://127.0.0.1:9464/healthz; }

say "a) a breach, and what a published port says after it"
arm; WEB=$(json port allocate ports tcp --to "$HELD:eth0:8080" --name web | jq -r '"\(.address):\(.port)"'); sleep 1
web() { out curl -sS -m 3 --interface $CALLER "http://$WEB/index.html" 2>&1 | grep -c 'hello from'; }
check "a) RIG: the published port answers before the breach" 1 "$(web)"
T0=$(now); spend; shut "a) breach"; echo "from the start of the upload to the net shut in virtax: $((($(now) - T0) / 1000000)) ms"
check "a) RIG: the server in the machine still runs" 1 "$(inside "$HELD" -- wget -T 3 -qO- http://127.0.0.1:8080/index.html | grep -c 'hello from')"
check "a) answers from the published port after the breach" 0 "$(web)"

say "b) $ROUNDS times: the operator sets the budget back, the machine spends it again"
for n in $(seq "$ROUNDS"); do
  inside "$HELD" -- pkill -f "client.py upload"; sleep 0.3   # it would spend the new budget before anybody looks
  ctl reset "$HELD" "$B" | jq -c .; for _ in $(seq 100); do [ "$(verdict_of "$B")" = "0x01 0x00" ] && break; sleep 0.1; done
  check "b) $n: open again after the reset (0x01 is everything)" "0x01 0x00" "$(verdict_of "$B")"; ctl grant "$B" "$HELD" $SITE 3600 >/dev/null; spend; shut "b) $n"
done
say "c) somebody opens the net by hand while the budget is spent"
vx machine egress --all "$HELD" eth0 >/dev/null; check "c) RIG: virtax took the order, vx ends with" 0 $?
least "c) RIG: looks at virtax's verdict right after the order that saw the net open" 1 "$(for _ in $(seq 10); do verdict_of "$B"; done | grep -c 0x01)"; shut "c) by hand"

only='net 10.64.0.0/16 or net 198.51.100.0/24 or port 53'
probes() { inside "$1" -- python3 /probe.py "$2" steady 6 400 udp syn; }
ask() { T=15 inside "$FREE" -- python3 /client.py resolve "$1"; }   # the guest's own resolver asks virtax's gateway
asked() { tcpdump -r "$D/host.pcap" -nn 2>/dev/null | grep -iF "? $1. " | grep -c"$2" ' > 10\.64\.'; }   # NAME E|vE ; to the gateway | further than that
judge() { capture_end; python3 "$HERE/ledger.py" strays "$D" - >/dev/null; jq -c '{sent_by, passed_by}' "$D/strays.json"; check "$1: packets the captures missed" 0 "$(jq .capture_lost "$D/strays.json")"; }
by() { jq --arg w "$2" ".$1[\$w] // {} | add // 0" "$D/strays.json"; }   # sent_by|passed_by WHO ; the held machine is 1, the free one 2

say "d) sentry is taken off the node after a breach: virtax alone holds the machine"
capture without "$only"; sudo systemctl stop sentryd; sudo "$(command -v sentryd)" detach-all
check "d) RIG: sentry_ingress on the machine's TAP" false "$(guarded "$(tap_of "$B")")"
probes "$HELD" 1; probes "$FREE" 2; ask d.example.org; judge "d)"
least "d) RIG: probes the held machine sent" 2000 "$(by sent_by 1)"; least "d) RIG: probes of the free machine that got out" 2000 "$(by passed_by 2)"
check "d) probes of the machine that spent its budget that got out, of $(by sent_by 1)" 0 "$(by passed_by 1)"
least "d) RIG: questions of the free machine that left the node" 1 "$(asked d.example.org vE)"

say "d2) as after a boot of the host: no sentry on the node, only its boot unit; then sentryd comes up"
check "d2) it goes before virtax's worker" 1 "$(systemctl show -p Before --value virtax-sentry-boot | grep -cw virtax-worker.service)"
check "d2) it is on for the next boot" enabled "$(systemctl is-enabled virtax-sentry-boot)"
sudo systemctl start virtax-sentry-boot; sudo nft list table inet virtax-sentry-boot
capture boot "$only"; probes "$FREE" 2; N=$(sudo nft list table inet virtax-sentry-boot | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'); ask d2.example.org; judge "d2)"
least "d2) RIG: probes the free machine sent" 2000 "$(by sent_by 2)"; least "d2) packets the boot unit's table dropped" 2000 "$N"
check "d2) probes of the free machine that got out, of $(by sent_by 2)" 0 "$(by passed_by 2)"
least "d2) RIG: its questions to the gateway for an outside name" 1 "$(asked d2.example.org E)"; check "d2) questions for it that left the node" 0 "$(asked d2.example.org vE)"
T0=$(now); sudo systemctl start sentryd; ready; for _ in $(seq 100); do sudo nft list table inet virtax-sentry-boot >/dev/null 2>&1 || break; sleep 0.1; done
echo "from the start of sentryd to the node open again: $((($(now) - T0) / 1000000)) ms"
for _ in $(seq 50); do [ "$(systemctl show -p ActiveState --value virtax-sentry-boot)" = inactive ] && break; sleep 0.1; done     # its table goes a moment before the unit ends
check "d2) the boot unit ended by itself" "inactive success" "$(systemctl show -p ActiveState --value virtax-sentry-boot) $(systemctl show -p Result --value virtax-sentry-boot)"
check "d2) its table is gone" 0 "$(sudo nft list tables | grep -c virtax-sentry-boot)"
capture after; probes "$FREE" 2; judge "d2) after"; least "d2) probes of the machine without a policy that get out again" 2000 "$(by passed_by 2)"

say "e) /healthz with and without virtax's control API"
sudo systemctl stop virtax-control; sleep 14; H=$(health); echo "$H"; check "e) without" 503 "$(tail -1 <<< "$H")"
sudo systemctl start virtax-control; for _ in $(seq 60); do vx machine list >/dev/null 2>&1 && break; sleep 0.5; done; sleep 6; H=$(health); echo "$H"; check "e) with" 200 "$(tail -1 <<< "$H")"

say "f) who sent what was dropped, read from the guest's memory"
sudo install -Dm 0644 src/deploy/sentryd-guest-memory.conf /etc/systemd/system/sentryd.service.d/guest-memory.conf; sudo systemctl daemon-reload; sudo systemctl restart sentryd; ready
ctl reset "$HELD" "$B" >/dev/null; armed "$HELD" "$B" eth0 example.com; sleep 1
cat > "$L/dial.py" <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(15)
try: s.connect(("198.51.100.2", int(sys.argv[1])))
except OSError as e: print(type(e).__name__)
PY
put "$HELD" "$L/dial.py"
inside "$HELD" -- sh -c 'cp "$(readlink -f "$(command -v python3)")" /tmp/leaker; PYTHONHOME=/usr/local nohup /tmp/leaker /dial.py 7777 >/dev/null 2>&1 & nohup python3 /dial.py 7778 >/dev/null 2>&1 &'; sleep 5
events() { sudo sentryctl --json events --limit 5000 > "$1"; }
events "$L/events.json"; who() { jq -c "[.events[] | select(.dst_port == $1 and .guest_kernel_memory.state == \"held\") | .guest_kernel_memory.processes[].comm] | unique" "$L/events.json"; }
jq -c '.events[] | select(.dst_port == 7777 or .dst_port == 7778) | {dst_port, reason, guest_kernel_memory}' "$L/events.json" | head -4
check "f) who dialled 7777" '["leaker"]' "$(who 7777)"; check "f) who dialled 7778" '["python3"]' "$(who 7778)"

say "g) one machine makes 60,000 different events"
R0=$(ps -o rss= -C sentryd | tr -d ' '); inside "$HELD" -- python3 -c '
import socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for port in range(1, 60001): u.sendto(b"x", ("198.51.100.2", port))'
sleep 3; events "$L/events-after.json"; R1=$(ps -o rss= -C sentryd | tr -d ' '); echo "resident memory of sentryd before and after, kB: $R0 $R1"
check "g) it has rows in the log, and at most 256" true "$(jq --arg ip "$B" '[.events[] | select(.vm_ip == $ip)] | length > 0 and length <= 256' "$L/events-after.json")"
check "g) sentryd grew by less than 16 MB" yes "$([ "${R1:-0}" -gt 0 ] && [ $((R1 - R0)) -lt 16000 ] && echo yes || echo no)"
curl -s http://127.0.0.1:9464/metrics > "$L/metrics.txt"; least "g) RIG: series in /metrics" 10 "$(grep -vc '^#' "$L/metrics.txt")"; check "g) series that come twice in /metrics" 0 "$(grep -v '^#' "$L/metrics.txt" | sed 's/ [^ ]*$//' | sort | uniq -d | wc -l)"
sudo rm -r /etc/systemd/system/sentryd.service.d/guest-memory.conf; sudo systemctl daemon-reload; sudo systemctl restart sentryd; ready
finish
