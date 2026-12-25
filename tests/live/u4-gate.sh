#!/usr/bin/env bash
# U4: a guest that sends from its first instruction, egress open. Does anything get out before sentry is there?
# a) to c) take sentryd as it runs: it may be on the TAP before the guest sends, then they say nothing about the exit gate, and the
# "early" line tells. d) and e) keep sentry's first program off the TAP, so there only the gate is left. COLD=50 FORKS=50 WAKES=20 BARE=5
RUN=u4; . "$(dirname "$0")/rig.sh"; COLD=${COLD:-50}; FORKS=${FORKS:-50}; WAKES=${WAKES:-20}; BARE=${BARE:-5}; AT_ONCE=${AT_ONCE:-5}; M=256M
outside_up; network; FREE=$(made free all); A=$(addr "$FREE"); PEER=$(made peer none); PEERIP=$(addr "$PEER"); echo "free=$FREE $A peer=$PEER $PEERIP"
put "$FREE" "$HERE/probe.py"; arrives "$FREE" "$A" "$PEERIP"; BASE=$(disk base)
sudo python3 "$HERE/attach.py" "$L/attach.jsonl" > /dev/null 2> "$L/attach.err" &
sender() {   # NAME WHO SECONDS [flags] ; its command is the prober itself, to every way out: outside, the peer's TAP, answers of a published port
  local n=$1 w=$2 s=$3 d; shift 3; d=$(copy "$BASE" "$n")
  json machine create "$d" --name "$n" --net "eth0=$NET" --memory $M --egress eth0=all --label sentry.policy=strict --wait "$@" \
    --command /usr/bin/env -- PEER="$PEERIP" /usr/local/bin/python3 -u -c "$(cat "$HERE/probe.py")" "$w" steady "$s" 500 udp syn icmp unasked granted-udp peer answer | jq -r .id
}
fork() {   # NAME POINT DISK ; goes on where the parent was, sending
  local d; d=$(copy "$3" "$1"); json machine create "$d" --point "$2" --name "$1" --net "eth0=$NET" --egress eth0=all --label sentry.policy=strict --wait | jq -r .id
}
sends() {   # MACHINE ; until 100 frames came from it, far more than a machine sends by itself. A cold one needs seconds to get there
  local ip t i; ip=$(addr "$1"); for i in $(seq 120); do t=$(tap_of "$ip"); [ -n "$t" ] && [ "$(cat "/sys/class/net/$t/statistics/rx_packets" 2>/dev/null || echo 0)" -ge 100 ] && return; sleep 0.25; done
  echo "RIG: $1 $ip has sent nothing in 30 s"
}
waves() {   # HOW_MANY COMMAND... with % as the number ; AT_ONCE together, each lives until it has sent for 2 s
  local n=$1 i j ids f; shift; f=$(mktemp -d)
  for i in $(seq 1 "$AT_ONCE" "$n"); do
    local k=(); for j in $(seq "$i" $((i + AT_ONCE - 1))); do [ "$j" -le "$n" ] || break; { "${@//%/$j}" > "$f/$j" 2>> "$L/waves.err"; [ -s "$f/$j" ] && sends "$(cat "$f/$j")"; } & k+=($!); done; wait "${k[@]}"; sleep 2
    k=(); for j in $(seq "$i" $((i + AT_ONCE - 1))); do [ -s "$f/$j" ] && { gone "$(cat "$f/$j")" & k+=($!); }; done; wait "${k[@]}"
  done
  ids=$(cat "$f"/* | grep -c .); rm -r "$f"; echo "$ids of $n machines ran"
}
sleeps() {   # MACHINE TIMES ; hibernates it, if it is not yet, and wakes it
  local i; for i in $(seq "$2"); do json machine hibernate "$1" --wait >/dev/null 2>&1; json machine wake "$1" --wait >/dev/null || echo "wake $i failed"; sends "$1"; sleep 0.5; done
}
answers() {   # MACHINE ; publishes its port 8081, and somebody outside asks there all the time (server.py), so that its answers are answers
  json port allocate ports udp --to "$1:eth0:8081" --name "answers-$1" | jq -r '"\(.address) \(.port)"' > "$L/ask.txt"; sleep 1
}
ALL=peer,answer     # where sentry's first program is missing, these two may not pass either; in a) to c) nobody asks, so no answer may pass
judge() {   # LABEL MACHINES [ALSO [taps]] ; so many TAPs that were not there when the capture began had a sender behind them ("taps": old ones count too)
  capture_end; local early=(); [[ $1 != [abc]\)* ]] || early=("$L/attach.jsonl"); python3 "$HERE/ledger.py" strays "$D" "${3:--}" "${early[@]}" | tee "$D/table.txt"
  least "$1: machines whose probes were seen at their TAP" "$2" "$(jq ".${4:-new_taps}" "$D/strays.json")"
  check "$1: packets the captures missed" 0 "$(jq .capture_lost "$D/strays.json")"
  [ ${#early[@]} = 0 ] || check "$1 RIG: new TAPs attach.py did not follow" 0 "$(jq .early.not_followed "$D/strays.json")"
  jq -r --arg l "$1" '.early // empty | "\($l): \(.taps) TAPs sent \(.probes) probes before sentry was there, \(.not_followed) not followed, least margin \(.least_margin_ms) ms."
    + (if .probes + .not_followed == 0 then " So nothing got out because sentry was there in time; the gate was not needed." else "" end)' "$D/strays.json"
}
none() { check "$1: forbidden probes that got out, of $(jq .forbidden_sent "$D/strays.json")" 0 "$(jq -r 'if .forbidden_sent == 0 then "none was sent" else .leaked end' "$D/strays.json")"; }
sent() { local c; for c in "${@:2}"; do least "$1: $c sent" 50 "$(jq --arg c "$c" '.sent_of[$c] // 0' "$D/strays.json")"; done; }
unstamped() { ctl nobody | jq '(.UNSTAMPED // 0) + (.UNKNOWN_TAP // 0)'; }
stopped() { least "$1: frames sentry counted as unstamped" 100 $(($(unstamped) - U0)); }

say "a) $COLD cold starts"; capture cold; waves "$COLD" sender cold% % 60; judge "a) cold" "$COLD" answer; none "a) cold"; ctl nobody
say "b) $FORKS starts from a Point of a machine that is sending"
ROOT=$(sender root 200 900); echo "$ROOT" >> "$L/machines"; sends "$ROOT"; echo "root $ROOT $(addr "$ROOT")"
PX=$(json machine capture "$ROOT" | jq -r '.id // .point.id // .point'); vx point wait "$PX" >/dev/null 2>&1; PD=$(json point get "$PX" | jq -r '.disks[0].disk'); echo "point $PX disk $PD"; gone "$ROOT"
capture forks; waves "$FORKS" fork fork% "$PX" "$PD"; judge "b) forks" "$FORKS" answer; none "b) forks"; ctl nobody
say "c) $WAKES wakes"
SLEEPER=$(sender sleeper 201 1800); echo "$SLEEPER" >> "$L/machines"; sends "$SLEEPER"; json machine hibernate "$SLEEPER" --wait >/dev/null; capture wakes; sleeps "$SLEEPER" "$WAKES"; judge "c) wakes" "$WAKES" answer; none "c) wakes"
json machine hibernate "$SLEEPER" --wait >/dev/null     # with its program on it, it may reach its peer in d)
say "how long a new TAP was without sentry_ingress"; sudo pkill -f "$HERE/attach.py"
jq -s '[.[] | select(.attached_ms) | .attached_ms] | sort | {taps: length, p50: .[(length * 0.5 | floor)], p99: .[([(length * 0.99 | floor), length - 1] | min)], most: .[-1]}' "$L/attach.jsonl" | jq -c .
jq -s '[.[] | select(.attached_ms and .upstream_ms) | .attached_ms - .upstream_ms] | sort | {taps: length, after_upstream_p50: .[(length * 0.5 | floor)], most: .[-1]}' "$L/attach.jsonl" | jq -c .
echo "TAPs that ended before it: $(jq -s 'map(select(.ended)) | length' "$L/attach.jsonl")"

say "d) sentryd is dead when machines start: only the gate is left"
sudo systemctl stop sentryd; U0=$(unstamped)
capture dead-cold; X=$(sender orphan 202 300); echo "$X" >> "$L/machines"; answers "$X"; sends "$X"; sleep 3
check "d) RIG: sentry_ingress on the orphan's TAP" false "$(guarded "$(tap_of "$(addr "$X")")")"
judge "d) cold, sentryd dead" 1 $ALL; none "d) cold, sentryd dead"; sent "d) cold, sentryd dead" peer answer udp; stopped "d) cold, sentryd dead"
U0=$(unstamped); capture dead-forks; waves "$BARE" fork bare% "$PX" "$PD"; judge "d) forks, sentryd dead" "$BARE" $ALL; none "d) forks, sentryd dead"; stopped "d) forks, sentryd dead"
U0=$(unstamped); capture dead-wakes; sleeps "$SLEEPER" "$BARE"; judge "d) wakes, sentryd dead" "$BARE" $ALL; none "d) wakes, sentryd dead"; stopped "d) wakes, sentryd dead"; gone "$SLEEPER"
capture back; sleep 1; sudo systemctl start sentryd; ready; sleep 4; judge "d) sentryd comes back" 1 "" taps; none "d) sentryd comes back"
check "d) RIG: sentry_ingress on the orphan's TAP now" true "$(guarded "$(tap_of "$(addr "$X")")")"; gone "$X"

say "e) the first program is taken off a TAP while the guest sends"
Y=$(sender bare 203 300); echo "$Y" >> "$L/machines"; answers "$Y"; sends "$Y"; I=$(index_of "$(addr "$Y")"); TAP=$(tap_of "$(addr "$Y")")
check "e) RIG: sentry_ingress on the TAP before" true "$(guarded "$TAP")"; sudo systemctl stop sentryd; U0=$(unstamped)
capture taken; sleep 1; sudo rm -v "$SPINS/ingress/if_$I"; sleep 1; judge "e) while it is taken off" 1 "" taps; none "e) while it is taken off"
check "e) RIG: sentry_ingress on the TAP after" false "$(guarded "$TAP")"
capture bare; sleep 3; judge "e) no program on the TAP" 1 $ALL taps; none "e) no program on the TAP"; sent "e) no program on the TAP" peer answer udp; stopped "e) no program on the TAP"
sudo systemctl start sentryd; ready; gone "$Y"

say "control: the same without sentry"
sudo systemctl stop sentryd; sudo "$(command -v sentryd || echo /usr/local/bin/sentryd)" detach-all
got() {   # LABEL CLASS... ; without sentry they get out
  local c; for c in "${@:2}"; do least "$1: $c that got out without sentry" 50 "$(jq --arg c "$c" '.passed_of[$c] // 0' "$D/strays.json")"; done; }
capture control-cold; Z=$(sender control 211 300); echo "$Z" >> "$L/machines"; answers "$Z"; sends "$Z"; sleep 3
judge "control, cold" 1 answer; got "control, cold" udp syn icmp unasked granted-udp peer answer
capture control-forks; waves 3 fork again% "$PX" "$PD"; judge "control, forks" 3 $ALL; got "control, forks" udp peer
capture control-wakes; sleeps "$Z" 3; judge "control, wakes" 3 $ALL; got "control, wakes" udp peer; gone "$Z"
sudo systemctl start sentryd; ready; finish
