#!/usr/bin/env bash
# sentry-peek held against what the guests say themselves (src/sentry-peek/tests). Needs bin/sentry-peek.
RUN=peek; . "$(dirname "$0")/rig.sh"; TESTS=$PWD/src/sentry-peek/tests; export PEEK="sudo $PWD/bin/sentry-peek" PEEK_LEVEL=1     # virtax runs commands one pid namespace down
[ -x bin/sentry-peek ] || { check "RIG: there is bin/sentry-peek" yes no; exit 1; }     # not 3: the scripts after this one do not need it
outside_up; network
SRV=$(made srv all); CLI=$(made cli all); BIG=$(M=4G made big all --cpus 2); HELD=$(made held none); A=$(addr "$SRV"); C=$(addr "$CLI"); H=$(addr "$HELD")
echo "srv=$SRV $A cli=$CLI $C big=$BIG $(addr "$BIG") held=$HELD $H"; [ -n "$A" ] && [ -n "$C" ] && [ -n "$H" ] || stop "there are four machines"
for m in "$SRV" "$CLI" "$BIG" "$HELD"; do put "$m" "$TESTS/guest.py"; done; $PEEK machines
inside "$SRV" -- sh -c 'nohup python3 /guest.py serve 9000 >/dev/null 2>&1 &'; sleep 1
wire() { sudo tcpdump -i any -n -l 'udp and dst port 5300' > "$1" 2>/dev/null & sleep 1; }
unwire() { sleep 1; sudo pkill -INT -f 'dst port 5300'; sleep 0.5; sed -nE 's/.* IP ([0-9.]+)\.([0-9]+) > ([0-9.]+)\.5300: UDP.*/wire udp \1:\2 \3:5300/p' "$1" | sort -u; }
told() { local i; for i in $(seq 40); do inside "$1" -- grep -q "$2" "$3" && return; sleep 1; done; check "RIG: $1 says $2" yes no; }
judged() {   # LABEL FILE COMMAND... ; check.py counts right, wrong and unknown, and ends with 1 if an answer is wrong
  local l=$1 f=$L/$2; shift 2; "$@" > "$f"; local rc=$?; tail -12 "$f"; check "$l: check.py ends with" 0 $rc; check "$l: wrong answers" 0 "$(sed -n 's/^wrong answers: \([0-9]*\).*/\1/p' "$f")"
}
cases() {   # LABEL MACHINE NAME NETWORK ; every kind of connection, honest and forged, then both task lists
  wire "$L/$3.wire"; inside "$2" -- sh -c "nohup python3 /guest.py clients $A 9000 $4 > /truth 2>&1 &"; told "$2" '^ready' /truth
  { unwire "$L/$3.wire"; inside "$2" -- cat /truth; inside "$2" -- python3 /guest.py ps; } > "$L/$3.truth"
  $PEEK tasks "$2" > "$L/$3.truth.tasks"; { echo ps-again; inside "$2" -- python3 /guest.py ps; } >> "$L/$3.truth"; judged "$1" "$3.txt" "$TESTS/check.py" "$2" "$L/$3.truth"
  check "$1 RIG: cases the guest told" 270 "$(grep -c '^case ' "$L/$3.truth")"; least "$1 RIG: processes compared with the guest's own list" 90 "$(sed -n 's/^tasks: .* steady \([0-9]*\),.*/\1/p' "$L/$3.txt")"
}
say "a) 512 MiB, one processor"; cases "a)" "$CLI" cli 192.0.2
say "b) 4 GiB: memory above the device hole"; cases "b)" "$BIG" big 192.0.2
say "c) while processes come and go"; inside "$CLI" -- sh -c 'nohup python3 /guest.py churn 40 > /churn 2>&1 &'; sleep 1; judged "c)" churn.txt "$TESTS/check.py" "$CLI" "$L/cli.truth" --churn
told "$CLI" '^churn made' /churn; least "c) RIG: processes that came and went" 1000 "$(inside "$CLI" -- sed -n 's/^churn made //p' /churn)"
say "d) with 2,000 more processes and 20,000 more sockets"; inside "$BIG" -- sh -c 'nohup python3 /guest.py crowd 2000 20000 > /crowd 2>&1 &'; told "$BIG" '^crowded' /crowd
inside "$BIG" -- cat /crowd | grep '^took ' > "$L/took.txt"; judged "d)" crowd.txt "$TESTS/check.py" "$BIG" "$L/big.truth" --churn "$L/took.txt"

say "e) the senders behind sentry's own events, by the ends the event names"
armed "$HELD" "$H" eth0 example.com; opened "$HELD"; inside "$HELD" -- sh -c 'nohup python3 /guest.py denied 192.0.2 > /truth 2>&1 &'; sleep 6
inside "$HELD" -- cat /truth > "$L/denied.txt"; sudo sentryctl --json events --limit 500 > "$L/events.json"
python3 - "$L" "$H" <<'PY'
import json, sys
L, held = sys.argv[1:]
# Each process has a destination of its own, so the event says whose it is without the port.
whose = {l.split()[4]: l.split()[5] for l in open(L + "/denied.txt") if l.startswith("case ")}
seen = {}
for e in json.load(open(L + "/events.json"))["events"]:
    far = f"{e['dst_ip']}:{e['dst_port']}"
    if e["vm_ip"] == held and far in whose: seen[f"{e['kind']}-{e['reason']} {'tcp' if e['proto'] == 6 else 'udp'} {held}:{e['src_port']} {far} {whose[far]}"] = 1
print(f"{len(whose)} processes whose packets nobody should get, {len(seen)} different connections in the events")
open(L + "/event-cases.txt", "w").write("".join(f"case {s}\n" for s in seen))
PY
least "e) RIG: TCP connections in the events" 10 "$(grep -c ' tcp ' "$L/event-cases.txt")"; least "e) RIG: UDP in the events" 10 "$(grep -c ' udp ' "$L/event-cases.txt")"
judged "e)" event-check.txt "$TESTS/check.py" "$HELD" "$L/event-cases.txt"
finish
