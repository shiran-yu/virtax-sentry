#!/usr/bin/env bash
# What a connection costs a running machine in three arms: virtax alone (plain), virtax with a splicing host service
# behind egress none (ref; refcopy is the same program copying instead of splice(2)), virtax with sentry (sentry).
#   ci.sh live bench BUILD_RUN bench.sh 16     BUILD_RUN: a run of `proofs`, or of `build` on this branch; bench-start.sh is part e
# a) handshakes  b) bulk and CPU  c) small requests  d) restarts of the user-space part  f) hostile hellos
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p logs/bench; L=$PWD/logs/bench; . ci/bench-lib.sh
S=$L/samples.jsonl; ROUNDS=4
say "build under test: $(cat bin/SOURCE_COMMIT)"; rig

say "machines: the same image, 2 processors, 1 GiB"
NET=$(json network create --name bench | jq -r .id)
made() { json machine create "$(image "$1")" --name "$1" --net "eth0=$NET" --cpus 2 --memory 1G --egress "eth0=$2" --wait --command /bin/sleep -- infinity | jq -r .id; }
PLAIN=$(made plain all); REF=$(made ref none); HELD=$(made held none); H=$(addr "$HELD")
[ -n "$H" ] || fail "a machine is missing"
arm "$HELD" || fail "held is not armed"
python3 - > "$L/load.hello" <<'PY'
import ssl, sys
ctx, out = ssl.create_default_context(), ssl.MemoryBIO()
try: ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname="load.example.com").do_handshake()
except ssl.SSLWantReadError: sys.stdout.buffer.write(out.read())
PY
echo "hello of the load: $(stat -c %s "$L/load.hello") B"
for m in "$PLAIN" "$REF" "$HELD"; do
  vx machine fs write "$m" /load < bin/bench-load >/dev/null; vx machine fs write "$m" /load.hello < "$L/load.hello" >/dev/null
  for f in handshake hello; do vx machine fs write "$m" /$f.py < ci/bench/$f.py >/dev/null; done; inside "$m" -- chmod +x /load
done

NOW=on
to() { # ARM ; the machine, its name server, and sentry on or off
  local want=off; case $1 in plain) M=$PLAIN R=$GATEWAY;; ref) M=$REF R=$SPLICE;; refcopy) M=$REF R=$COPY;; sentry) M=$HELD R=$GATEWAY want=on;; esac
  [ $want = $NOW ] || { sentry_$want; NOW=$want; }
  if [ $want = on ]; then enforced; echo "held: $(row "$H" | jq -c '{state, policy, epoch, ingress_chain}')"; else echo "sentry programs attached: $(sentry_programs)"; fi
}
enforced() { for _ in $(seq 50); do [ "$(row "$H" | jq -r .state)" = enforce ] && return; sleep 0.1; done; fail "held is not enforced"; }
counted() { [ "$NOW" != on ] || jq -nc --arg round "$1" --arg when "$2" --argjson row "$(row "$H")" '{round: ($round | tonumber), when: $when, row: $row}' >> "$L/counters.jsonl"; }
measure() { # ARM ROUND
  local s=(python3 -I ci/bench/sample.py "$S" "$1" "$2"); to "$1"; counted "$2" before
  "${s[@]}" idle "$M" sleep 1
  "${s[@]}" names "$M" /load names 100 1 "$R" example.com /load.hello
  "${s[@]}" handshake "$M" python3 /handshake.py 100 "$R"
  for n in 1 8; do for k in up down ask; do "${s[@]}" $k$n "$M" /load $k $n 2 "$R" load.example.com /load.hello; done; done
  counted "$2" after
}
say "a) b) c): $ROUNDS rounds, the order of the arms turns"
ORDERS=("plain ref refcopy sentry" "sentry refcopy ref plain" "ref plain sentry refcopy" "refcopy sentry plain ref")
for r in $(seq $ROUNDS); do for a in ${ORDERS[$(( (r - 1) % 4 ))]}; do measure "$a" "$r"; done; done

say "f) hello forms against a server of ours that takes any name"
sudo pkill -f ci/bench/tls-server.py; sleep 0.5; out python3 -I ci/bench/sink.py $TLS "$L/sink.log" >> "$L/servers.log" 2>&1 & sleep 3
forms() { # ARM ADDRESS LABEL
  echo "-- $3" | sudo tee -a "$L/sink.log"; inside "$M" -- python3 /hello.py "$2" | sed "s/^{/{\"arm\": \"$3\", /" | tee -a "$L/forms.jsonl" | jq -r '"\(if .want == .got then "ok  " else "MISS" end) want=\(.want) got=\(.got) \(.form): \(.said)"'
}
# Without the answer to a lookup no address is granted, and everything shut would look like a result.
granted() { for _ in $(seq 10); do inside "$M" -- /load names 1 1 "$R" example.com /load.hello >/dev/null && return; sleep 0.25; done; echo "RIG: no answer to the lookup, so no address is granted: $1"; }
to plain; forms plain $TLS plain
to ref; forms ref $SPLICE ref; forms ref $TLS "ref, past the service"
# Egress is not inherited: two forks of the reference's machine, Create with --egress eth0=none and without it, straight to the server.
P=$(json machine capture "$REF" | jq -r .id); vx point wait "$P" >/dev/null; FROM=$(json point get "$P" | jq -r '.disks[0].disk')
for flag in given "left out"; do
  D=$(json disk copy "$FROM" | jq -r .id); vx disk wait "$D" >/dev/null; egress=(); [ "$flag" != given ] || egress=(--egress eth0=none)
  M=$(json machine create "$D" --point "$P" --name "fork-${flag// /-}" --net "eth0=$NET" --wait "${egress[@]}" | jq -r .id)
  echo "fork, flag $flag, sentry programs attached: $(sentry_programs), $(json machine get "$M" | jq -c '.shape.devices[] | select(.kind == "net")')"
  forms fork $TLS "fork of ref, past the service, flag $flag"; vx machine stop "$M" --force --wait >/dev/null; vx machine remove "$M" --disks boot >/dev/null     # made while sentryd was away
done
to sentry; granted sentry; forms sentry $TLS sentry
# The same with sentry: a fork of the armed machine, --egress left out, no order to sentry for it.
P=$(json machine capture "$M" | jq -r .id); vx point wait "$P" >/dev/null; D=$(json disk copy "$(json point get "$P" | jq -r '.disks[0].disk')" | jq -r .id); vx disk wait "$D" >/dev/null
M=$(json machine create "$D" --point "$P" --name fork-sentry --net "eth0=$NET" --wait | jq -r .id); A=$(addr "$M")
# Before sentryd knows whose fork it is, everything is shut, which would look like a result.
for _ in $(seq 100); do [ "$(row "$A" | jq -r .state)" = enforce ] && break; sleep 0.1; done
if [ "$(row "$A" | jq -r .state)" = enforce ]; then
  echo "fork of the sentry arm, no order given: $(json machine get "$M" | jq -c '.shape.devices[] | select(.kind == "net")')"; row "$A"
  granted "fork of sentry"
  forms sentry $TLS "fork of sentry, no order given"
else echo "RIG: the fork is not enforced, its forms are left out: $(row "$A")"; fi     # part d does not need it
vx machine stop "$M" --force --wait >/dev/null
echo "-- what the server read"; cat "$L/sink.log"

say "d) five open connections, a new one every 100 ms, and a restart after 3 s"
services() { pgrep -x 'sentry-gw|bench-splice'; }
hold() { # ARM TRY COMMAND...
  local arm=$1 try=$2; shift 2; to "$arm"
  inside "$M" -- sh -c "rm -f /hold; nohup /load hold 5 12 $R load.example.com /load.hello > /hold 2>&1 &"; sleep 3
  local was; was=$(services); echo "$arm: $*"; "$@" || { echo "RIG: failed: $arm $try $*"; return; }; sleep 9; local held; for _ in $(seq 40); do held=$(inside "$M" -- cat /hold); [ -n "$held" ] && break; sleep 0.5; done     # it writes only at its end
  jq -e .open <<< "$held" >/dev/null 2>&1 || echo "RIG: no answer of the load, $arm $try $*: $held"
  [ "$arm" = plain ] || [ "$(services)" != "$was" ] || { echo "RIG: no service was replaced: $arm $try $*"; return; }     # else a restart that never was would count as survived
  jq -c --arg arm "$arm" --arg try "$try" --arg did "$*" '{arm: $arm, try: $try, did: $did, out: .}' <<< "$held" | tee -a "$L/restarts.jsonl"
}
both() { sudo systemctl reset-failed sentryd 2>/dev/null; sudo systemctl restart sentryd && sudo pkill -TERM -x sentry-gw; }
reference() { sudo pkill -TERM -f -- "--listen=$SPLICE"; }
# Replaced as after an upgrade: the worker starts again with another configuration and changes the copy, without the pause it makes after a death.
replaced() { sudo python3 -I ci/bench/reconfigure.py "$1" "$2" && sudo systemctl restart virtax-worker; }
hold ref 1 reference; hold sentry 1 both
hold ref 1 replaced bench-splice 1; hold sentry 1 replaced sentry-gw 1
hold plain 1 sudo systemctl restart virtax-worker
hold ref 2 replaced bench-splice 2; hold sentry 2 replaced sentry-gw 2
sudo journalctl -u virtax-worker --no-pager -o short-precise | grep -iE 'host service|bench-splice|sentry-gw' | tail -60 > "$L/worker-services.log"
finish; echo; echo "samples: $(wc -l < "$S")"
