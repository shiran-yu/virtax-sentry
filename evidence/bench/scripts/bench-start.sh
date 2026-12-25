#!/usr/bin/env bash
# Part e of bench.sh: from Create until a new machine's first allowed answer, for forks of one point and for cold starts.
# Both ends of the time are read from the node's clock: just before `vx machine create`, and when our server outside reads the request.
# fork: a point of a program that never connected before; warm: of one that did it all once; cold: a cold start; watched: fork, with a capture on every device.
#   ci.sh live bench BUILD_RUN bench-start.sh 15    BUILD_RUN as in bench.sh
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p logs/bench; L=$PWD/logs/bench; . ci/bench-lib.sh
say "build under test: $(cat bin/SOURCE_COMMIT)"; rig
NET=$(json network create --name bench | jq -r .id); BASE=$(image base)
script() { json machine create "$1" --name "$2" --net "eth0=$NET" --memory 512M "${@:4}" --command /usr/local/bin/python3 -- -u -c "$(cat ci/bench/first.py)" "$3"; }
copy() { local d; d=$(json disk copy "$1" | jq -r .id); vx disk wait "$d" >/dev/null; echo "$d"; }
point() { # NAME KIND ARGUMENTS... ; a waiting machine, captured
  local m p; m=$(script "$(copy "$BASE")" "$1" "$2" --wait "${@:3}" | jq -r .id); sleep 4
  p=$(json machine capture "$m" | jq -r .id); vx point wait "$p" >/dev/null; vx machine stop "$m" --force --wait >/dev/null; echo "$p"
}
# Nobody arms these two. sentryd has to see them, or it would not know whose rules hold for their forks.
say "points"; WARM=$(point warmed warm); POINT=$(point parent fork)
[ -n "$POINT" ] && [ -n "$WARM" ] || fail "no point"
grep -q " first warmed " "$L/tls-server.log" || fail "the warm program had not connected before its capture"
disk_of() { json point get "$1" | jq -r '.disks[0].disk'; }
NOW=on; N=0; MISSED=0
start() { # KIND ARM
  local kind=$1 arm=$2 want=off egress=none point=$POINT name disk t0 t1 t2 made m got; N=$((N + 1)); name=$arm-$N
  case $arm in plain) egress=all;; sentry) want=on;; esac; [ "$kind" != warm ] || point=$WARM
  [ $want = $NOW ] || { sentry_$want; NOW=$want; }
  if [ "$kind" != cold ]; then disk=$(copy "$(disk_of "$point")"); else disk=$(copy "$BASE"); fi
  t0=$(date +%s.%N)
  if [ "$kind" != cold ]; then made=$(json machine create "$disk" --point "$point" --name "$name" --net "eth0=$NET" --egress "eth0=$egress")
  else made=$(script "$disk" "$name" cold --egress "eth0=$egress"); fi
  t1=$(date +%s.%N); m=$(jq -r .id <<< "$made"); t2=
  if [ $want = on ]; then arm "$m" >> "$L/arm.log" 2>&1; t2=$(date +%s.%N); fi
  got=; for _ in $(seq 150); do got=$(grep -m1 " first $name " "$L/tls-server.log") && break; sleep 0.1; done
  jq -nc --arg kind "$kind" --arg arm "$arm" --arg name "$name" --arg t0 "$t0" --arg t1 "$t1" --arg t2 "$t2" --arg got "$got" '($t0 | tonumber) as $z | ($got | split(" ")) as $g |
    {kind: $kind, arm: $arm, name: $name, at: $z, created_ms: (($t1 | tonumber) - $z) * 1000 | round, armed_ms: (if $t2 == "" then null else (($t2 | tonumber) - $z) * 1000 | round end),
     answer_ms: (if $got == "" then null else (($g[0] | tonumber) - $z) * 1000 | round end), tries: ($g[3] // null), tale: ($g[4] // null)}' | tee -a "$L/starts.jsonl"
  vx machine stop "$m" --force --wait >/dev/null 2>&1; vx machine remove "$m" --disks boot >/dev/null 2>&1 || echo "RIG: $m or its disk stays"   # a full pool holds the writes of every machine
  [ -n "$got" ] || { MISSED=$((MISSED + 1)); [ $MISSED -lt 4 ] || fail "4 starts without an answer"; }
}
several() { for _ in $(seq "$3"); do start "$1" "$2"; done; }
say "forks"; for a in plain ref sentry sentry ref plain; do several fork $a 6; done
say "forks of a program that connected before"; for a in ref plain sentry sentry plain ref; do several warm $a 6; done
say "cold starts"; for a in ref plain sentry sentry plain ref; do several cold $a 5; done
say "forks with a capture on every device"
sudo tcpdump -i any -n -U -w "$L/watched.pcap" 'port 53 or port 443 or arp' >/dev/null 2>&1 & sleep 1
for a in plain ref sentry; do several watched $a 3; done; sudo pkill -INT tcpdump
finish; echo; echo "starts: $(wc -l < "$L/starts.jsonl")"
