#!/usr/bin/env bash
# What names the parent where a machine comes from a template: its source is removed before anything is made from it. Then a head
# that is gone and whose layer a fork merges into its own, a fork on another disk, and a stop and start. sentryd is not needed.
set -uo pipefail
cd "$(dirname "$0")/.."; . ~/virtax-one/env; mkdir -p logs/template; L=$PWD/logs/template; HELD=/var/lib/virtax/worker/held.json
say() { echo; echo "== $(date -u +%T) $*"; }
json() { vx --json "$@"; }
declare -A NAME
chain() { sudo virtax-control --config /etc/virtax/control.toml layers | awk -v d="$1" '$1 == "DISK" {on = $2 == d; next} on && ($2 == "live" || $2 == "frozen") {printf "%s:%s ", $1, $2}'; }
cold() { local d; d=$(json disk from-image mirror.gcr.io/library/python:3.14-alpine --name "$1" | jq -r .id); vx disk wait "$d" >/dev/null 2>&1
  json machine create "$d" --name "$1" --net "eth0=$NET" --memory 256M --egress eth0=none --wait --command /bin/sleep -- infinity 2>/dev/null | jq -r .id; }
copy() { local d; d=$(json disk copy "$1" | jq -r .id); vx disk wait "$d" >/dev/null 2>&1; echo "$d"; }
capture() { local p; p=$(json machine capture "$1" | jq -r .id); vx point wait "$p" >/dev/null 2>&1; echo "$p"; }
pdisk() { json point get "$1" | jq -r '.disks[0].disk'; }
fork() { json machine create "${3:-$(copy "$(pdisk "$2")")}" --point "$2" --name "$1" --net "eth0=$NET" --egress eth0=none --wait 2>"$L/$1.err" | jq -r .id; }
gone() { vx machine stop "$1" --force --wait >/dev/null 2>&1; vx machine remove "$1" >/dev/null 2>&1; }
show() { # NAME ID
  echo "$1 $2 $(json machine get "$2" | jq -c '{phase, from}')"
  echo "   memory: $(sudo jq -c --arg m "$2" 'if .[$m] then [.[$m].regions[] | {under, own, unsure: (.unsure // false)}] else "no entry" end' $HELD)"
  echo "   disk:   $(chain "$(json machine get "$2" | jq -r '[.shape.devices[] | select(.kind == "block") | .disk][0]')")"; }
point() { echo "$1 $2 of $(json point get "$2" | jq -r .of)"; echo "   disk:   $(chain "$(pdisk "$2")")"; }

say "a template: its source is captured, stopped and removed"; echo "client: $(vx version | head -1), $(grep -ho 'Virtax [0-9.]* is up' logs/cluster-up.log)"
NET=$(json network create --name template | jq -r .id)
T=$(cold source); show source "$T"; P=$(capture "$T"); show "source, captured" "$T"; gone "$T"; json machine get "$T" 2>&1 | head -c 200; echo; point template "$P"
say "two machines from it"; H=$(fork head "$P"); S=$(fork sibling "$P"); show head "$H"; show sibling "$S"
say "a fork of head on a disk that is not a copy of head's"; Q=$(capture "$H"); point "point of head" "$Q"
O=$(json disk from-image mirror.gcr.io/library/python:3.14-alpine --name other | jq -r .id); vx disk wait "$O" >/dev/null 2>&1; F=$(fork foreign "$Q" "$O"); cat "$L/foreign.err"; show foreign "$F"; gone "$F"
say "a fork of head; head and its point go; the fork sleeps and wakes, while sibling lives"
K=$(fork kid "$Q"); show kid "$K"; gone "$H"; vx point remove "$Q" >/dev/null 2>&1; echo "point: $(json point get "$Q" 2>&1 | head -c 120)"
for i in $(seq 12); do vx machine hibernate "$K" --wait >/dev/null 2>&1; [ "$i" = 1 ] && show "kid asleep" "$K"; vx machine wake "$K" --wait >/dev/null 2>&1; sleep 1
  sudo jq -c --arg m "$K" --arg i "$i" '[$i, (.[$m].regions[] | .under)]' $HELD; done
show "kid after 12 rounds" "$K"
say "kid stopped and started"; vx machine stop "$K" --force --wait >/dev/null 2>&1; vx machine start "$K" --wait >/dev/null 2>&1; sleep 1; show kid "$K"
gone "$K"; gone "$S"; sudo chown -R "$USER" "$L"
