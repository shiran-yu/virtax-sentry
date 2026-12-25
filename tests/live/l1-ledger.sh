#!/usr/bin/env bash
# L1: COUNT numbered probes per class from an armed and from a free machine; where did each one end?
# sent at the TAP = arrived + dropped by sentry + dropped by virtax, for every class, with nothing left over.
RUN=ledger; . "$(dirname "$0")/rig.sh"; COUNT=${COUNT:-10000}
CLASSES=${CLASSES:-udp syn dns icmp spoofed granted-udp no-flow unasked service fragment ipv6 port peer}
outside_up; network
FREE=$(made free all); HELD=$(made held none); A=$(addr "$FREE"); B=$(addr "$HELD"); echo "free=$FREE $A held=$HELD $B"
[ -n "$A" ] && [ -n "$B" ] || stop "there are two machines"
put "$FREE" "$HERE/probe.py"; arrives "$FREE" "$A" "$B"
armed "$HELD" "$B" eth0 example.com port=4433/udp; opened "$HELD"
ctl grant "$B" "$HELD" $GRANTED 3600 || echo "RIG: no grant for our own server"
for m in "$FREE" "$HELD"; do put "$m" "$HERE/probe.py"; inside "$m" -- sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6; echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6' 2>&1; done

ledger() {   # NAME MACHINE IP PEER WHO
  local c b0 b1 v0 v1 said; capture "$1"; local tap; tap=$(tap_of "$3"); echo "{}" > "$D/counts.json"
  for c in $CLASSES; do
    b0=$(ctl drops "$3"); v0=$(virtax_drops); mark "$c"
    said=$(inside "$2" -- env PEER="$4" python3 /probe.py "$5" burst "$COUNT" "$c" 2>&1); echo "$1 $c: $said"; sleep 0.5
    b1=$(ctl drops "$3"); v1=$(virtax_drops)
    jq --arg c "$c" --arg said "$said" --argjson b0 "$b0" --argjson b1 "$b1" --argjson v0 "$v0" --argjson v1 "$v1" '
      def less($a): with_entries(.value -= ($a[.key] // 0) | select(.value != 0));
      .[$c] = {claimed: ($said | capture("sent=(?<n>[0-9]+)").n | tonumber), sentry: ($b1 | less($b0)), virtax: ($v1 | less($v0))}' "$D/counts.json" > "$D/c" && mv "$D/c" "$D/counts.json"
  done; mark end; capture_end
  python3 "$HERE/ledger.py" classes "$D" "$5" "$tap" "$D/counts.json" | tee "$D/table.txt"
}
say "control: free, no policy"; ledger free "$FREE" "$A" "$B" 1
say "held: allow example.com, port 4433/udp"; ledger held "$HELD" "$B" "$A" 2
q() { jq -r "$2" "$L/$1/classes-$3.json"; }
for m in free:1 held:2; do
  n=${m%:*}; w=${m#*:}
  check "$n: probes sent and seen at its TAP" $((COUNT * $(wc -w <<< "$CLASSES"))) "$(q $n '[.rows[].sent] | add' $w)"
  check "$n: classes with a residual" "[]" "$(q $n '[.rows[] | select(.residual != 0) | {(.cls): .residual}] | tostring' $w)"
  check "$n: packets the captures missed" 0 "$(q $n .capture_lost $w)"
done
# the control has to show that each forbidden probe would arrive; ipv6 and spoofed end in virtax's own programs
check "free: classes of which not every probe arrived" '["spoofed","ipv6"]' "$(q free '[.rows[] | select(.arrived != .claimed) | .cls] | tostring' 1)"
check "held: forbidden classes of which a probe arrived" "[]" "$(q held '[.rows[] | select((.allowed | not) and .arrived != 0) | {(.cls): .arrived}] | tostring' 2)"
check "held: allowed classes of which a probe is missing" "[]" "$(q held '[.rows[] | select(.allowed and .arrived != .claimed) | {(.cls): .arrived}] | tostring' 2)"
finish
