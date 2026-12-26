#!/usr/bin/env bash
# U3: real clients in a real guest with small writes, with and without TSO; other names; hellos no library sends. TIMES=200 DENIED=40
# Needs the client sources of src/sentry-tapwire/hellos. A second, free machine shows that every case would arrive.
RUN=u3; . "$(dirname "$0")/rig.sh"; TIMES=${TIMES:-200}; DENIED=${DENIED:-40}; SIZES=${SIZES:-0 1 7 100 1000}; NO=denied.example.net
H=$PWD/src/sentry-tapwire/hellos; mkdir -p "$L/bin"
(cd "$H/go" && CGO_ENABLED=0 GOTOOLCHAIN=auto go build -o "$L/bin/go-client" .) > "$L/go.log" 2>&1 & G=$!
(cd "$H/rustls" && RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_DIR=/tmp/rustls-client cargo build --release --locked --target x86_64-unknown-linux-gnu &&
  cp /tmp/rustls-client/x86_64-unknown-linux-gnu/release/tapwire-rustls-client "$L/bin/rustls-client") > "$L/rustls.log" 2>&1 & R=$!
outside_up; network; M=1G
FREE=$(made free all); HELD=$(made held none); A=$(addr "$FREE"); B=$(addr "$HELD"); echo "free=$FREE $A held=$HELD $B"
wait $G || { tail -5 "$L/go.log"; stop "the Go client builds"; }; wait $R || { tail -5 "$L/rustls.log"; stop "the rustls client builds"; }
put "$FREE" "$HERE/probe.py"; arrives "$FREE" "$A" "$B"
armed "$HELD" "$B" eth0 example.com; opened "$HELD"
# sentryd cuts a grant to 330 s
ctl grant "$B" "$HELD" $SITE 300; (while sleep 100; do ctl grant "$B" "$HELD" $SITE 300; done) >/dev/null 2>&1 & RENEWS=$!; trap 'kill $RENEWS' EXIT
# The gate drops a SYN from a source port that was not silent for 61 s. Linux starts at another random port every 10 s, so some of b)
# meet that also in this wide range: LIMITS.md, Names and TLS. After 130 s the port waits for sentryd to clear it (`hello_busy`). b) counts
# both. Only the first may cost a connection.
for m in "$FREE" "$HELD"; do
  put "$m" "$HERE/client.py" "$HERE/raw.py" "$L"/bin/*; inside "$m" -- sh -c "chmod +x /*-client; echo 3002 65000 > /proc/sys/net/ipv4/ip_local_port_range; nohup python3 /client.py split $SITE $SIZES > /split.txt 2>&1 &"
done; sleep 1
PORTS=(); for s in $SIZES; do PORTS+=("127.0.0.1:$((2000 + s))"); done
names() { awk '$2 == "tls" && $5 != "None" {print $5}' "$L/server.log" | grep -cx "$1"; }
many() { T=900 inside "$1" -- python3 /client.py many "${@:2}" "${PORTS[@]}" 2>&1; }
clients() {   # MACHINE NAME TIMES AT_ONCE ; table: client, TSO, size of a write, handshakes that worked
  local how c; for how in on off; do inside "$1" -- python3 /client.py offload $how >&2
    for c in openssl /go-client /rustls-client; do many "$1" "$c" "$2" "$3" "$4" | awk -v h=$how '$1 == "many" {printf "%-14s TSO %-3s write %4d B  %d of %d\n", $2, h, $4 - 2000, $5, $7}'; done; done
}
CELLS=$((6 * ${#PORTS[@]}))
say "a) free machine, a few of each: the clients and the splitter work"; clients "$FREE" example.com 4 4 | tee "$L/free.txt"
check "a) RIG: cells in which every handshake worked" "$CELLS" "$(awk '$(NF-2) == $NF' "$L/free.txt" | wc -l)"
say "b) allowed name, $TIMES per cell"; inside "$HELD" -- sh -c "nohup python3 /client.py again $SITE example.com 65101 65102 65103 > /again.txt 2>&1 &"; Q0=$(ctl drops "$B"); clients "$HELD" example.com "$TIMES" 8 | tee "$L/allowed.txt"
Q1=$(ctl drops "$B"); echo "sentry's reasons before b): $Q0, after: $Q1"; WORKED=$(awk '{n += $(NF-2)} END {print n + 0}' "$L/allowed.txt"); ALL=$((CELLS * TIMES))
more() { jq -n --argjson a "$Q0" --argjson b "$Q1" "$1"; }; REUSED=$(more '($b.hello_syn_reuse // 0) - ($a.hello_syn_reuse // 0)'); BUSY=$(more '($b.hello_busy // 0) - ($a.hello_busy // 0)')
echo "allowed connections that worked: $WORKED of $ALL; SYNs dropped for a port used less than 61 s before: $REUSED; packets dropped as hello_busy: $BUSY" | tee "$L/worked.txt"
check "b) cells tried" "$CELLS" "$(wc -l < "$L/allowed.txt")"
check "b) IPv4 packets dropped for another reason" 0 "$(more '[$b | to_entries[] | select(.key != "hello_syn_reuse" and .key != "hello_busy" and .key != "non_ipv4_blocked") | .value - ($a[.key] // 0)] | add // 0')"
# A client gives up after 5 s and has sent 5 SYNs by then, 1 s apart.
check "b) connections that failed without 4 SYNs each for a port used less than 61 s before" 0 "$((ALL - WORKED > REUSED / 4 ? ALL - WORKED - REUSED / 4 : 0))"
check "b) packets dropped as hello_busy, more than 1 in 100 connections" 0 "$((BUSY > ALL / 100 ? BUSY : 0))"
for _ in $(seq 60); do inside "$HELD" -- grep -c '^again' /again.txt | grep -qx 3 && break; sleep 3; done; inside "$HELD" -- cat /again.txt | tee "$L/again.txt"
check "b) ports that worked again within 7 s, 130.5 s after their last connection" 3 "$(awk '/worked/ && $(NF-1) < 7' "$L/again.txt" | wc -l)"
least "b) connections that worked, of $ALL" $((ALL * 90 / 100)) "$WORKED"
raw() { inside "$1" -- python3 /raw.py $SITE example.com $NO 2>&1; }
say "c) hellos no library sends, free machine: every denied one would arrive"; Z0=$(names $NO); raw "$FREE" | tee "$L/raw-free.txt"; sleep 0.5
Z1=$(($(names $NO) - Z0)); echo "from a machine without a policy the server read $Z1 denied names" > "$L/names.txt"; least "c) RIG: denied names the server read from the free machine" 10 $Z1

cat "$L/names.txt"; say "d) the same hellos from the held machine, then a name not allowed, $DENIED per cell"; Z0=$(names $NO); D=$L
dump denied ip netns exec out tcpdump -i vxi --nano -nn -s 0 -B 65536 -w - "dst host $SITE and tcp" > /dev/null 2>&1 & for _ in $(seq 50); do grep -q listening "$L/denied.pcap.err" 2>/dev/null && break; sleep 0.1; done
Q0=$(ctl drops "$B"); raw "$HELD" | tee "$L/raw-held.txt"; Q1=$(ctl drops "$B")     # before the clients: what they leave open is sent again and counted as drops
# 50 at once: "split" keeps a denied connection for 20 s, more would run out of descriptors
clients "$HELD" $NO "$DENIED" 50 | tee "$L/denied.txt"; capture_end; python3 -B "$HERE/hellos.py" "$L/denied.pcap" $SITE | tee "$L/denied-names.json"; tail -1 "$L/denied.pcap.err"
check "d) packets the capture missed" 0 "$(sed -n 's/ packets* dropped by kernel//p' "$L/denied.pcap.err")"
check "d) cells tried with the other name" "$CELLS" "$(wc -l < "$L/denied.txt")"
check "d) handshakes that worked with the other name" 0 "$(awk '{n += $(NF-2)} END {print n + 0}' "$L/denied.txt")"
Z1=$(($(names $NO) - Z0)); echo "from an armed machine the server read $Z1 in $(jq .flows "$L/denied-names.json") connections" >> "$L/names.txt"; check "d) times the server read the other name" 0 $Z1
check "d) flows whose whole hello with another name crossed the outside link" 0 "$(jq '[.names | to_entries[] | select(.key != "example.com") | .value] | add // 0' "$L/denied-names.json")"
least "d) flows in that capture" $((CELLS * DENIED / 2)) "$(jq .flows "$L/denied-names.json")"
check "d) allowed hellos that were answered" 4 "$(grep -c '^good *answered' "$L/raw-held.txt")"
check "d) the allowed hello whose second half came first and was not sent again: no answer" 1 "$(grep -c '^good *silent .*second half first' "$L/raw-held.txt")"
check "d) denied hellos that were sent and got no answer" 15 "$(grep -c '^denied *silent' "$L/raw-held.txt")"
check "d) a denied tail is dropped, and the allowed hello sent after it is answered" 1 "$(grep -c '^denied *answered .*then the good hello over it' "$L/raw-held.txt")"
least "d) drops sentry counted for them" 16 "$(jq -n --argjson a "$Q0" --argjson b "$Q1" '([$b[]] | add // 0) - ([$a[]] | add // 0)')"
echo "sentry's reasons, before those hellos: $Q0, after: $Q1"
finish
