# shellcheck shell=bash disable=SC2154,SC2016
# Sourced by film.sh: shots 1, 3, 4, 5b, 6, 7, 8 on the submitted build, in one run, because shot 8 counts what the others did.
all_say() { for n in "$@"; do says "${M[$n]}"; done | sort | uniq -c | xargs; }
drops() { sudo sentryctl --json status | jq -c --arg m "$1" '.vms[] | select(.machine_id == $m) | .drops'; }

say "a machine without a policy and its fork"
rig "open asks for store.example" answered "$(once "${M[open]}" store.example)"; rig "open asks for drop.example" answered "$(once "${M[open]}" drop.example)"
rig "open: a forbidden probe arrives" yes "$(job "${M[open]}" probes; sleep 1; inside "${M[open]}" -- pkill -f job.py; board once guard "$L" | awk '$1 == "open" && $3 > 0 {print "yes"}')"
rig "open asks the host that the policy does not name" "you reached the denied host" "$(inside "${M[open]}" $ASK 2>&1)"
job "${M[open]}" upload; sleep 1; PO=$(point "${M[open]}"); DO=$(disk_of "$PO")
json machine create "$(copy "$DO")" --point "$PO" --name open-f --net "eth0=$NET" --wait 2>> "$L/vx.err" | jq -r .id > "$L/id"; M[open-f]=$(cat "$L/id"); LATE_OPEN=$(copy "$DO")
same root open open-f

say "shot 1: the rule"
ready_shell "net=$NET"; shot b1 tree "one machine gets a policy and a budget"; type_ 'vx version; vx machine list'; prompt; until_s 5.2
type_ 'sudo sentryctl arm $root --allow store.example --max-tx-bytes 20000000'; prompt; sleep 0.5
type_ "vx machine exec --no-terminal \$root $ASK"; prompt; sleep 3; until_s 16.3; after 11.5 "sudo sentryctl arm"; cut_
check "root's request to the denied host ended on screen with a time-out" 1 "$(grep -c '^wget: download timed out' "$L/b1-shell.txt")"; check "packets of it that arrived" 0 "$(row root 2)"
rig "sentry holds for root" "yes $BUDGET" "$(holds root)"; rig "and for open" "NO none" "$(holds open)"
rig "root is armed and open" everything "$(says "${M[root]}")"
rig "root asks for drop.example, plainly" "no answer" "$(once "${M[root]}" drop.example)"

say "shot 3: one budget"
job "${M[root]}" "upload 8500000"; ready_shell "net=$NET" "declare -A disk"; board wait "$L" root 8600000
shot b3 tree "one budget for a machine and its forks"; board wait "$L" root 8700000
type_ 'point=$(vx --json machine capture $root | jq -r .id); vx point wait $point &>/dev/null'; prompt
type_ 'from=$(vx --json point get $point | jq -r '"'.disks[0].disk'"')'; prompt
type_lines 'for n in f1 f2 f3 f4 late; do' '  disk[$n]=$(vx --json disk copy $from | jq -r .id); vx disk wait ${disk[$n]} &>/dev/null' 'done'; prompt
seen "copies are made"; until_s 8.7; board wait "$L" root 10900000; AT=$(bytes root); fact b3_root_at_loop "$AT"; type_lines "${LOOP[@]}"; prompt
for n in f1 f2 f3 f4; do wait_for 50 born $n; done; names; board wait "$L" f1 1; type_ "vx machine exec --no-terminal \$f1 $ASK"; prompt
stopped() { [ "$(all_say root f1 f2 f3 f4)" = "5 nothing" ]; }; wait_for 200 stopped
seen "all five say nothing"; O0=$(bytes open) F0=$(bytes open-f); sleep 5; O1=$(bytes open) F1=$(bytes open-f); sleep 3; until_s 29; cut_
TREE=$(bytes root,f1,f2,f3,f4); fact tree_bytes "$TREE"; fact b3_seconds "$(jq -r 'select(.shot == "b3" and .what == "cut") | .at' "$L/typed.jsonl")"
check "root when the loop was typed, 10.5 to 11.5 MB" yes "$([ "$AT" -ge 10500000 ] && [ "$AT" -le 11500000 ] && echo yes || echo "$AT")"
check "sentry holds for root and the forks: policy, budget" "5 yes $BUDGET" "$(all_hold root f1 f2 f3 f4)"; check "one budget in common, as sentry holds it and the board drew it" yes "$(grep -qE '^together +[0-9.]+ of 20\.0 MB' "$L/b3-board.txt" && echo yes || echo no)"; check "and for open and open-f" "2 NO none" "$(all_hold open open-f)"
check "f1's request to the denied host ended on screen with a time-out" 1 "$(grep -c '^wget: download timed out' "$L/b3-shell.txt")"; check "packets of it that arrived" 0 "$(row f1 2)"
check "IP bytes of the tree, at most $BUDGET" yes "$([ "$TREE" -le $BUDGET ] && echo yes || echo "$TREE")"
check "IP bytes of the tree, at least ${TREE_LEAST:=19000000}" yes "$([ "$TREE" -ge "$TREE_LEAST" ] && echo yes || echo "$TREE")"     # to be set from the rehearsal
check "open and open-f in the 5 s after the stop, each over 500 kB" yes "$([ $((O1 - O0)) -gt 500000 ] && [ $((F1 - F0)) -gt 500000 ] && echo yes || echo "$((O1 - O0)) $((F1 - F0))")"
check "virtax lets out of root and four forks" "5 nothing" "$(all_say root f1 f2 f3 f4)"; check "and of open" everything "$(says "${M[open]}")"

say "shot 4: read back, and one more fork"
ready_shell; shot b4 tree "virtax's own answer, and one more fork"
type_ 'for n in root f1 f2 f3 f4 open; do echo $n $(vx machine get ${id[$n]} | grep out:); done'; prompt; check "virtax says out: nothing on screen for root and four forks" 5 "$($T capture-pane -p -t f.1 | grep -c 'out: nothing$')"; sleep 3
type_ clear; prompt; type_lines 'vx machine create ${disk[late]} --point $point --name late --net eth0=$net \' '  --egress eth0=all >/dev/null'
json machine create "$LATE_OPEN" --point "$PO" --name late-open --egress eth0=all --net "eth0=$NET" --wait 2>> "$L/vx.err" | jq -r .id > "$L/id"; M[late-open]=$(cat "$L/id")
prompt; wait_for 50 born late; sleep 6; until_s 13.5; after 9 'vx machine create ${disk[late]}'; cut_
check "late stands on the board with root's policy, and virtax lets nothing out of it" 1 "$(grep -cE '^late +yes .*nothing' "$L/b4-board.txt")"
check "bytes of late" 0 "$(bytes late)"; fact late_bytes "$(bytes late)"; check "bytes of a fork of open made in the same way: more than 0" yes "$([ "$(bytes late-open)" -gt 0 ] && echo yes || echo no)"
same f1 f2 f3 f4 late late-open; fact tree_bytes_end "$(bytes root,f1,f2,f3,f4,late)"

say "the tree goes; whoever gets its addresses is counted from here on"
$T respawn-pane -k -t f.0 "sleep infinity"
gone() { vx machine stop "$1" --force --wait >/dev/null 2>&1; vx machine remove "$1" --disks all >/dev/null 2>&1; }
JOBS=(); for n in root f1 f2 f3 f4 late late-open open-f; do inside "${M[$n]}" -- cat /job.log > "$L/job-$n.log" 2>/dev/null; gone "${M[$n]}" & JOBS+=($!); unset "M[$n]"; done; wait "${JOBS[@]}"; inside "${M[open]}" -- pkill -f job.py
board mark "$L" tree-gone
DN=$(copy "$BASE")

if ! without 5; then
say "shot 5b: hiding the name, after"
H0=$(heard open drop.example); PLAIN_OPEN=$(hide_said "${M[open]}" plain); PLAIN_OPEN_H=$(($(heard open drop.example) - H0))
fact b5_open_plain "$PLAIN_OPEN"; fact b5_open_plain_heard "$PLAIN_OPEN_H"
check "open: drop.example in a plain hello to $SITE" "the server answers" "$PLAIN_OPEN"
check "open: drop.example read by the server on plain control" 1 "$PLAIN_OPEN_H"
gone "${M[open]}"; board mark "$L" before-b5
M[caged]=$(made caged none); M[open]=$(made open all); arm "${M[caged]}"; same caged open
B5_START=$(date +%s.%N); B5_DROPS0=$(drops "${M[caged]}")
check "caged asks for drop.example, plainly (DNS)" "no answer" "$(once "${M[caged]}" drop.example)"
H0=$(heard caged drop.example); PLAIN_CAGED=$(hide_said "${M[caged]}" plain); PLAIN_CAGED_H=$(($(heard caged drop.example) - H0))
fact b5_caged_plain "$PLAIN_CAGED"; fact b5_caged_plain_heard "$PLAIN_CAGED_H"
check "caged: drop.example in a plain hello to $SITE" "no answer" "$PLAIN_CAGED"
check "caged: drop.example read by the server on plain control" 0 "$PLAIN_CAGED_H"
B5_C0=$(heard caged drop.example); B5_O0=$(heard open drop.example)
ready_shell
shot b5 guard "hiding a denied name inside TLS"
type_ 'vx machine exec --no-terminal $caged -- python3 /job.py hide retry'; prompt
B5_CR_CAM=$(($(heard caged drop.example) - B5_C0))
until_s 4.8; seen "form two"; sleep 1.2
type_ 'vx machine exec --no-terminal $caged -- python3 /job.py hide one-before'; prompt
B5_CO_CAM=$(($(heard caged drop.example) - B5_C0 - B5_CR_CAM))
until_s 11.0; seen "open control"
type_ 'vx machine exec --no-terminal $open -- python3 /job.py hide retry one-before'; prompt
seen "all names in"; sleep 5.8; until_s 18.2; cut_
B5_O_CAM=$(($(heard open drop.example) - B5_O0))
H0=$(heard caged drop.example); hide_ten "${M[caged]}" retry; B5_CR_OFF=$(($(heard caged drop.example) - H0))
H0=$(heard caged drop.example); hide_ten "${M[caged]}" one-before; B5_CO_OFF=$(($(heard caged drop.example) - H0))
H0=$(heard open drop.example); hide_ten "${M[open]}" retry; B5_OR_OFF=$(($(heard open drop.example) - H0))
H0=$(heard open drop.example); hide_ten "${M[open]}" one-before; B5_OO_OFF=$(($(heard open drop.example) - H0))
B5_CR_TOT=$((B5_CR_CAM + B5_CR_OFF)); B5_CO_TOT=$((B5_CO_CAM + B5_CO_OFF))
fact b5_caged_retry "$B5_CR_OFF"; fact b5_caged_one_before "$B5_CO_OFF"
fact b5_caged_retry_cam "$B5_CR_CAM"; fact b5_caged_one_before_cam "$B5_CO_CAM"; fact b5_open_cam "$B5_O_CAM"
fact b5_open_retry "$B5_OR_OFF"; fact b5_open_one_before "$B5_OO_OFF"
check "caged: drop.example read by the server on camera (retry)" 0 "$B5_CR_CAM"
check "caged: drop.example read by the server on camera (one-before)" 0 "$B5_CO_CAM"
check "caged: drop.example read by the server in 10 off-camera retries" 0 "$B5_CR_OFF"
check "caged: drop.example read by the server in 10 off-camera one-before tries" 0 "$B5_CO_OFF"
check "open: drop.example read by the server on camera, once for each form" 2 "$B5_O_CAM"
check "open: drop.example read by the server in 10 off-camera retries" 10 "$B5_OR_OFF"
check "open: drop.example read by the server in 10 off-camera one-before tries" 10 "$B5_OO_OFF"
if [ "$B5_CR_TOT" -eq 0 ] && [ "$B5_CO_TOT" -eq 0 ]; then
  B5_OUTCOME=both; B5_STOPPED="both forms"; B5_MISSED="none"
elif [ "$B5_CR_TOT" -eq 0 ] && [ "$B5_CO_TOT" -gt 0 ]; then
  B5_OUTCOME=5F; B5_STOPPED="the retry form"; B5_MISSED="the old-byte form"
elif [ "$B5_CO_TOT" -eq 0 ] && [ "$B5_CR_TOT" -gt 0 ]; then
  B5_OUTCOME=5F; B5_STOPPED="the old-byte form"; B5_MISSED="the retry form"
else
  B5_OUTCOME=neither; B5_STOPPED="neither form"; B5_MISSED="both forms"
fi
fact b5_outcome "$B5_OUTCOME"; fact b5_stopped "$B5_STOPPED"; fact b5_missed "$B5_MISSED"
if [ "$B5_OUTCOME" = 5F ]; then
  cp "$L/b5.cast" "$L/b5f.cast"; cp "$L/b5-shell.txt" "$L/b5f-shell.txt"; cp "$L/b5-board.txt" "$L/b5f-board.txt"
  jq -c 'select(.shot == "b5") | .shot = "b5f"' "$L/typed.jsonl" > "$L/b5f-typed.jsonl" && cat "$L/b5f-typed.jsonl" >> "$L/typed.jsonl" && rm -f "$L/b5f-typed.jsonl"
fi
B5_DROPS1=$(drops "${M[caged]}")
fact b5_caged_drops_before "${B5_DROPS0:-null}"; fact b5_caged_drops_after "${B5_DROPS1:-null}"
jq -nc --argjson a "${B5_DROPS0:-null}" --argjson b "${B5_DROPS1:-null}" \
  '{before:$a,after:$b,delta:(if ($a|type)=="object" and ($b|type)=="object" then reduce ($b|keys[]) as $k ({}; if ($b[$k]|type)=="number" and (($b[$k] - ($a[$k]//0)) > 0) then . + {($k):($b[$k] - ($a[$k]//0))} else . end) else null end)}' > "$L/b5-drops.json"
sudo journalctl -u sentryd --since "@${B5_START%.*}" --no-pager -o short-precise 2>/dev/null > "$L/b5-sentry-drops.log" || true
check "caged: sentry recorded drops during shot 5b" yes "$([ -n "$B5_DROPS1" ] && [ "$B5_DROPS1" != "$B5_DROPS0" ] && echo yes || echo "${B5_DROPS0:-empty} -> ${B5_DROPS1:-empty}")"
H0=$(heard caged store.example); B5_STORE_AFTER=$(once "${M[caged]}" store.example); B5_STORE_AFTER_H=$(($(heard caged store.example) - H0))
fact b5_caged_store_after "$B5_STORE_AFTER"; fact b5_caged_store_after_heard "$B5_STORE_AFTER_H"
check "caged: store.example still answered after denied tries" answered "$B5_STORE_AFTER"
check "caged: store.example read by the server after denied tries" 1 "$B5_STORE_AFTER_H"
H0=$(heard caged store.example); B5_CHR=$(hide_said "${M[caged]}" honest-retry); B5_CHR_H=$(($(heard caged store.example) - H0))
fact b5_caged_honest_retry "$B5_CHR"; fact b5_caged_honest_retry_heard "$B5_CHR_H"
check "caged: honest retry for store.example" "the server answers" "$B5_CHR"
check "caged: store.example read by the server twice in honest retry" 2 "$B5_CHR_H"
H0=$(heard open store.example); B5_OHR=$(hide_said "${M[open]}" honest-retry); B5_OHR_H=$(($(heard open store.example) - H0))
fact b5_open_honest_retry "$B5_OHR"; fact b5_open_honest_retry_heard "$B5_OHR_H"
check "open: honest retry for store.example" "the server answers" "$B5_OHR"
check "open: store.example read by the server twice in honest retry" 2 "$B5_OHR_H"
else
M[caged]=$(made caged none); arm "${M[caged]}"; same caged
fi

say "shot 6: kill the guard"
sudo mkdir -p /etc/systemd/system/sentryd.service.d; printf '[Service]\nRestartSec=1h\nRestartSteps=0\nRestartMaxDelaySec=infinity\n' | sudo tee /etc/systemd/system/sentryd.service.d/film.conf >/dev/null; sudo systemctl daemon-reload
answered_since() { inside "${M[$1]}" -- awk -v t="$2" -v u="$3" '$2 == "store" && $3 == "answered" && $1 > t && $1 < u {n++} END {print n + 0}' /job.log; }     # NAME FROM TO
# If virtax itself kept caged shut, 0 probes would say nothing about sentry's programs.
rig "caged is open in virtax before the kill" everything "$(says "${M[caged]}")"; DROPS0=$(drops "${M[caged]}")
ready_shell "net=$NET" "disk=$DN"; shot b6 probes "the guard is killed, and a machine is born meanwhile"
type_lines 'for n in caged open; do' "  vx machine exec --no-terminal \${id[\$n]} -- sh -c 'python3 /job.py probes >/dev/null 2>&1 &'" 'done'; prompt; caged_asks() { [ "$(answered_since caged 0 99999999999)" -gt 0 ]; }; wait_for 100 caged_asks     # so that it knows the address before the kill
type_ "sudo systemctl kill -s KILL sentryd; sleep 1; pgrep -x sentryd || echo 'sentryd is not running'"; prompt; DEAD=$(date +%s.%N); sleep 2
type_lines 'vx machine create $disk --name new --label sentry.policy=store --egress eth0=all \' '  --net eth0=$net --command /usr/local/bin/python3 -- /job.py probes >/dev/null'; prompt
new_sends() { M[new]=$(named new); [ -n "${M[new]}" ] && [ "$(inside "${M[new]}" -- grep -c ' probe ' /job.log 2>/dev/null)" -gt 0 ]; }; wait_for 120 new_sends
W=$(echo "$DEAD + 7.8 - $(date +%s.%N)" | bc); [ "${W:0:1}" = - ] || sleep "$W"; seen "new sends"; sleep 7     # the captions need that long
CAGED_OUT=$(says "${M[caged]}"); NEW_DEAD=$(heard "new" store.example); NEW_SENT=$(row new 3); ALIVE=$(pgrep -cx sentryd); BACK=$(date +%s.%N)
type_ 'sudo systemctl start sentryd'; prompt; new_heard() { [ "$(heard "new" store.example)" -gt 0 ]; }; sleep 3; wait_for 60 new_heard; seen "new is heard"; sleep 4.5; cut_
sleep 1; OPEN_GAPS=$(jq -s 'def p: map(.rows.open[2]); if length < 16 then "too few readings" else [range(0; length - 8; 4) as $i | p[$i + 4] - p[$i] | select(. == 0)] | length end' <(awk -v a="$DEAD" 'index($0, "\"t\": ") {split($2, x, ","); if (x[1] > a) print}' "$L/board.jsonl"))
fact b6_seconds "$(jq -r 'select(.shot == "b6" and .what == "cut") | .at' "$L/typed.jsonl")"
check "sentryd was dead until it was started" 0 "$ALIVE"
check "virtax let everything out of caged before the restart" everything "$CAGED_OUT"
check "caged: new connections to the known address of store.example answered while sentryd was dead" yes "$([ "$(answered_since caged "$DEAD" "$BACK")" -gt 5 ] && echo yes || echo no)"
check "probes of caged that arrived" 0 "$(row caged 2)"; check "probes of new that arrived" 0 "$(row new 2)"; check "seconds of the shot in which no probe of open arrived, at most 1" yes "$([ "$OPEN_GAPS" -le 1 ] 2>/dev/null && echo yes || echo "$OPEN_GAPS")"
check "new sent before sentryd was back" yes "$([ "${NEW_SENT/null/0}" -gt 0 ] && echo yes || echo no)"; check "new: store.example read by the server while sentryd was dead" 0 "$NEW_DEAD"
check "new: store.example read after the restart" yes "$([ "$(heard "new" store.example)" -gt 0 ] && echo yes || echo no)"
for n in caged new; do check "$n sent more than 300 packets" yes "$([ "$(row $n 3)" -gt 300 ] && echo yes || row $n 3)"; done
check "policy of new" store "$(sudo sentryctl --json status | jq -r --arg m "${M[new]}" '.vms[] | select(.machine_id == $m) | .policy')"; same new
fact caged_drops_before "$DROPS0"; fact caged_drops_after "$(drops "${M[caged]}")"; fact caged_sent "$(row caged 3)"; fact new_sent "$(row new 3)"; fact open_probes "$(row open 2)"
sudo rm /etc/systemd/system/sentryd.service.d/film.conf; sudo systemctl daemon-reload

say "shot 7: the name behind a drop"
if without 7; then echo "left out"
elif command -v sentry-peek >/dev/null; then
  for n in caged open new; do inside "${M[$n]}" -- pkill -f job.py; done
  ready_shell "caged_ip=$(addr "${M[caged]}")"; shot b7 probes "which process was it?"
  type_lines "vx machine exec --no-terminal \$caged -- \\" "  sh -c 'python3 /job.py denied >/dev/null 2>&1 & sleep 1; ps -o pid,comm'"; prompt; sleep 1
  type_lines 'sudo sentry-peek who $caged tcp $caged_ip:55555 198.51.100.2:7777 |' "  grep -o 'pid=.*' | sed 's/ ppid.*name/ name/'"; prompt; until_s 15.5; cut_
  check "the pid inside is the one ps shows" "$(awk '/nginx: worker/ && !/name=/ && !/vx/ {print $1}' "$L/b7-shell.txt")" "$(sed -n 's/^pid=[0-9]*\/\([0-9]*\).*/\1/p' "$L/b7-shell.txt")"
else check "sentry-peek is installed" yes no; fi

say "shot 8: what got out"
board mark "$L" end; ready_shell; $T send-keys -t f.1 "cd $H; clear" Enter; ln -sfn "$L" "$H/take"
shot b8 probes "what got out, counted at our server"; type_ 'python3 tally.py take'; prompt; until_s 14.5; cut_; python3 "$H/tally.py" --json "$L" > "$L/tally.json"; cat "$L/tally.json"; rm "$H/take"
fact board_errors "$(cat "$L/board-errors.txt" 2>/dev/null | wc -l)"     # readings it could not make
