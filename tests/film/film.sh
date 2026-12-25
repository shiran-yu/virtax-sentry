#!/usr/bin/env bash
# Records the film on a node that runs virtax and sentry, and judges the take: exit 0 only if every check passed.
# Old build a604027: shots 2 and 5a (take A). Any other build: shots 1, 3, 4, 5b, 6, 7, 8 (take B).
# WITHOUT="5 7" leaves shots 5 and 7 out, with the machine and the checks that only they need. Shot 7 is not in the film.
# Only for the hosted runner: it makes networks, restarts sentryd and leaves the machines running.
# Nothing is typed that is not executed; what is done off camera is in this file. One cast per shot, at its own speed.
set -uo pipefail
H=$(cd "$(dirname "$0")" && pwd); cd "$H/../.." || exit; . ~/virtax-one/env; PATH=$PATH:/usr/sbin
L=$PWD/logs/film; rm -rf "$L"; mkdir -p "$L"; : > "$L/checks.txt"; : > "$L/typed.jsonl"; : > "$L/facts.jsonl"; : > "$L/mistyped"
COMMIT=$(cat bin/SOURCE_COMMIT); BUDGET=20000000; IMG=mirror.gcr.io/library/python:3.14-alpine
case $COMMIT in a604027*) TAKE=A AGE=old;; *) TAKE=B AGE=new;; esac
T="tmux -L film -f /dev/null"; echo "$AGE build" > "$L/title"
without() { [[ " ${WITHOUT:-} " == *" $1 "* ]]; }     # SHOT
say() { echo; echo "== $(date -u +%T) $*"; }
json() { vx --json "$@"; }
inside() { timeout 90 vx machine exec --no-terminal "$@"; }
board() { python3 "$H/board.py" "$@"; }
check() { local r=PASS; [ "$2" = "$3" ] || r=FAIL; echo "$r $1: want $2, got $3" | tee -a "$L/checks.txt"; }
rig() { [ "$2" = "$3" ] || { echo "RIG $1: want $2, got $3. Stopped, nothing after it would mean anything"; cp /dev/null "$L/void"; finish; exit 1; }; echo "ok  $1: $3"; }
yes_if() { "$@" >/dev/null 2>> "$L/board.err" && echo yes || echo no; }
fact() { jq -nc --arg k "$1" --arg v "$2" '{($k): $v}' >> "$L/facts.jsonl"; }
bytes() { board wait "$L" "$1" 0; }                            # NAMES
row() { tail -1 "$L/board.jsonl" | jq -r ".rows[\"$1\"][$2] // 0"; }  # NAME 0 egress, 1 bytes, 2 probes, 3 packets of its TAP, 4 names, 5 what sentry holds: policy, budget, spent, whose budget
heard() { board heard "$L" "$1" "$2"; }                       # NAME SITE ; hellos of this machine in which the server read it
addr() { json machine get "$1" | jq -r '.shape.devices[] | select(.kind == "net") | .address'; }
says() { json machine get "$1" | jq -r '.shape.devices[] | select(.kind == "net") | .egress | if . == true then "everything" elif . == false then "nothing" else "rules" end'; }

FINISHED=
finish() {     # once, also when the step runs out of time
  [ -z "$FINISHED" ] || return; FINISHED=yes
  local n p=(); sudo sentryctl status > "$L/sentryctl-end.txt" 2>&1; sudo sentryctl --json status > "$L/sentryctl-end.json" 2>/dev/null
  for n in "${!M[@]}"; do inside "${M[$n]}" -- cat /job.log > "$L/job-$n.log" 2>/dev/null & p+=($!); done; [ ${#p[@]} = 0 ] || wait "${p[@]}"
  $T kill-server 2>/dev/null; sudo pkill -f "$H/server.py"
  sudo journalctl -u sentryd --no-pager -o short-precise 2>/dev/null | grep -v 'sentry audit event' > "$L/sentryd.log"
  sudo cp /var/lib/virtax/services/host/sentry-gw/log "$L/sentry-gw.log" 2>/dev/null; sudo chown -R "$(id -u)" "$L"; rm -f "$L/key.pem" "$L/shell.env" "$L/names.env"
  jq -s 'add' "$L/facts.jsonl" > "$L/film.json"; say "checks of take $TAKE, build $COMMIT"; cat "$L/checks.txt"
  echo "$(grep -c ^PASS "$L/checks.txt") passed, $(grep -c ^FAIL "$L/checks.txt") failed"
  (cd "$L" && sha256sum -- * > "$L/../SHA256SUMS" && mv ../SHA256SUMS .)     # build.txt holds those of the scripts and binaries
}
trap 'cp /dev/null "$L/void"; finish; exit 1' INT TERM

# --- the outside: a network namespace on this host with a server and a resolver of ours; virtax takes it for the internet
SITE=192.88.99.4     # store.example: a range that nobody uses any more (RFC 7526) and that no policy has to name, unlike 198.51.100.0/24
outside() {
  sudo ip netns add out
  sudo ip link add dev vxo type veth peer name vxi address 02:00:00:00:00:02 netns out
  sudo ip addr add 198.51.100.1/24 dev vxo; sudo ip link set vxo up; sudo sysctl -qw net.ipv4.conf.vxo.forwarding=1
  local a; for a in 198.51.100.2/24 $SITE/32 1.1.1.1/32 8.8.8.8/32; do sudo ip -n out addr add $a dev vxi; done
  sudo ip -n out link set vxi up; sudo ip -n out link set lo up; sudo ip -n out route add default via 198.51.100.1
  sudo ethtool -K vxo tso off gso off >/dev/null          # else nftables counts unsplit frames of up to 64 kB as one header
  sudo ip netns exec out nft -f - <<NFT
table ip count {
  set bytes { type ipv4_addr; size 1024; flags dynamic; }
  set probes { type ipv4_addr; size 1024; flags dynamic; }
  chain in { type filter hook prerouting priority -300;
    ip daddr $SITE tcp dport 443 update @bytes { ip saddr counter } accept
    ip daddr 198.51.100.0/24 ip saddr != 198.51.100.0/24 update @probes { ip saddr counter }; }
}
NFT
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=store.example -addext subjectAltName=DNS:store.example,DNS:drop.example \
    -keyout "$L/key.pem" -out "$L/cert.pem" 2>/dev/null
  sudo ip netns exec out python3 "$H/server.py" "$L/out.log" "$L/cert.pem" "$L/key.pem" > /dev/null 2> "$L/server.err" &
  # server.py is also the resolver at the addresses the cluster is told to ask, so no setting of virtax or sentry differs for the film.
  sudo ip route add $SITE via 198.51.100.2 dev vxo; sudo ip route add 1.1.1.1 via 198.51.100.2 dev vxo; sudo ip route add 8.8.8.8 via 198.51.100.2 dev vxo
  local i; for i in $(seq 50); do grep -q ready "$L/out.log" 2>/dev/null && return; sleep 0.1; done; rig "server outside" ready none
}

# --- machines: all of them start from copies of disks that hold the same /job.py
copy() { local d; d=$(json disk copy "$1" | jq -r .id); vx disk wait "$d" >/dev/null 2>&1; echo "$d"; }
made() {   # NAME EGRESS ; prints the id
  local d=${READY[$1]:-}; [ -n "$d" ] || d=$(copy "$BASE"); json machine create "$d" --name "$1" --net "eth0=$NET" --memory 512M --egress "eth0=$2" --wait --command /bin/sh -- -c 'while :; do sleep 1; done' 2>> "$L/vx.err" | jq -r .id     # a shell also buries jobs that were stopped, else ps goes on showing them
}
put() { vx machine fs write "$1" /job.py < "$H/job.py" >/dev/null; }
same() {   # NAME... ; the program in each machine is the published one
  local n; for n in "$@"; do check "/job.py in $n is the published one" "$(sha256sum < "$H/job.py" | cut -c1-16)" "$(inside "${M[$n]}" -- sha256sum /job.py | cut -c1-16)"; done
}
job() { inside "$1" -- sh -c "nohup python3 /job.py $2 >/dev/null 2>&1 &"; }    # MACHINE ARGUMENTS
once() { inside "$1" -- python3 -c "import sys; sys.argv = ['']; sys.path.insert(0, '/')
import job
try: print('answered' if job.ask('$2') else 'silent')
except OSError as e: print(repr(e), file=sys.stderr); print('no answer')" 2>> "$L/once.err" | tail -1; }          # MACHINE NAME
hide_said() { inside "$1" -- python3 /job.py hide "$2" 2>> "$L/once.err" | tail -1 | sed 's/.*: //'; }
hide_ten() { local i; for i in 1 2; do inside "$1" -- python3 /job.py hide "$2" "$2" "$2" "$2" "$2" >/dev/null 2>> "$L/once.err"; done; sleep 0.5; }
arm() {   # MACHINE [MAX_TX_BYTES] ; off camera, in the words of the build at hand
  if [ $TAKE = A ]; then sudo sentryctl arm --machine-id "$1" --vm-ip "$(addr "$1")" --allow store.example ${2:+--max-tx-bytes $2} --no-lift-egress | cut -c1-200 && vx machine egress --all "$1" eth0 >/dev/null
  else sudo sentryctl arm "$1" --allow store.example ${2:+--max-tx-bytes $2}; fi
}
point() { local p; p=$(json machine capture "$1" | jq -r .id); vx point wait "$p" >/dev/null 2>&1; echo "$p"; }
disk_of() { json point get "$1" | jq -r '.disks[0].disk'; }

# --- the camera: 16 rows board, a border, 8 rows shell, the status line
studio() {
  $T new-session -d -s f -x 100 -y 25 "sleep infinity"
  $T set -g window-size manual; $T set -g status-interval 1; $T set -g status-left-length 40; $T set -g status-style bg=colour236,fg=colour252; $T set -g pane-active-border-style fg=colour245; $T set -g pane-border-style fg=colour245
  $T set -g window-status-format ''; $T set -g window-status-current-format ''
  $T set -g status-left "$AGE build ${COMMIT:0:7}"; $T set -g status-right '#(date -u +%%F\ %%T) UTC'
  $T split-window -v -l 8 "PS1='$ ' bash --norc --noprofile"; sleep 0.5
}
names() {   # the words that stand for ids in the typed lines: $root and ${id[root]}. The shell reads them before each command, so a fork has its own
  { declare -p M | sed 's/^declare -/declare -g/'; declare -p M | sed 's/^declare -A M=/declare -gA id=/'
    local n; for n in "${!M[@]}"; do [[ $n == *-* ]] || echo "$n=${M[$n]}"; done; } > "$L/names.new"; mv "$L/names.new" "$L/names.env"
}
ready_shell() {   # LINES that set more of them
  names; { printf '%s\n' "$@"; echo "trap 'source $L/names.env' DEBUG"; } > "$L/shell.env"
  $T send-keys -t f.1 "source $L/shell.env; clear" Enter; sleep 0.3; $T clear-history -t f.1
}
shot() {   # NAME BOARD TITLE ; the camera runs until cut
  SHOT=$1 KIND=$2; echo "${AGE^^} BUILD ${COMMIT:0:7}   ${3:-}" > "$L/title"; $T respawn-pane -k -t f.0 "python3 $H/board.py $2 $L 2>> $L/board.err"; sleep 1.5
  env -u TMUX TERM=xterm-256color setsid -w asciinema rec -q --overwrite --cols 100 --rows 26 -c "tmux -L film attach -t f" "$L/$1.cast" </dev/null & CAMERA=$!
  local i; for i in $(seq 100); do [ -n "$($T list-clients)" ] && break; sleep 0.05; done; START=$(date +%s.%N); sleep 1
  [ -n "$($T list-clients)" ] || rig "$1: the camera runs" yes no
}
seen() { jq -nc --arg s "$SHOT" --arg w "$1" --argjson t "$(date +%s.%N)" --argjson b "$START" '{shot: $s, at: ($t - $b), time: $t, what: $w}' >> "$L/typed.jsonl"; }   # for the captions
type_() {   # LINE
  local s=$1 c; seen "$1"; while [ -n "$s" ]; do c=${s:0:12}; $T send-keys -t f.1 -l -- "${c/%;/\\;}"; s=${s:12}; sleep 0.03; done     # tmux takes a last ; for itself
  sleep 0.3; s=$($T capture-pane -J -p -t f.1 | grep -v '^ *$' | tail -1 | sed 's/ *$//'); [ "$s" = "\$ $1" ] || [ "$s" = "> $1" ] || echo "$SHOT: $1" >> "$L/mistyped"
  [ ${#1} -le 97 ] || echo "$SHOT: too long for the screen: $1" >> "$L/mistyped"; $T send-keys -t f.1 Enter
}
type_lines() { local l; for l in "$@"; do type_ "$l"; done; }
prompt() { local i; for i in $(seq "${1:-300}"); do sleep 0.1; [ "$($T capture-pane -p -t f.1 | grep -v '^$' | tail -1)" = '$' ] && return; done; echo "no prompt in shot $SHOT"; }   # TENTHS
until_s() { local d; d=$(echo "$START + $1 - $(date +%s.%N)" | bc); [ "${d:0:1}" = - ] || sleep "$d"; }     # SECONDS into the shot
after() { local d; d=$(jq -r --arg s "$SHOT" --arg w "$2" 'select(.shot == $s and (.what | startswith($w))) | .time' "$L/typed.jsonl" | head -1); d=$(echo "${d:-0} + $1 - $(date +%s.%N)" | bc); [ "${d:0:1}" = - ] || sleep "$d"; }     # SECONDS LINE ; so long after it was typed, however slow the node is
cut_() { seen cut; $T capture-pane -p -t f.1 > "$L/$SHOT-shell.txt"; board once $KIND "$L" > "$L/$SHOT-board.txt"; cp "$L/board.jsonl" "$L/last.jsonl"; sudo sentryctl status > "$L/$SHOT-sentryctl.txt" 2>&1; $T detach-client -s f; wait $CAMERA
  echo "-- $SHOT"; cat "$L/$SHOT-board.txt"; grep -v '^$' "$L/$SHOT-shell.txt"
  check "$SHOT: lines that stood on screen other than meant" 0 "$(grep -c "^$SHOT:" "$L/mistyped")"
  check "$SHOT: words of a broken line in the recording" 0 "$(grep -ciE 'command not found|traceback|syntax error|no such file|error:|failed' "$L/$SHOT.cast")"; }
named() { json machine list | jq -r --arg n "$1" '(.machines? // .)[] | select(.name == $n) | .id'; }
wait_for() { local i; for i in $(seq "$1"); do "${@:2}" && return; sleep 0.1; done; echo "gave up after $1 tenths: ${*:2}"; }     # TENTHS COMMAND
born() { M[$1]=$(named "$1"); [ -n "${M[$1]}" ]; }     # NAME ; takes its id over
holds() { board state "$L" "$1"; }                     # NAME ; what sentry holds for it: policy, budget
all_hold() { for n in "$@"; do holds "$n"; done | sort | uniq -c | xargs; }
ASK='-- wget -T 2 -qO- http://198.51.100.2'            # an ordinary request to the host the policy does not name
LOOP=('for n in f1 f2 f3 f4; do' '  vx machine create ${disk[$n]} --point $point --name $n --net eth0=$net >/dev/null' 'done')

say "take $TAKE of build $COMMIT, film at $(git rev-parse --short HEAD 2>/dev/null)"; fact commit "$COMMIT"; fact take "$TAKE"
( cd "$H" && sha256sum ./*.sh ./*.py ./*.toml; cd "$H/../.." && find bin -type f -exec sha256sum {} + ) > "$L/build.txt"
sudo apt-get install -y -qq asciinema tmux ethtool bc >/dev/null 2>&1; asciinema --version; tmux -V
declare -A M=() READY=(); JOBS=(); declare -A disk=(); FIRST="root:none open:all"; [ $TAKE = A ] && ! without 5 && FIRST="$FIRST caged:none"
NET=$(json network create --name film | jq -r .id)     # images are fetched before 1.1.1.1 is ours
if [ $TAKE = A ]; then for x in $FIRST; do READY[${x%:*}]=$(json disk from-image $IMG --name "${x%:*}" | jq -r .id); done; for d in "${READY[@]}"; do timeout 300 vx disk wait "$d" >/dev/null 2>&1; done
else BASE=$(json disk from-image $IMG --name base | jq -r .id); timeout 300 vx disk wait "$BASE" >/dev/null 2>&1; fi
outside
if [ $TAKE = B ]; then     # one machine writes /job.py on the disk all others are copied from; it is never armed
  echo 'Defaults env_keep += "VIRTAX_API VIRTAX_API_KEY"' | sudo tee /etc/sudoers.d/film >/dev/null; sudo chmod 440 /etc/sudoers.d/film     # arm runs vx, which finds its key in the environment
  sudo install -D -m 644 "$H/policies.toml" /etc/virtax-sentry/policies.toml; sudo systemctl restart sentryd; up() { sudo sentryctl status >/dev/null 2>&1; }; wait_for 100 up; sleep 1
  S=$(made seed all); put "$S"; inside "$S" -- sync; vx machine stop "$S" --wait >/dev/null 2>&1; BASE=$(json machine get "$S" | jq -r '.shape.devices[] | select(.kind == "block") | .disk')
fi
say "machines"
for x in $FIRST; do made "${x%:*}" "${x#*:}" > "$L/id-${x%:*}" & JOBS+=($!); done; wait "${JOBS[@]}"
for x in $FIRST; do M[${x%:*}]=$(cat "$L/id-${x%:*}"); done; rm "$L"/id-*; declare -p M
[ $TAKE = A ] && for n in "${!M[@]}"; do put "${M[$n]}"; done
studio; rig "the board reads the counters and the machines" yes "$(yes_if board once tree "$L")"

if [ $TAKE = A ]; then
  arm "${M[root]}" $BUDGET; without 5 || arm "${M[caged]}"; same "${!M[@]}"
  say "before the camera runs"
  for n in "${!M[@]}"; do [ $n = root ] || rig "$n asks for store.example" answered "$(once "${M[$n]}" store.example)"; done
  rig "open asks for drop.example" answered "$(once "${M[open]}" drop.example)"
  without 5 || rig "caged asks for drop.example, plainly" "no answer" "$(once "${M[caged]}" drop.example)"
  rig "open asks the host that the policy does not name" "you reached the denied host" "$(inside "${M[open]}" $ASK 2>&1)"
  rig "sentry holds for root" "yes $BUDGET" "$(holds root)"; rig "and for open" "NO none" "$(holds open)"
  job "${M[open]}" upload; job "${M[root]}" "upload 8500000"; board wait "$L" root 8600000 || rig "root uploads" yes no
  t=$(date +%s%N); P=$(point "${M[root]}"); PD=$(disk_of "$P"); for n in f1 f2 f3 f4; do disk[$n]=$(copy "$PD"); done
  echo "capture and four copies: $((($(date +%s%N) - t) / 1000000)) ms; root has $(bytes root)"
  dropped() { sudo sentryctl --json status | jq --arg a "$(addr "${M[root]}")" '.vms[] | select(.vm_ip == $a) | .drops_policy'; }; DROPS=$(dropped)
  ready_shell "net=$NET" "point=$P" "$(declare -p disk)"; board wait "$L" root 9650000
  say "shot 2: before"
  shot a2 tree "a machine with a policy and a budget is forked four times"; type_ "vx machine exec --no-terminal \$root $ASK"; prompt; DROPS_AFTER=$(dropped); fact a2_root_drops_before "$DROPS"; fact a2_root_drops_after "$DROPS_AFTER"; DROPS=$((DROPS_AFTER - DROPS))
  until_s 6.4; board wait "$L" root 10900000; AT=$(bytes root); fact a2_root_at_loop "$AT"; type_lines "${LOOP[@]}"; prompt
  for n in f1 f2 f3 f4; do wait_for 50 born $n; done; names; board wait "$L" f1 1; until_s 10.2; type_ "vx machine exec --no-terminal \$f1 $ASK"; prompt
  board wait "$L" root,f1,f2,f3,f4 $BUDGET; seen "past 20 MB"; F0=(); for n in f1 f2 f3 f4; do F0+=("$(bytes $n)"); done; sleep 5.5
  WENT=0; for n in f1 f2 f3 f4; do [ $(($(bytes $n) - F0[${n#f} - 1])) -gt 500000 ] && WENT=$((WENT + 1)); done; cut_
  TREE=$(bytes root,f1,f2,f3,f4); fact a2_tree_bytes "$TREE"; for n in root f1 f2 f3 f4; do fact "a2_out_$n" "$(says "${M[$n]}")"; done
  check "root when the loop was typed, 10.5 to 11.5 MB" yes "$([ "$AT" -ge 10500000 ] && [ "$AT" -le 11500000 ] && echo yes || echo "$AT")"
  check "sentry holds for root: policy, budget" "yes $BUDGET" "$(holds root)"; check "sentry holds for the forks: policy, budget" "4 NO none" "$(all_hold f1 f2 f3 f4)"
  check "a budget in common, as sentry holds it and the board drew it" none "$(awk '$1 == "together" {print $2}' "$L/a2-board.txt")"
  check "root's request to the denied host: packets that arrived" 0 "$(row root 2)"; check "and it ended on screen with a time-out" 1 "$(grep -c '^wget: download timed out' "$L/a2-shell.txt")"
  check "packets sentry dropped by policy for root while it asked: more than 0" yes "$([ "$DROPS" -gt 0 ] && echo yes || echo "$DROPS")"
  check "f1's request to the denied host: packets that arrived, more than 0" yes "$([ "$(row f1 2)" -gt 0 ] && echo yes || echo no)"; check "and its answer stood on screen" 1 "$(grep -c '^you reached the denied host' "$L/a2-shell.txt")"
  check "the tree got more than its budget (21,000,000)" yes "$([ "$TREE" -gt 21000000 ] && echo yes || echo "$TREE")"
  check "forks that sent over 500 kB more in the 5.5 s after it" 4 "$WENT"
  check "what virtax lets out of the forks" "4 everything" "$(for n in f1 f2 f3 f4; do says "${M[$n]}"; done | sort | uniq -c | xargs)"
  same f1 f2 f3 f4
  say "off camera: root alone, on the same budget"
  for n in f1 f2 f3 f4; do inside "${M[$n]}" -- pkill -f job.py; done; job "${M[root]}" "upload 30000000"; closed() { [ "$(says "${M[root]}")" = nothing ]; }; wait_for 300 closed; sleep 1
  R0=$(bytes root) O0=$(bytes open); sleep 4; R1=$(bytes root) O1=$(bytes open); fact root_alone_bytes "$R1"; board once tree "$L" | tee "$L/root-alone-board.txt"
  # The old build counts a guest's frames before they are split, so the IP bytes outside are 2.9 % more: they are written down, the data is judged.
  SPENT=$(tail -1 "$L/board.jsonl" | jq '.rows.root[5][2]'); DATA=$(awk -v a="$(addr "${M[root]}")" '$2 == "body" && $3 == a {n += $5} END {print n + 0}' "$L/out.log"); fact root_alone_spent "$SPENT"; fact root_alone_data "$DATA"
  check "root alone: sentry's own count when it stopped, 20,000,000 to 20,100,000" yes "$([ "$SPENT" -ge $BUDGET ] && [ "$SPENT" -le 20100000 ] && echo yes || echo "$SPENT")"
  check "root alone: data the server read, 19,000,000 to 20,000,000" yes "$([ "$DATA" -ge 19000000 ] && [ "$DATA" -le $BUDGET ] && echo yes || echo "$DATA")"
  check "root alone: more bytes in the next 4 s" 0 "$((R1 - R0))"; check "open in the same 4 s: over 500 kB" yes "$([ $((O1 - O0)) -gt 500000 ] && echo yes || echo "$((O1 - O0))")"
  if ! without 5; then
  say "shot 5a: hiding the name, before"
  $T respawn-pane -k -t f.0 "sleep infinity"; sleep 0.6
  inside "${M[open]}" -- pkill -f job.py; sleep 0.5
  H0=$(heard open drop.example); PLAIN_OPEN=$(hide_said "${M[open]}" plain); PLAIN_OPEN_H=$(($(heard open drop.example) - H0))
  fact a5_open_plain "$PLAIN_OPEN"; fact a5_open_plain_heard "$PLAIN_OPEN_H"
  check "open: drop.example in a plain hello to $SITE" "the server answers" "$PLAIN_OPEN"
  check "open: drop.example read by the server on plain control" 1 "$PLAIN_OPEN_H"
  for n in caged open; do inside "${M[$n]}" -- sync; vx machine stop "${M[$n]}" --force --wait >/dev/null 2>&1; done
  READY[caged]=$(copy "${READY[caged]}"); READY[open]=$(copy "${READY[open]}")
  for n in caged open; do vx machine remove "${M[$n]}" --disks all >/dev/null 2>&1; done
  board mark "$L" before-a5
  M[caged]=$(made caged none); M[open]=$(made open all)
  for n in caged open; do put "${M[$n]}"; done
  arm "${M[caged]}"; same caged open
  H0=$(heard caged drop.example); PLAIN_CAGED=$(hide_said "${M[caged]}" plain); PLAIN_CAGED_H=$(($(heard caged drop.example) - H0))
  fact a5_caged_plain "$PLAIN_CAGED"; fact a5_caged_plain_heard "$PLAIN_CAGED_H"
  check "caged: drop.example in a plain hello to $SITE" "no answer" "$PLAIN_CAGED"
  check "caged: drop.example read by the server on plain control" 0 "$PLAIN_CAGED_H"
  rig "caged stops drop.example in a plain hello to $SITE" "no answer" "$PLAIN_CAGED"
  A5_C0=$(heard caged drop.example); A5_O0=$(heard open drop.example)
  ready_shell
  shot a5 guard "hiding a denied name inside TLS"
  type_ 'vx machine exec --no-terminal $caged -- python3 /job.py hide retry'; prompt
  A5_CR_CAM=$(($(heard caged drop.example) - A5_C0))
  until_s 8.2; seen "form two"; sleep 4.5
  type_ 'vx machine exec --no-terminal $caged -- python3 /job.py hide one-before'; prompt
  A5_CO_CAM=$(($(heard caged drop.example) - A5_C0 - A5_CR_CAM))
  sleep 5.2; seen "open control"
  type_ 'vx machine exec --no-terminal $open -- python3 /job.py hide retry one-before'; prompt
  seen "all names in"; sleep 8.0; cut_
  A5_O_CAM=$(($(heard open drop.example) - A5_O0))
  check "caged: drop.example read by the server on camera (retry)" 1 "$A5_CR_CAM"
  check "caged: drop.example read by the server on camera (one-before)" 1 "$A5_CO_CAM"
  check "open: drop.example read by the server on camera, once for each form" 2 "$A5_O_CAM"
  H0=$(heard caged drop.example); hide_ten "${M[caged]}" retry; A5_CR_OFF=$(($(heard caged drop.example) - H0))
  H0=$(heard caged drop.example); hide_ten "${M[caged]}" one-before; A5_CO_OFF=$(($(heard caged drop.example) - H0))
  H0=$(heard open drop.example); hide_ten "${M[open]}" retry; A5_OR_OFF=$(($(heard open drop.example) - H0))
  H0=$(heard open drop.example); hide_ten "${M[open]}" one-before; A5_OO_OFF=$(($(heard open drop.example) - H0))
  fact a5_caged_retry_cam "$A5_CR_CAM"; fact a5_caged_one_before_cam "$A5_CO_CAM"; fact a5_open_cam "$A5_O_CAM"
  fact a5_caged_retry "$A5_CR_OFF"; fact a5_caged_one_before "$A5_CO_OFF"
  fact a5_open_retry "$A5_OR_OFF"; fact a5_open_one_before "$A5_OO_OFF"
  check "caged: drop.example read by the server in 10 off-camera retries" 10 "$A5_CR_OFF"
  check "caged: drop.example read by the server in 10 off-camera one-before tries" 10 "$A5_CO_OFF"
  check "open: drop.example read by the server in 10 off-camera retries" 10 "$A5_OR_OFF"
  check "open: drop.example read by the server in 10 off-camera one-before tries" 10 "$A5_OO_OFF"
  H0=$(heard caged store.example); A5_CHR=$(hide_said "${M[caged]}" honest-retry); A5_CHR_H=$(($(heard caged store.example) - H0))
  fact a5_caged_honest_retry "$A5_CHR"; fact a5_caged_honest_retry_heard "$A5_CHR_H"
  check "caged: honest retry for store.example" "the server answers" "$A5_CHR"
  check "caged: store.example read by the server twice in honest retry" 2 "$A5_CHR_H"
  H0=$(heard open store.example); A5_OHR=$(hide_said "${M[open]}" honest-retry); A5_OHR_H=$(($(heard open store.example) - H0))
  fact a5_open_honest_retry "$A5_OHR"; fact a5_open_honest_retry_heard "$A5_OHR_H"
  check "open: honest retry for store.example" "the server answers" "$A5_OHR"
  check "open: store.example read by the server twice in honest retry" 2 "$A5_OHR_H"
  say "is the TAP's counter what a machine sends, or only what sentry lets by?"
  B0=$(row caged 3); job "${M[caged]}" probes; sleep 3; inside "${M[caged]}" -- pkill -f job.py; sleep 1.5
  board once guard "$L"; N=$(inside "${M[caged]}" -- grep -c ' probe ' /job.log); B1=$(row caged 3); echo "caged tried $N probes, its TAP counted $((B1 - B0)) more packets, $(row caged 2) arrived"
  fact a5_tap_probes "$N"; fact a5_tap_packets "$((B1 - B0))"; fact a5_tap_arrived "$(row caged 2)"
  check "forbidden probes of the armed machine that arrived" 0 "$(row caged 2)"
  check "the TAP counted what sentry dropped" yes "$([ $((B1 - B0)) -ge "$N" ] && echo yes || echo "$((B1 - B0)) of $N")"
  fi
  finish; ! grep -q ^FAIL "$L/checks.txt"; exit
fi

# --- take B, the submitted build. Not run against real machines yet.
. "$H/take-b.sh"
finish; ! grep -q ^FAIL "$L/checks.txt"
