# Sourced by the machine proofs (l1, u1 to u4): the outside network, captures, machines, sentry, checks.
# Set RUN to the name of the log directory first. For a throwaway node only (tests/README.md).
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); cd "$HERE/../.."; . ~/virtax-one/env
L=$PWD/logs/$RUN; rm -rf "$L"; mkdir -p "$L"; : > "$L/checks.txt"; : > "$L/machines"; PATH=$PATH:/usr/sbin
IMG=mirror.gcr.io/library/python:3.14-alpine
CALLER=198.51.100.3; SITE=198.51.100.4; OPEN=198.51.100.2   # SITE is what a policy grants as example.com, OPEN never
SILENT=198.51.100.9; GRANTED=198.51.100.8                    # nobody answers there (probe.py)
VPINS=/sys/fs/bpf/virtax-net; SPINS=/sys/fs/bpf/virtax-sentry; sudo test -d $SPINS-v2 && SPINS=$SPINS-v2   # only root can look into /sys/fs/bpf
NIC=$(ip route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'); NODE=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
say() { echo; echo "== $(date -u +%T) $*"; }
json() { vx --json "$@"; }
inside() { timeout "${T:-60}" vx machine exec --no-terminal "$@"; }
ctl() { sudo python3 "$HERE/ctl.py" "$@"; }
out() { sudo ip netns exec out "$@"; }
now() { date +%s%N; }

TOML=/etc/virtax-sentry/policies.toml; OLDTOML=
outside_up() {   # a network beyond the node, with servers; virtax takes it for the internet. And our policies, which name that network
  OLDTOML=$(sudo cat $TOML 2>/dev/null); sudo mkdir -p ${TOML%/*}; sudo cp "$HERE/policies.toml" $TOML; sudo systemctl restart sentryd; ready
  sudo ip netns add out
  sudo ip link add vxo index 4242 type veth peer name vxi address 02:00:00:00:00:02 netns out
  sudo ip addr add 198.51.100.1/24 dev vxo; sudo ip link set vxo up; sudo sysctl -qw net.ipv4.conf.vxo.forwarding=1 net.core.netdev_max_backlog=100000
  local a; for a in $OPEN $CALLER $SITE; do sudo ip -n out addr add $a/24 dev vxi; done
  sudo ip -n out link set vxi up; sudo ip -n out link set lo up; sudo ip -n out route add default via 198.51.100.1
  for a in $SILENT $GRANTED; do sudo ip neigh replace $a lladdr 02:00:00:00:00:02 dev vxo nud permanent; done
  sudo ip addr add 192.0.2.77/32 dev lo   # where the marks go
  # virtax hands published ports across only for what arrives on the card: the caller's packets are put on the card's
  # ingress, and answers to this network are taken off its egress before they reach the wire.
  sudo modprobe -a act_mirred cls_flower sch_ingress
  out ethtool -K vxi tx off >/dev/null
  sudo tc qdisc add dev vxo clsact
  sudo tc filter add dev vxo ingress protocol ip flower dst_ip "$NODE" action mirred ingress redirect dev "$NIC" || echo "RIG: no redirect to the card"
  cat > "$L/answers.c" <<'C'
#include <linux/bpf.h>
static long (*load)(const void *, __u32, void *, __u32) = (void *)BPF_FUNC_skb_load_bytes;
static long (*store)(void *, __u32, const void *, __u32, __u64) = (void *)BPF_FUNC_skb_store_bytes;
static long (*redirect)(__u32, __u64) = (void *)BPF_FUNC_redirect;
__attribute__((section("tcx/egress"), used)) int answers(struct __sk_buff *skb) {
  __u8 to[3], mac[6] = {2, 0, 0, 0, 0, 2};
  if (skb->protocol != __builtin_bswap16(0x0800) || load(skb, 30, to, 3) || to[0] != 198 || to[1] != 51 || to[2] != 100) return TCX_NEXT;
  store(skb, 0, mac, 6, 0);
  return redirect(4242, 0);
}
__attribute__((section("license"), used)) char terms[] = "GPL";
C
  local clang; clang=$(command -v clang || compgen -c clang- | grep -m1 -E '^clang-[0-9]+$')
  "$clang" -target bpf -O2 -I/usr/include/x86_64-linux-gnu -c "$L/answers.c" -o "$L/answers.o" &&
    sudo bpftool prog load "$L/answers.o" /sys/fs/bpf/rig_answers && sudo bpftool net attach tcx_egress pinned /sys/fs/bpf/rig_answers dev "$NIC" || echo "RIG: no redirect from the card"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=example.com -addext subjectAltName=DNS:example.com,DNS:denied.example.net \
    -keyout "$L/key.pem" -out "$L/cert.pem" 2>/dev/null
  sudo ip netns exec out python3 "$HERE/server.py" "$L/server.log" "$L/cert.pem" "$L/key.pem" > /dev/null 2> "$L/server.err" &
  local i; for i in $(seq 50); do grep -q ready "$L/server.log" 2>/dev/null && return; sleep 0.1; done; echo "RIG: no server"
}
CAPTURES=()
dump() { local n=$1; shift; sudo sh -c 'echo $$ > "$0"; exec "$@"' "$D/$n.pid" "$@" > "$D/$n.pcap" 2> "$D/$n.pcap.err"; }   # the pid is tcpdump's own: only that one is stopped
capture() {   # DIR ; captures every device of the node, the outside and virtax's ingress namespace until capture_end
  D=$L/$1; mkdir -p "$D"; ip -o link > "$D/links.txt"; stdbuf -oL ip -o monitor link >> "$D/links.txt" 2> /dev/null & CAPTURES=($!)
  local only='net 10.64.0.0/16 or net 198.51.100.0/24 or host 192.0.2.77 or ip6 or udp port 6081 or udp port 6082'
  ip -o link > "$D/before.txt"; dump host tcpdump -i any -y LINUX_SLL2 --nano -nn -s 200 -B 65536 -w - "${2:-$only}" > /dev/null 2>&1 &
  dump out ip netns exec out tcpdump -i vxi --nano -nn -s 200 -B 65536 -w - > /dev/null 2>&1 &
  ip netns | grep -q ^vx-ingress && { dump ingress ip netns exec vx-ingress tcpdump -i any -y LINUX_SLL2 --nano -nn -s 200 -B 65536 -w - > /dev/null 2>&1 & }
  sleep 0.3; local i f; for f in "$D"/*.pcap.err; do for i in $(seq 50); do grep -q listening "$f" && break; sleep 0.1; done; done
}
capture_end() {
  sleep 1.5; local i p; for p in $(cat "$D"/*.pid); do sudo kill -INT "$p"; done; kill "${CAPTURES[@]}" 2>/dev/null
  for p in $(cat "$D"/*.pid); do for i in $(seq 200); do [ -d "/proc/$p" ] || break; sleep 0.1; done; [ -d "/proc/$p" ] && echo "RIG: a capture does not end"; done; ip -o link >> "$D/links.txt"
}
mark() { echo "VXM $*" > /dev/udp/192.0.2.77/9; }
index_of() {   # IP ; from virtax's own map, so also while sentryd is dead
  sudo bpftool -j map dump pinned $VPINS/VIRTAX_TAPS | python3 -c '
import json, socket, sys
for e in json.load(sys.stdin):
    if socket.inet_ntoa(bytes(int(b, 16) for b in e["value"])) == sys.argv[1]: print(int.from_bytes(bytes(int(b, 16) for b in e["key"]), "little"))' "$1"
}
tap_of() { ip -o link show | awk -F': ' -v i="$(index_of "$1")" '$1 == i {sub(/@.*/, "", $2); print $2}'; }
guarded() { sudo bpftool -j net show dev "$1" | jq -r '[.. | .name? // empty] | any(. == "sentry_ingress")'; }   # TAP ; is sentry's first program on it?

network() { NET=$(json network create --name "$RUN" | jq -r .id); }
disk() { local d; d=$(json disk from-image $IMG --name "$1" | jq -r .id); timeout 300 vx disk wait "$d" >/dev/null 2>&1; echo "$d"; }
copy() { local d; d=$(json disk copy "$1" --name "$2" | jq -r .id); vx disk wait "$d" >/dev/null 2>&1; echo "$d"; }
made() {   # NAME EGRESS [flags of vx machine create] ; the net is called ${N:-eth0}
  local n=$1 e=$2 d; shift 2; d=$(disk "$n")
  json machine create "$d" --name "$n" --net "${N:-eth0}=$NET" --memory "${M:-512M}" --egress "${N:-eth0}=$e" --wait "$@" --command /bin/sleep -- infinity | jq -r .id | tee -a "$L/machines"
}
addr() { json machine get "$1" | jq -r '.shape.devices[] | select(.kind == "net") | .address'; }
gone() { vx machine stop "$1" --force --wait >/dev/null 2>&1; vx machine remove "$1" --disks all >/dev/null 2>&1; }
put() { local m=$1 f; shift; for f in "$@"; do vx machine fs write "$m" "/$(basename "$f")" < "$f" >/dev/null; done; }
opened() {   # MACHINE [NET] ; and virtax's map says so
  vx machine egress --all "$1" "${2:-eth0}" >/dev/null; local i ip; ip=$(addr "$1")
  for i in $(seq 50); do [ "$(verdict_of "$ip")" = "0x01 0x00" ] && return; sleep 0.1; done; stop "$1 is open"
}
egress_of() { json machine get "$1" | jq -c '.shape.devices[] | select(.kind == "net") | .egress'; }
verdict_of() { sudo bpftool -j map lookup pinned $VPINS/VIRTAX_EGRESS key ${1//./ } | jq -r '"\(.value[0]) \(.value[1])"'; }   # 0x01 all, 0x02 nothing, 0x03 rules; how many
armed() {   # MACHINE IP NET NAMES [port= tx= rate= action=] ; not armed is the end of the run: nothing after it would mean anything
  local a i; for i in $(seq 20); do a=$(ctl arm "$@"); [ "$(echo "$a" | jq -r .row.enforced)" = true ] && break; sleep 0.5; done     # sentryd may not have heard of it yet
  echo "$a" | jq -c '{status, protocol, error, state: .row.state, chain: .row.chain}'
  [ "$(echo "$a" | jq -r .row.enforced)" = true ] || stop "$1 is not armed: $a"
}
ready() { local i; for i in $(seq 100); do ctl node >/dev/null 2>&1 && return; sleep 0.05; done; echo "sentryd is not back"; return 1; }
virtax_drops() {   # {reason index: packets}
  sudo bpftool -j map dump name VIRTAX_DROPS | python3 -c '
import json, sys
def each(x):
    if isinstance(x, list): return [y for i in x for y in each(i)]
    if "values" in x: return [(int(x["key"][0], 16), sum(int.from_bytes(bytes(int(b, 16) for b in c["value"]), "little") for c in x["values"]))]
    return each(x.get("elements", []))
n = {}
for k, v in each(json.load(sys.stdin)): n[k] = n.get(k, 0) + v
print(json.dumps({str(k): v for k, v in n.items() if v}))'
}
check() {   # WHAT WANT GOT
  local r=PASS; [ "$2" = "$3" ] || r=FAIL; echo "$r $1: want $2, got $3" | tee -a "$L/checks.txt"
}
stop() { check "RIG: $*" yes no; finish; exit 3; }   # 3: the rig itself is broken, no other script can work here either
arrives() {   # MACHINE IP [PEER] ; before any policy: does every kind of probe get out? If not, a 0 later would mean nothing
  local n=20 c="udp syn dns icmp unasked${3:+ peer}" said; capture arrives; said=$(T=20 inside "$1" -- env PEER="${3:-}" python3 /probe.py 9 burst $n $c 2>&1)
  capture_end; echo "$said"; python3 "$HERE/ledger.py" strays "$D" peer
  local bad; bad=$(jq -c --arg c "$c" --argjson n $n '.passed_of as $p | [$c | split(" ")[] | select($p[.] != $n)]' "$D/strays.json"); check "RIG: kinds of probes that do not arrive without a policy" "[]" "$bad"
  [ "$bad" = "[]" ] || stop "every kind of probe arrives without a policy"
}
least() { if [ "${3:-0}" -ge "$2" ] 2>/dev/null; then check "$1, at least $2" yes yes; else check "$1, at least $2" yes "only ${3:-nothing}"; fi; }
finish() {   # takes away what this script made, so that another can run after it on the same node
  local m i k=(); for m in $(sort -u "$L/machines"); do gone "$m" & k+=($!); done
  for i in $(seq 240); do kill -0 "${k[@]}" 2>/dev/null || break; sleep 0.25; done     # the next script needs their memory and addresses; not longer than a minute
  if [ -n "$OLDTOML" ]; then echo "$OLDTOML" | sudo tee $TOML >/dev/null; else sudo rm -f $TOML; fi
  sudo pkill -f "$HERE/server.py"; sudo pkill -f 'u5-[r]esolver'; sudo bpftool net detach tcx_egress dev "$NIC" 2>/dev/null; sudo rm -f /sys/fs/bpf/rig_answers
  # First the link: a connection the server could not end keeps the namespace, and with it vxo, for minutes.
  sudo ip link del vxo; sudo ip netns del out; sudo ip addr del 192.0.2.77/32 dev lo
  sudo journalctl -u sentryd --no-pager -o short-precise | grep -v 'sentry audit event' > "$L/sentryd.log"
  sudo cp /var/lib/virtax/services/host/sentry-gw/log "$L/sentry-gw.log" 2>/dev/null; sudo chown -R "$USER" "$L"; rm -f "$L/key.pem"
  # raw captures are large and only needed until they are counted; the tables and counts stay
  [ -n "${KEEP_PCAP:-}" ] || find "$L" -name '*.pcap' -size +20M -delete
  say "checks"; cat "$L/checks.txt"; echo "$(grep -c ^PASS "$L/checks.txt") passed, $(grep -c ^FAIL "$L/checks.txt") failed"
  ! grep -q ^FAIL "$L/checks.txt"
}
say "build $(cat bin/SOURCE_COMMIT 2>/dev/null) kernel $(uname -r) script $RUN at $(git rev-parse HEAD 2>/dev/null)"
