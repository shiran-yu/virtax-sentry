#!/usr/bin/env bash
# The hotfixes with running guests: ordinary traffic, attribution, inbound, sentryd restarts, automatic egress_none.
# Run it with the old and the new build; it prints what it sees and judges only its own rig.
# `free` has no policy (control), `held` is armed, `capped` is armed with a small TX quota and action egress_none.
set -uo pipefail
cd "$(dirname "$0")/.."; . ~/virtax-one/env; mkdir -p logs/hotfix; L=$PWD/logs/hotfix
SINK=198.51.100.2; CALLER=198.51.100.3
SPINS=/sys/fs/bpf/virtax-sentry; VPINS=/sys/fs/bpf/virtax-net
NIC=$(ip route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'); NODE=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
say() { echo; echo "== $(date -u +%T) $*"; }
mark() { echo "$(date +%s.%N) $*" >> "$L/$MARKS"; }
inside() { vx machine exec --no-terminal "$@"; }
json() { vx --json "$@"; }

say "build"; cat bin/SOURCE_COMMIT

say "rig: a network outside the node, its server and its caller"
sudo ip netns add out
sudo ip link add vxo index 4242 type veth peer name vxi address 02:00:00:00:00:02 netns out
sudo ip addr add 198.51.100.1/24 dev vxo; sudo ip link set vxo up; sudo sysctl -qw net.ipv4.conf.vxo.forwarding=1
sudo ip -n out addr add $SINK/24 dev vxi; sudo ip -n out addr add $CALLER/24 dev vxi
sudo ip -n out link set vxi up; sudo ip -n out link set lo up; sudo ip -n out route add default via 198.51.100.1
# virtax hands published ports across only for what arrives on the card, so the caller's packets are put on the card's ingress,
# and answers to this network are taken off the card's egress before they reach the wire.
sudo modprobe -a act_mirred cls_flower sch_ingress
sudo ip netns exec out ethtool -K vxi tx off >/dev/null   # what comes over a wire carries whole checksums
sudo tc qdisc add dev vxo clsact
sudo tc filter add dev vxo ingress protocol ip flower dst_ip "$NODE" action mirred ingress redirect dev "$NIC" || echo "RIG: no redirect to the card"
# At tcx, not as a tc filter: the runner's own filter at pref 1 of the card's egress ends the tc filters.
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
CLANG=$(command -v clang || compgen -c clang- | grep -m1 -E '^clang-[0-9]+$')
"$CLANG" -target bpf -O2 -I/usr/include/x86_64-linux-gnu -c "$L/answers.c" -o "$L/answers.o" &&
  sudo bpftool prog load "$L/answers.o" /sys/fs/bpf/rig_answers && sudo bpftool net attach tcx_egress pinned /sys/fs/bpf/rig_answers dev "$NIC" || echo "RIG: no redirect from the card"
sudo bpftool net show dev "$NIC" | grep -E 'tcx|clsact'

cat > "$L/sink.py" <<'PY'
"""Server outside the node: one line per datagram, connection and finished upload, with the sender's address."""
import selectors, socket, sys, time
HOST = "198.51.100.2"
log = open(sys.argv[1], "w", buffering=1)
sel = selectors.DefaultSelector()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
udp.bind((HOST, 9999)); udp.setblocking(False); sel.register(udp, 1, "udp")
for port in (9998, 9000):
    s = socket.create_server((HOST, port), backlog=1024); s.setblocking(False); sel.register(s, 1, port)
got = {}
while True:
    for key, _ in sel.select():
        s, what = key.fileobj, key.data
        try:
            if what == "udp":
                data, peer = s.recvfrom(2048)
                log.write(f"{time.time():.6f} udp {peer[0]} {data.decode()}\n")
            elif what in (9998, 9000):
                c, peer = s.accept()
                if what == 9998:
                    log.write(f"{time.time():.6f} tcp {peer[0]} {peer[1]}\n"); c.close()
                else:
                    c.setblocking(False); got[c] = [peer, 0, time.time()]; sel.register(c, 1, "upload")
            else:
                data = s.recv(1 << 16); got[s][1] += len(data)
                if time.time() - got[s][2] > 0.2 or not data:
                    log.write(f"{time.time():.6f} upload {got[s][0][0]} {got[s][1]}\n"); got[s][2] = time.time()
                if not data:
                    sel.unregister(s); s.close(); del got[s]
        except OSError as e:
            log.write(f"{time.time():.6f} error {what} {e}\n")
            if what == "upload":
                sel.unregister(s); s.close(); got.pop(s, None)
PY
cat > "$L/prober.py" <<'PY'
"""Runs inside a machine: numbered datagrams and TCP connects to the outside server, without pause."""
import os, socket, sys, time
DST, secs = "198.51.100.2", float(sys.argv[1])
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ring, n, t, errors, end = [], 0, 0, 0, time.monotonic() + secs
while time.monotonic() < end and not os.path.exists("/stop"):
    try:
        u.sendto(b"%d" % n, (DST, 9999))
    except OSError:
        errors += 1
    n += 1
    if n % 8 == 0:
        s = socket.socket(); s.setblocking(False)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", 20000 + t)); s.connect_ex((DST, 9998)); t += 1; ring.append(s)
        if len(ring) > 30: ring.pop(0).close()   # closed before the first SYN is sent again
    time.sleep(0.0025)
print(f"sent udp={n} tcp={t} send_errors={errors}", flush=True)
PY
cat > "$L/upload.py" <<'PY'
"""Runs inside a machine: plain TCP upload of N bytes to the outside server."""
import socket, sys
want, sent = int(sys.argv[1]), 0
try:
    s = socket.create_connection(("198.51.100.2", 9000), timeout=5)
    while sent < want:
        sent += s.send(b"x" * min(65536, want - sent))
    s.shutdown(socket.SHUT_WR); print("upload done", sent, "end of stream:", s.recv(1) == b"")
except OSError as e:
    print("upload stopped after", sent, "bytes given to the guest kernel:", type(e).__name__, e)
PY
cat > "$L/drops.py" <<'PY'
"""Packets virtax's own programs dropped for one reason, over all CPUs, from bpftool's JSON."""
import json, sys
def total(x):
    if isinstance(x, list): return sum(map(total, x))
    if not isinstance(x, dict): return 0
    if "values" in x and int(x["key"][0], 16) == int(sys.argv[1]):
        return sum(int.from_bytes(bytes(int(b, 16) for b in c["value"]), "little") for c in x["values"])
    return total(x.get("elements", []))
print(total(json.load(sys.stdin)))
PY
cat > "$L/count.py" <<'PY'
"""Arrivals at the sink per window: count.py MARKS NAME=IP..."""
import sys
d = sys.argv[1].rsplit("/", 1)[0]
marks = [l.split(None, 1) for l in open(sys.argv[1])]
who = dict(a.split("=") for a in sys.argv[2:])
seen = [l.split() for l in open(d + "/sink.log")]
syn = [l.split() for l in open(d + "/sink-tcpdump.txt") if "Flags [S]" in l]
syn = [(float(l[0]), l[2].rsplit(".", 1)[0], l[2].rsplit(".", 1)[1], l[4].rstrip(":").rsplit(".", 1)[1]) for l in syn]
print(f"{'window':<44}{'secs':>6}" + "".join(f"{n + ' udp':>12}{n + ' tcp':>12}{n + ' SYN':>12}" for n in who))
for (a, label), (b, _) in zip(marks, marks[1:]):
    a, b = float(a), float(b)
    row = f"{label.strip():<44}{b - a:6.1f}"
    for ip in who.values():
        for kind in ("udp", "tcp"):
            row += f"{sum(1 for x in seen if x[1] == kind and x[2] == ip and a <= float(x[0]) < b):12}"
        row += f"{len({x[2] for x in syn if x[1] == ip and x[3] == '9998' and a <= x[0] < b}):12}"
    print(row)
PY
sudo ip netns exec out python3 -I "$L/sink.py" "$L/sink.log" & sleep 1
sudo ip netns exec out tcpdump -i vxi -tt -nn -l "dst host $SINK and (udp port 9999 or tcp[tcpflags] & tcp-syn != 0)" > "$L/sink-tcpdump.txt" 2>/dev/null &

say "machines"
NET=$(json network create --name hotfix | jq -r .id)
made() {
  local d; d=$(json disk from-image mirror.gcr.io/library/python:3.14-alpine --name "$1" | jq -r .id); vx disk wait "$d" >/dev/null
  json machine create "$d" --name "$1" --net "eth0=$NET" --memory 512M --service sentry-guest --egress "eth0=$2" --wait --command /bin/sleep -- infinity | jq -r .id
}
addr() { json machine get "$1" | jq -r '.shape.devices[] | select(.kind == "net") | .address'; }
FREE=$(made free all); HELD=$(made held none); CAPPED=$(made capped none)
A=$(addr "$FREE"); B=$(addr "$HELD"); C=$(addr "$CAPPED")
echo "free=$FREE $A   held=$HELD $B   capped=$CAPPED $C"
[ -n "$A" ] && [ -n "$B" ] && [ -n "$C" ] || { echo "RIG: a machine is missing"; exit 1; }
sudo sentryctl arm --machine-id "$HELD" --vm-ip "$B" --allow example.com --no-lift-egress && vx machine egress --all "$HELD" eth0
for m in "$FREE" "$HELD" "$CAPPED"; do for f in prober upload; do vx machine fs write "$m" /$f.py < "$L/$f.py" >/dev/null; done; done
row() { sudo sentryctl --json status | jq -c --arg ip "$1" '.vms[] | select(.vm_ip == $ip) | {ifindex, vm_ip, policy_id, flags, drops_policy, drops_quota, tx_bytes, ingress_chain}'; }

say "a) ordinary traffic"
for m in "free:$FREE" "held:$HELD"; do
  echo "-- ${m%%:*}"; vx machine fs write "${m#*:}" /probe.py < ci/guest-probe.py >/dev/null
  timeout 70 vx machine exec --no-terminal "${m#*:}" -- python3 /probe.py 2>&1 | tee "$L/ordinary-${m%%:*}.txt"
done

say "e) attribution: held keeps a refused connect open from port 55555, by python3"
S=/tmp/virtax-sentry-attrib.sock
cat > "$L/ask.py" <<'PY'
import json, os, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(3)
try:
    s.connect("/tmp/virtax-sentry-attrib.sock")
    s.sendall(json.dumps(dict(vm_ip=sys.argv[1], src_port=55555, dst_ip="198.51.100.2", dst_port=7777, proto=6)).encode() + b"\n")
    print("uid", os.getuid(), "answer:", s.recv(4096).decode().strip())
except OSError as e:
    print("uid", os.getuid(), "error:", type(e).__name__, e)
PY
inside "$HELD" -- sh -c 'nohup python3 -c "import socket
s=socket.socket(); s.bind((\"\",55555)); s.settimeout(12)
s.connect((\"198.51.100.2\",7777))" >/dev/null 2>&1 &'; sleep 2
sudo stat -c '%A %U:%G %n' "$S"; ps -o user:20,pid,args -C sentryd,sentry-gw
systemctl show sentryd -p User -p CapabilityBoundingSet
CAPS=$(systemctl show sentryd -p CapabilityBoundingSet --value)
echo "-- asked with the capabilities of the shipped unit"; sudo systemd-run -q --pipe --wait -p "CapabilityBoundingSet=$CAPS" python3 -I - "$B" < "$L/ask.py"
echo "-- asked with those and CAP_DAC_OVERRIDE"; sudo systemd-run -q --pipe --wait -p "CapabilityBoundingSet=$CAPS CAP_DAC_OVERRIDE" python3 -I - "$B" < "$L/ask.py"
echo "-- sentryd's own events of that flow"
sudo sentryctl --json events --limit 200 | jq -c '.events[] | select(.dst_port == 7777) | {vm_ip, src_port, dst_port, reason, attribution_trust, guest_pid, guest_exe}' | tee "$L/attribution-events.txt"

say "d) from outside to published ports, then machine to machine"
for m in "$FREE" "$HELD"; do inside "$m" -- sh -c 'echo "hello from $(hostname)" > /srv/index.html; nohup python3 -m http.server 8080 -d /srv >/dev/null 2>&1 &'; done; sleep 2
sudo timeout 60 tcpdump -i any -nn -tt -c 400 "host $CALLER or port 6081" > "$L/inbound-host-tcpdump.txt" 2>/dev/null &
echo "outside -> the ingress node's own port 80: $(sudo ip netns exec out curl -sS -m 4 --interface $CALLER -o /dev/null -w '%{http_code}' "http://$NODE:80/" 2>&1) (404 is its answer)"
echo "free to itself: $(inside "$FREE" -- wget -T 4 -qO- http://127.0.0.1:8080/index.html 2>&1)"
for m in "free:$FREE" "held:$HELD"; do
  P=$(json port allocate ports tcp --to "${m#*:}:eth0:8080" --name "web-${m%%:*}" | jq -r '"\(.address):\(.port)"'); sleep 1
  for i in 1 2 3; do echo "outside -> ${m%%:*} $P try $i: $(sudo ip netns exec out curl -sS -m 4 --interface $CALLER "http://$P/index.html" 2>&1)"; done
done
for i in 1 2 3; do echo "capped -> free try $i (neither armed): $(inside "$CAPPED" -- wget -T 4 -qO- "http://$A:8080/index.html" 2>&1)"; done
for i in 1 2 3; do echo "free -> held try $i: $(inside "$FREE" -- wget -T 4 -qO- "http://$B:8080/index.html" 2>&1)"; done
for i in 1 2 3; do echo "held -> free try $i: $(inside "$HELD" -- wget -T 4 -qO- "http://$A:8080/index.html" 2>&1)"; done
sudo sentryctl events --limit 60 | grep -E "$CALLER|$A:" | tail -8

say "c) restarts of sentryd while held sends forbidden probes; free sends the same as control"
MARKS=marks-restart
ready() { for _ in $(seq 80); do sudo sentryctl status >/dev/null 2>&1 && return; sleep 0.1; done; echo "sentryd is not back"; }
rearm() { sudo sentryctl policy --id 1 --allow example.com --vm "$B" >/dev/null; }
mark "free only"; inside "$FREE" -- sh -c 'nohup python3 /prober.py 240 > /sent.txt 2>&1 &'; sleep 3
echo "held before: $(row "$B")"
inside "$HELD" -- sh -c 'nohup python3 /prober.py 240 > /sent.txt 2>&1 &'; mark "both, sentryd untouched"; sleep 4
once() { # KIND LABEL
  local before; before=$(systemctl show sentryd -p MainPID --value); sudo systemctl reset-failed sentryd 2>/dev/null; mark "$2 $1"
  case $1 in restart) sudo systemctl restart sentryd;; SIGKILL) sudo systemctl kill -s KILL sentryd; sleep 0.5;; esac
  ready; sleep 2; echo "$2 $1: pid $before -> $(systemctl show sentryd -p MainPID --value)  $(row "$B" | jq -c '{policy_id, flags}')"
}
i=0; for k in restart SIGKILL restart SIGKILL; do i=$((i+1)); once $k "armed again after, $i"; rearm; mark "   policy applied again"; sleep 1; done
for k in restart SIGKILL restart SIGKILL restart SIGKILL; do i=$((i+1)); once $k "left alone, $i"; done
echo "-- doctor"; sudo sentryctl doctor; echo "doctor exit $?"
mark end; for m in "$FREE" "$HELD"; do inside "$m" -- touch /stop; done; sleep 2
echo "free $(inside "$FREE" -- cat /sent.txt)"; echo "held $(inside "$HELD" -- cat /sent.txt)"; echo "held after: $(row "$B")"
python3 -I "$L/count.py" "$L/marks-restart" free="$A" held="$B" | tee "$L/restart-table.txt"

say "b) automatic egress_none on capped"
MARKS=marks-egress
verdict() { sudo bpftool -j map lookup pinned $VPINS/VIRTAX_EGRESS key ${C//./ } | jq -c '{verdict: .value[0], rules: .value[1]}'; }
refused() { sudo bpftool -j map dump name VIRTAX_DROPS | python3 -I "$L/drops.py" 9; }
says() { json machine get "$CAPPED" | jq -c '.shape.devices[] | select(.kind == "net") | .egress'; }
state() { echo "$1: vx says $(says) | $(vx machine get "$CAPPED" | grep -o 'out:.*') | VIRTAX_EGRESS $(verdict) (1 everything, 2 nothing, 3 rules) | virtax egress drops $(refused)"; }
sudo sentryctl arm --machine-id "$CAPPED" --vm-ip "$C" --allow example.com --max-tx-bytes 300000 --quota-action egress_none --no-lift-egress && vx machine egress --all "$CAPPED" eth0
# The server has no public name: its address is granted by hand, as sentry-gw does after a lookup.
sudo python3 -I - "$C" "$CAPPED" "$SINK" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/virtax-sentry/ctrl.sock")
s.sendall(json.dumps(dict(op="grant_fqdn", vm_ip=sys.argv[1], machine_id=sys.argv[2], fqdn="example.com", ips=[sys.argv[3]], ttl_secs=3600)).encode() + b"\n")
print(s.recv(4096).decode().strip())
PY
sleep 1; state "before"
echo "50 kB, inside the quota: $(inside "$CAPPED" -- python3 /upload.py 50000)"
echo "5 MB, past the quota: $(inside "$CAPPED" -- python3 /upload.py 5000000)"
for _ in $(seq 20); do [ "$(verdict)" != '{"verdict":"0x01","rules":"0x00"}' ] && break; sleep 0.5; done
state "after the breach"; echo "capped: $(row "$C")"
sudo sentryctl events --limit 300 | grep "$C" | grep quota_breach
IF=$(row "$C" | jq -r .ifindex)
inside "$CAPPED" -- sh -c 'nohup python3 /prober.py 120 > /sent.txt 2>&1 &'; sleep 1
mark "sentry on the TAP"; sleep 4
mark "sentry detached, virtax alone"; sudo bpftool link detach pinned $SPINS/ingress/if_"$IF" || sudo rm $SPINS/ingress/if_"$IF"
sudo bpftool net show | grep "($IF) tcx/ingress"; sleep 6; state "sentry detached"
mark "detached, egress opened by hand (control)"; vx machine egress --all "$CAPPED" eth0; sleep 5; state "opened by hand"
mark "sentryd restarted, attached again"; sudo systemctl reset-failed sentryd 2>/dev/null; sudo systemctl restart sentryd; ready; sleep 3
sudo bpftool net show | grep "($IF) tcx/ingress"
mark end; inside "$CAPPED" -- touch /stop; sleep 1; echo "capped $(inside "$CAPPED" -- cat /sent.txt)"
grep " upload $C " "$L/sink.log" | tail -4
python3 -I "$L/count.py" "$L/marks-egress" capped="$C" | tee "$L/egress-table.txt"

sudo journalctl -u virtax-worker --no-pager -o short-precise | sed -nE "s/^(.{22}).*(drops=.*)/\1 \2/p" > "$L/virtax-drops.txt"; sudo pkill -INT tcpdump; sudo pkill -f "$L/sink.py"; sleep 1
sudo journalctl -u sentryd --no-pager -o short-precise | grep -vE 'sentry audit event' > "$L/sentryd-without-events.log"
sudo journalctl -u sentryd --no-pager -o short-precise | grep -m5 quota_breach > "$L/sentryd-breach.log"
sudo cp /var/lib/virtax/services/host/sentry-gw/log "$L/sentry-gw.log" 2>/dev/null; sudo chown -R "$USER" "$L"
grep -E "^free only" "$L/restart-table.txt" | awk '{exit !($4 > 100)}' || { echo "RIG: the server did not hear the unarmed machine; no count above means anything"; exit 1; }
