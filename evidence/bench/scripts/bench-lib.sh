# Shared by bench.sh and bench-start.sh: the network outside the node with our own servers, sentry on and off, machines.
. ~/virtax-one/env; PATH=$PATH:/usr/sbin
OUT=198.51.100; DNS=$OUT.53; TLS=$OUT.2; LOAD=$OUT.3
GATEWAY=10.64.0.1; SPLICE=10.64.255.252; COPY=10.64.255.251
say() { echo; echo "== $(date -u +%T) $*"; }
json() { vx --json "$@"; }
inside() { vx machine exec --no-terminal "$@"; }
addr() { json machine get "$1" | jq -r '.shape.devices[] | select(.kind == "net") | .address'; }
fail() { echo "RIG: $*"; finish; exit 1; }
out() { sudo ip netns exec out "$@"; }

rig() {
  cp logs/build.txt "$L/"; { nproc; lscpu | grep -E 'Model name|Hypervisor'; free -m; } > "$L/host.txt"     # first: table.py wants both, also of a run that stopped
  sudo ip netns add out
  sudo ip link add vxo type veth peer name vxi netns out
  sudo ip addr add $OUT.1/24 dev vxo; sudo ip link set vxo up; sudo sysctl -qw net.ipv4.conf.vxo.forwarding=1
  for a in $DNS $TLS $LOAD; do sudo ip -n out addr add $a/24 dev vxi; done
  sudo ip -n out link set vxi up; sudo ip -n out link set lo up; sudo ip -n out route add default via $OUT.1
  # As virtax does for its card: machines leave with the node's address.
  sudo nft 'table ip bench { chain out { type nat hook postrouting priority srcnat; oifname "vxo" ip saddr 10.64.0.0/16 masquerade; }; }'
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=example.com -keyout "$L/key.pem" -out "$L/cert.pem" 2>/dev/null
  chmod +x bin/bench-load; ulimit -n 65536
  # Nothing in the background may keep this script's output: the step waits in `tee` until the last holder is gone.
  out "$PWD/bin/bench-load" dns $DNS example.com=$TLS load.example.com=$LOAD >> "$L/servers.log" 2>&1 & out "$PWD/bin/bench-load" serve $LOAD >> "$L/servers.log" 2>&1 &
  out python3 -I ci/bench/tls-server.py $TLS "$L/cert.pem" "$L/key.pem" "$L/tls-server.log" >> "$L/servers.log" 2>&1 &
  sleep 1; dig +short @$DNS example.com | grep -qx $TLS || fail "no name server"
  for a in $SPLICE $COPY; do dig +short +time=2 +tries=3 @$a example.com | grep -qx $a || fail "no reference at $a"; done
  [ ! -e "$L/tls-server.log" ] || rm -f "$L/key.pem"     # the server opens its log only after it has read the key; else finish removes it
  # Our servers' range is not public, so the policy has to name it.
  printf '%s\n' '[policy.bench]' 'allow = ["example.com", "load.example.com"]' "cidrs = [\"$OUT.0/24\"]" | sudo tee /etc/virtax-sentry/policies.toml >/dev/null
  sudo systemctl restart sentryd; sentry_on
}

# One part of the exit gate is in the network namespace of virtax's ingress node.
sentry_programs() { { sudo bpftool net show; sudo ip netns exec vx-ingress bpftool net show; } | grep -c sentry; }
# Off means virtax as upstream ships it: the daemon stopped and none of its programs on any device, the exit gate's included. Its maps stay, so policies do.
sentry_off() {
  sudo systemctl stop sentryd; sudo sentryd detach-all >/dev/null || fail "detach-all"
  sudo nft list tables | grep sentry && fail "a table of sentry in nftables"
  for _ in $(seq 20); do [ "$(sentry_programs)" = 0 ] && return; sleep 0.1; done; fail "a sentry program is still attached"     # the kernel lets go of a link some ms later
}
# On means both programs on every TAP and the whole exit gate. What else doctor finds is said and stops nothing.
sentry_on() {
  local said; sudo systemctl reset-failed sentryd 2>/dev/null; sudo systemctl start sentryd
  for _ in $(seq 100); do sudo sentryctl status >/dev/null 2>&1 && break; sleep 0.05; done
  for _ in $(seq 10); do
    said=$(sudo sentryctl doctor 2>&1)
    if grep -q '^OK  *links:' <<< "$said" && grep -q '^OK  *exit_gate:' <<< "$said" && [ "$(sentry_programs)" -gt 0 ]; then grep ^FAIL <<< "$said"; return 0; fi; sleep 0.2
  done; echo "$said"; fail "sentry is not on"
}
row() { sudo sentryctl --json status | jq -c --arg ip "$1" '.vms[] | select(.vm_ip == $ip)'; }   # with the counters of its programs
arm() {   # MACHINE ; again until it is armed and open: sentryd may not have heard of a machine that was just made
  local said end=$((SECONDS + 15))
  until said=$(sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY sentryctl arm "$1" --policy bench 2>&1); echo "$said"; [[ $said == *" egress=everything "* ]]; do
    [ $SECONDS -lt $end ] || return 1; sleep 0.02
  done
}
image() { local d; d=$(json disk from-image mirror.gcr.io/library/python:3.14-alpine --name "$1" | jq -r .id); vx disk wait "$d" >/dev/null; echo "$d"; }
finish() {   # also after a failure: the logs that explain it, and an end to all we started
  local s; for s in bench-splice sentry-gw; do sudo cp /var/lib/virtax/services/host/$s/log "$L/$s.log" 2>/dev/null; done
  sudo journalctl -u sentryd --no-pager -o short-precise | grep -v 'sentry audit event' > "$L/sentryd.log"
  rm -f "$L/key.pem"; sudo pkill -INT -x tcpdump; sudo pkill -x bench-load; sudo pkill -f ci/bench/; sudo chown -R "$USER" "$L"
}
