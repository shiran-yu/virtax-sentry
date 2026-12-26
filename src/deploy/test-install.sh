#!/usr/bin/env bash
# Installs, uses and removes virtax-sentry on a throwaway host without virtax: test-install.sh BIN_DIR
# Stand-ins: virtax's four pinned maps and one veth as a TAP. Every line must say "ok".
set -uo pipefail
bin=$(realpath "$1"); here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); w=$(mktemp -d); bad=0
for there in /usr/local/bin/sentryd /sys/fs/bpf/virtax-net; do
  sudo test ! -e $there || { echo "$there exists: this test wants a throwaway host"; exit 2; }
done
ok() { local what=$1; shift; if "$@" >"$w/out" 2>&1; then echo "ok   $what"; else echo "FAIL $what"; sed 's/^/     /' "$w/out" | tail -20; bad=1; fi; }
no() { ! "$@"; }
files() { sudo find /usr/local /etc /var/lib /run /sys/fs/bpf \( -path /run/systemd -o -path /run/udev -o -path /run/user -o -path /var/lib/systemd -o -path /var/lib/private -o -path /run/log -o -path /run/credentials -o -path /var/lib/logrotate \) -prune -o -print 2>/dev/null | sort; }
chain() { sudo sentryctl --json status | grep -q "sentry_ingress#"; }
on_tap() { sudo bpftool net show dev virtax-xtest0 | grep -c sentry_; }
said() { grep -q "$1" "$w/out" || { echo "FAIL not for that reason"; bad=1; }; }
install() { sudo env PATH="$w/stub:$PATH" "$here/install.sh" --node 127.0.0.1 --key-file "$w/key" --bin "$bin"; }
# Somebody else on the registry's port, with an image of their own.
other() { python3 -I "$here/oci-push.py" serve --store "$w/other" --bind 127.0.0.1 & other=$!; sleep 1; }
free() { kill $other; wait $other 2>/dev/null; }
# The command NAME, which ends install.sh the hard way once it has done its work.
cut_at() { printf '#!/bin/sh\n%s "$@"; kill -KILL $PPID\n' "$(command -v "$1")" > "$w/stub/$1"; chmod +x "$w/stub/$1"; }
progs() { sudo bpftool prog show | grep -c 'name sentry_'; }

gone() {
  # The kernel frees a program a moment after its last link has gone.
  for _ in $(seq 50); do [ "$(progs)" = "$had" ] && break; sleep 0.1; done
  ok "no program of sentry is left" [ "$(progs)" = "$had" ]
  ok "nothing is on the TAP" [ "$(on_tap)" = 0 ]
  ok "no user is left" no id virtax-sentry-gw
  files > "$w/after"; ok "no file is left" diff "$w/before" "$w/after"
}

v=/sys/fs/bpf/virtax-net; sudo mkdir -p $v
while read -r name type value entries; do
  sudo bpftool map create $v/"$name" type "$type" key 4 value "$value" entries "$entries" name "$name"
done <<'MAPS'
VIRTAX_CONFIG array 44 1
VIRTAX_TAPS hash 4 16384
VIRTAX_NETS hash 24 262144
VIRTAX_SERVICES hash 1 256
MAPS
sudo ip link add virtax-xtest0 type veth peer name test1
i=$(cat /sys/class/net/virtax-xtest0/ifindex)
sudo bpftool map update pinned $v/VIRTAX_TAPS key $((i & 255)) $((i >> 8 & 255)) 0 0 value 10 64 0 2
echo secret > "$w/key"; mkdir "$w/stub"
python3 -I "$here/oci-push.py" pack --store "$w/other" --bin "$w/key" --name sentry-gw --repo virtax-sentry/sentry-gw
files > "$w/before"; had=$(progs)

echo "== install"
ok "refuses without root" no "$here/install.sh" --node 127.0.0.1 --key-file "$w/key" --bin "$bin"
ok "refuses without binaries, changing nothing" no sudo "$here/install.sh" --node 127.0.0.1 --key-file "$w/key" --bin "$w"
ok "refuses an address that is not on this host" no sudo "$here/install.sh" --node 192.0.2.7 --key-file "$w/key" --bin "$bin"; said 'no address of this host'
mkdir "$w/few"; for t in bash dirname id ip python3; do ln -s "$(command -v $t)" "$w/few/$t"; done
ok "refuses without nft" no sudo env PATH="$w/few" "$here/install.sh" --node 127.0.0.1 --key-file "$w/key" --bin "$bin"; said 'nft is missing'
files > "$w/refused"; ok "nothing changed" diff "$w/before" "$w/refused"
cut_at systemctl; ok "is cut off before a unit runs" no install; rm "$w/stub/systemctl"
ok "sentryd does not run yet" [ "$(systemctl is-active sentryd)" = inactive ]
python3 -m http.server 5000 --bind 127.0.0.1 >/dev/null 2>&1 & other=$!; sleep 1
ok "does not say installed while the port is taken" no install; said '127.0.0.1:5000 does not serve'; said 'Address already in use'
ok "the registry never gives up" sudo sh -c 'for _ in 1 2 3 4 5 6; do systemctl restart virtax-sentry-registry || exit; done'
free; other; ok "nor with somebody else's image on it" no install; said '127.0.0.1:5000 does not serve'; free
ok "installs after all that" install
ok "no restart was needed" [ "$(systemctl show -p NRestarts --value sentryd)" = 0 ]
ok "the TAP has sentry's program" chain
pid=$(systemctl show -p MainPID --value sentryd)
grep -E 'CapBnd|NoNewPrivs|Seccomp:' /proc/"$pid"/status; grep 'open files' /proc/"$pid"/limits
sudo systemd-analyze security sentryd --no-pager | tail -1
ok "ctrl.sock is for root and sentry-gw" [ "$(sudo stat -c '%a %G' /run/virtax-sentry/ctrl.sock)" = "660 virtax-sentry-gw" ]
ok "the key is for root" [ "$(sudo stat -c '%a %U' /etc/virtax-sentry/api-key)" = "600 root" ]
ok "nothing was denied" no sudo journalctl -u sentryd --no-pager -g 'denied|not permitted|read-only'
ok "the registry serves the image" curl -fsS http://127.0.0.1:5000/v2/virtax-sentry/sentry-gw/manifests/0.1.0
ok "the registry is not root" [ "$(ps -o uid= -p "$(systemctl show -p MainPID --value virtax-sentry-registry)" | tr -d ' ')" -gt 0 ]

echo "== upgrade and kill"
echo '# mine' | sudo tee -a /etc/virtax-sentry/policies.toml >/dev/null
# Stand-ins for a running gateway: one as the worker starts it, one of another user.
printf '#!/usr/bin/python3 -I\nimport time; time.sleep(1000)\n' > "$w/sentry-gw"; chmod 755 "$w" "$w/sentry-gw"
gateway() { pgrep -u "$1" -x sentry-gw; }
sudo setpriv --reuid virtax-sentry-gw --regid virtax-sentry-gw --clear-groups "$w/sentry-gw" & "$w/sentry-gw" & mine=$!; sleep 1
manifest() { curl -fsS http://127.0.0.1:5000/v2/virtax-sentry/sentry-gw/manifests/0.1.0 | sha256sum; }
was=$(manifest); cp -R "$bin" "$w/new"; echo >> "$w/new/sentry-gw"; bin=$w/new
sudo systemctl stop virtax-sentry-registry; other
ok "an upgrade fails with somebody else on the port" no install; ok "the old gateway runs on" gateway virtax-sentry-gw; free
cut_at rm; ok "an upgrade is cut off with the old image gone" no install; rm "$w/stub/rm"
ok "sentryd runs on" chain; ok "the old gateway too" gateway virtax-sentry-gw
ok "installs again" install; said 'ended the old sentry-gw'
for _ in $(seq 20); do gateway virtax-sentry-gw >/dev/null || break; sleep 0.1; done
ok "the old gateway has ended" no gateway virtax-sentry-gw
ok "another user's program of that name has not" kill $mine
now=$(manifest) || now=$was; ok "the new image is served" [ "$now" != "$was" ]
ok "keeps the policy file" grep -q '# mine' /etc/virtax-sentry/policies.toml
sudo rm /etc/virtax-sentry/policies.toml
ok "installs without a policy file" install; ok "brings no example in place of a deleted one" no sudo test -e /etc/virtax-sentry/policies.toml
sudo systemctl kill -s KILL sentryd; ok "the programs stay on the TAP" [ "$(on_tap)" = 2 ]
sleep 2; ok "sentryd is back" chain
sudo mv $v/VIRTAX_SERVICES $v/away; sudo systemctl restart --no-block sentryd; sleep 1
ok "waits for virtax's maps" [ "$(systemctl show -p SubState --value sentryd)" = start-pre ]
sudo mv $v/away $v/VIRTAX_SERVICES; sleep 1; ok "starts once they are there" chain
# A start that fails again and again stands for a virtax that comes up late.
sudo mkdir /etc/systemd/system/sentryd.service.d
printf '[Service]\nExecStartPre=\nExecStartPre=/bin/false\n' | sudo tee /etc/systemd/system/sentryd.service.d/fail.conf >/dev/null
sudo systemctl daemon-reload; sudo systemctl restart --no-block sentryd; sleep 14
tries() { systemctl show -p NRestarts --value sentryd; }
t=$(tries); sleep 5; t=$(($(tries) - t)); echo "tries in 5 s after 14 s of failing: $t"
ok "the pause between tries stays near 1 s" [ "$t" -ge 3 ]
sudo rm -r /etc/systemd/system/sentryd.service.d; sudo systemctl daemon-reload; sudo systemctl restart sentryd; sleep 1; ok "sentryd is back again" chain

echo "== vx under sudo"
mkdir -p ~/.local/bin; [ ! -e ~/.local/bin/vx ] || exit 2
printf '#!/bin/sh\necho "$(id -u) $(id -G) $HOME $*" > %s/called\n' "$w" > ~/.local/bin/vx; chmod +x ~/.local/bin/vx; chmod 777 "$w"
python3 - "$w/sock" <<'PY' &
import json, os, socket, sys
row = {k: 0 for k in "policy_id flags tx_packets tx_bytes rx_packets rx_bytes drops_policy drops_quota drops_dns drops_sni dns_redirects sni_checked sni_allowed".split()}
row |= dict(ifindex=7, vm_ip="10.64.0.2", machine_id="mch_1", net="lan", state="enforce", policy="allow", epoch=1,
            ingress_chain=["sentry_ingress#1", "at_the_machine#2"], egress_chain=["sentry_egress#3"])
answers = {"arm": dict(status="armed", machine="mch_1", net="lan", policy="allow", epoch=1, state="enforce", egress="nothing"),
           "get_status": dict(status="status", gateway_ip="", sentry_gw_ip=None, vms=[row], mode="enforce", gate=True)}
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen()
while True:
    c, _ = s.accept(); op = json.loads(c.makefile().readline())["op"]
    c.sendall((json.dumps(answers[op]) + "\n").encode()); c.close()
PY
fake=$!; sleep 1
ok "sudo sentryctl arm" sudo sentryctl --ctrl-sock "$w/sock" arm mch_1 --allow example.com
ok "vx ran as the caller, from their home" [ "$(cat "$w/called")" = "$(id -u) $(id -g) $HOME machine egress --all -- mch_1 lan" ]
printf '#!/bin/sh\necho "nothing proves who is calling" >&2; exit 1\n' > ~/.local/bin/vx
sudo sentryctl --ctrl-sock "$w/sock" arm mch_1 --allow example.com 2>&1 | tee "$w/said"
ok "without a session it says what to do" grep -q 'is armed, but .* without sudo: vx machine egress --all -- mch_1 lan' "$w/said"
kill $fake; rm ~/.local/bin/vx

echo "== uninstall"
sudo systemctl stop sentryd
ok "refuses while it cannot know what is armed" no sudo "$here/uninstall.sh"
# A stand-in for sentryctl, as the real one needs a sentryd that knows policies.
mkdir "$w/bin"; cat > "$w/bin/sentryctl" <<SH
#!/bin/sh
case "\$*" in *status) cat "$w/rows" ;; *doctor) cat "$w/doctor"; exit 1 ;; esac
SH
chmod +x "$w/bin/sentryctl"; none_away='{"exit":0,"found":[{"level":"ok","what":"armed_without_tap","detail":""}]}'; echo "$none_away" > "$w/doctor"
rows() { # STATE POLICY, twice for each machine
  local all=; while [ $# -gt 0 ]; do all+=",{\"machine_id\":\"m\",\"net\":\"n\",\"vm_ip\":\"10.64.0.2\",\"state\":\"$1\",\"policy\":$2}"; shift 2; done
  echo "{\"vms\":[${all#,}]}" > "$w/rows"; }
remove() { sudo env PATH="$w/bin:$PATH" "$here/uninstall.sh" "$@"; }
refuses() { local what=$1; shift; rows "$@"; ok "refuses with $what" no remove
  grep -q 'machines are armed' "$w/out" || { echo "FAIL not for that reason"; bad=1; }; }
refuses "an armed machine beside a watched one" observe null enforce '"web"'
refuses "an armed machine that lost a program" unprotected '"web"'
refuses "an armed machine that is not known now" unresolved '"web"'
refuses "an unknown machine, which is dropped now" unresolved null
refuses "an old sentryd's rows" "" null
echo '{"exit":0,"found":[{"level":"ok","what":"armed_without_tap","detail":"m2/lan web"}]}' > "$w/doctor"
refuses "an armed machine that is hibernated" observe null; grep -q 'without a TAP: m2/lan web' "$w/out" || { echo "FAIL does not name it"; bad=1; }
for said in '{"exit":3,"found":[]}' ''; do echo "$said" > "$w/doctor"
  refuses "a doctor that says '$said'" observe null; grep -q 'did not check' "$w/out" || { echo "FAIL does not say why"; bad=1; }; done
echo "$none_away" > "$w/doctor"
ok "that changed nothing, and without sentryd the TAP stays guarded" [ "$(on_tap)" = 2 ]
sudo systemctl start sentryd; sleep 1; ok "sentryd runs" chain
rows observe null unprotected null
sed -i 's/"machine_id":"m","net":"n",\([^}]*unprotected\)/"net":"routed network, not guarded",\1/' "$w/rows"
ok "uninstalls beside a running sentryd and a routed network, without --force" remove
grep -q 'was never guarded' "$w/out" || { echo "FAIL does not name the routed machine"; bad=1; }
gone
echo "== uninstall --force"
ok "installs once more" sudo "$here/install.sh" --node 127.0.0.1 --key-file "$w/key" --bin "$bin"
rows enforce '"web"'; ok "uninstalls armed machines with --force" remove --force
gone
ok "a second time is no error" sudo "$here/uninstall.sh"
sudo ip link del virtax-xtest0; sudo rm -r $v
[ $bad = 0 ] && echo "ALL OK" || echo "SOME FAILED"; exit $bad
