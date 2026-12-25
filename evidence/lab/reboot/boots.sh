#!/bin/bash
# boots.sh: four boots of a VM with virtax 0.1.20 and sentry's release, installed by tests/node/cluster.sh and tests/node/sentry.sh, and one machine, with probe.py, which also runs while the host goes down. Marks in m/, so it goes on after a stop.
G=$PWD; V=$G/vm   # the VM's cloud image, seed and key
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -i $V/id_ed25519"; R="ssh -n $O -p 22223 virtax@127.0.0.1"
date -u
[ -e $G/disk.qcow2 ] || qemu-img create -q -f qcow2 -F qcow2 -b $V/resolute-server-cloudimg-amd64.img $G/disk.qcow2 60G
qemu-system-x86_64 -name virtax-reboot -machine q35,accel=kvm -cpu host,+decodeassists -smp 3 -m 2560M -drive "file=$G/disk.qcow2,if=virtio,format=qcow2,cache=none,aio=native" -cdrom $V/cidata.iso \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:22223-:22 -device virtio-net-pci,netdev=net0 -serial file:$G/console.log -display none -qmp unix:$G/qmp.sock,server=on,wait=off </dev/null > $G/qemu.log 2>&1 & Q=$!
trap '$R sudo poweroff 2>/dev/null; for i in $(seq 20); do kill -0 $Q 2>/dev/null || break; sleep 1; done; kill $Q 2>/dev/null; date -u; echo TRY ENDED' EXIT
there() { for i in $(seq 60); do $R true 2>/dev/null && return; sleep 1; done; echo "no ssh"; return 1; }
there && $R 'cloud-init status --wait; uname -r' || exit 1
[ -e $G/m/machine ] || exit 1
ssh $O -p 22223 virtax@127.0.0.1 'sudo tee /usr/local/bin/probe.py >/dev/null; sudo systemctl disable probe 2>/dev/null; sudo rm -f /etc/systemd/system/probe.service
printf "[Unit]\nDescription=probe\nDefaultDependencies=no\nAfter=local-fs.target systemd-udevd.service\nBefore=virtax-sentry-boot.service virtax-worker.service\nRequiresMountsFor=/var/log/probe\n[Service]\nExecStart=/usr/bin/python3 -B /usr/local/bin/probe.py /var/log/probe\nKillMode=process\n[Install]\nWantedBy=multi-user.target\n" | sudo tee /etc/systemd/system/probe2.service >/dev/null; sudo systemctl daemon-reload; sudo systemctl enable probe2 2>&1; systemctl is-enabled sentryd virtax-sentry-boot; sha256sum /usr/local/bin/sentryd /usr/local/lib/virtax-sentry/sentry-ebpf' < $G/probe.py
on() { echo "systemctl enable $1 2>&1; ${2:+systemctl disable $2 2>&1;} true"; }
boot() {   # NAME HOW UNITS-BEFORE [AFTER]: one boot, 45 s of probes, then AFTER and 5 s more
  [ -e $G/m/b-$1 ] && { echo "$1 was done"; return; }
  $R "sudo sh -c '$3'"; old=$($R cat /proc/sys/kernel/random/boot_id); echo "## $1, $(date -u +%T)"; [ -n "$old" ] || return
  case $2 in reboot) timeout 20 $R sudo systemctl reboot; echo "asked for the reboot: rc $?" ;; reset) $R sync; printf '{"execute":"qmp_capabilities"}\n{"execute":"system_reset"}\n' | timeout 3 python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(4096); [ (s.sendall(l.encode()), time.sleep(.3)) for l in sys.stdin ]' $G/qmp.sock; echo "reset: rc $?" ;; esac
  for i in $(seq 60); do new=$(timeout 10 $R cat /proc/sys/kernel/random/boot_id 2>/dev/null); [ -n "$new" ] && [ "$new" != "$old" ] && break; sleep 1; done; [ -n "$new" ] && [ "$new" != "$old" ] || { echo "no new boot"; return; }
  echo "$new" > $G/log/b-$1.id; sleep 45
  $R 'uptime -p; systemctl is-active sentryd virtax-sentry-boot virtax-worker probe2; sudo timeout 20 sentryctl doctor; sudo nft list ruleset; sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.virtax-net0.rp_filter; ip -4 route; sudo journalctl -b -o short-monotonic --no-pager -u virtax-sentry-boot -u virtax-worker -u sentryd -u probe2 | grep -E "systemd\[1\]|exit gate|dataplane|robe"' > $G/log/b-$1.host.txt 2>&1
  [ -z "${4:-}" ] || { timeout 30 $R "$4"; sleep 5; }
  $R "sudo cat /var/log/probe/$new.log" > $G/log/b-$1.log; touch $G/m/b-$1; grep -v '"totals"' $G/log/b-$1.log | cut -c1-330; tail -1 $G/log/b-$1.log
}
boot powercut reset "$(on 'sentryd virtax-sentry-boot')"
boot restart reboot "$(on 'sentryd virtax-sentry-boot')"
boot no-sentryd reboot "$(on virtax-sentry-boot sentryd)" 'for i in 1 2 3; do cat /proc/uptime; sudo nft flush ruleset; sleep 2; done'
boot control reboot "$(on sentryd virtax-sentry-boot)"
for n in restart no-sentryd; do $R "sudo cat /var/log/probe/$(cat $G/log/b-$n.id).log" > $G/log/b-$n.whole.log; echo "## $n with its shutdown"; tail -1 $G/log/b-$n.whole.log; done
$R 'sudo journalctl -b -2 -o short-monotonic --no-pager | grep -E "Stopp(ing|ed).*(sentryd|virtax)|Reached target.*[Rr]eboot|Journal stopped"; echo ==; sudo journalctl -b -1 -o short-monotonic --no-pager | grep -E "Stopp(ing|ed).*(sentryd|virtax)|Reached target.*[Rr]eboot|Journal stopped"' > $G/log/b-shutdowns.txt; cut -c1-160 $G/log/b-shutdowns.txt
