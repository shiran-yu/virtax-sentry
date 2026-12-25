#!/bin/bash
# steps.sh NAME: in the VM
. ~/virtax-one/env; cd ~; s() { sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY sentryctl "$@"; }; up() { cut -d' ' -f1 /proc/uptime; }; m() { vx --json machine list | jq -r '.. | .id? // empty' | grep ^mch_ | head -1; }
look() { echo "-- look: $1, $(up)"; vx version | head -2; vx node list; s status; s doctor; echo "doctor $?"; vx host-service list; sudo bpftool net show | grep -E "sentry_|machine|host" | cut -c1-140; vx machine list; }
total() { echo "-- probe: $1"; sudo sh -c 'tail -qn1 /var/log/probe/$(cat /proc/sys/kernel/random/boot_id).log' | cut -c1-330; }
case $1 in
machine) n=$(vx --json network create --name n | jq -r .id); d=$(vx --json disk from-image mirror.gcr.io/library/python:3.14-alpine --name d | jq -r .id); timeout 90 vx disk wait $d
  vx --json machine create $d --name m --net eth0=$n --egress eth0=none --memory 256M --command /bin/sleep -- infinity | jq -r .id; sleep 5; s arm $(m) --allow example.com --max-tx-bytes 1000000; echo "arm $?"; look "before"
  sudo mkdir -p /var/log/probe; sudo cp ~/w/probe2.py /usr/local/bin/probe2.py
  printf "[Unit]\nDescription=probe\nDefaultDependencies=no\nAfter=local-fs.target systemd-udevd.service\nBefore=virtax-sentry-boot.service virtax-worker.service\nRequiresMountsFor=/var/log/probe\n[Service]\nExecStart=/usr/bin/python3 -B /usr/local/bin/probe2.py /var/log/probe\nKillMode=process\n[Install]\nWantedBy=multi-user.target\n" | sudo tee /etc/systemd/system/probe2.service >/dev/null; sudo systemctl daemon-reload; sudo systemctl enable --now probe2; sleep 3; total "started" ;;
upgrade) cd ~/virtax-one; . ./env; curl -fsSL --retry 3 -o install-21 https://storage.googleapis.com/virtax-releases/releases/0.1.21/virtax-install-linux-x86_64; chmod +x install-21; cp cluster.toml cluster-20.toml; sed -i 's/^version = "0.1.20"/version = "0.1.21"/' cluster.toml; grep -n '^version' cluster.toml
  echo "== while the machine runs"; timeout 100 ./install-21 up cluster.toml 2>&1 | tail -6; vx machine list
  echo "== stopped"; vx machine stop $(m); sleep 5; vx machine list; total "before the upgrade"; echo "begins $(up)"
  sudo sh -c 'while :; do a=$(sentryctl doctor 2>&1 | grep -E "FAIL|cannot|not answer" | cut -c1-150 | tr "\n" ";"); [ "$a" = "$b" ] || { echo "$(cut -d" " -f1 /proc/uptime) ${a:-doctor finds nothing}"; b=$a; }; sleep 0.3; done' > ~/doctor.txt 2>&1 & w=$!
  timeout 300 ./install-21 up cluster.toml; echo "install rc $?, ends $(up)"; sleep 8; kill $w; sudo pkill -f "sentryctl docto[r]"; echo "-- doctor meanwhile"; cat ~/doctor.txt; total "after the upgrade"; look "after, machine stopped"; vx machine start $(m); sleep 8; look "after, machine started"
  sudo journalctl -u sentryd --no-pager -n 60 | cut -c1-220 ;;
control) total "before gate off"; s gate off; sleep 3; s gate on; sleep 1.5; total "after gate off for 3 s"; sleep 2; total "2 s later" ;;
hung) sleep 2; sudo systemctl is-active virtax-sentry-boot sentryd; p=$(systemctl show -p MainPID --value sentryd); sudo kill -STOP $p; echo "sentryd stopped by a signal $(up)"; sudo systemctl start virtax-sentry-boot & sleep 2; have() { sudo nft list table inet virtax-sentry-boot >/dev/null 2>&1; }; have && echo "rule there $(up)"
  for i in 1 2; do sudo nft flush ruleset; a=$(up); echo "emptied $a"; for k in $(seq 400); do have && break; sleep 0.1; done; b=$(up); echo "rule again after $(echo "$b - $a" | bc) s"; sleep $((i * 3)); done; sudo kill -CONT $p; for k in $(seq 100); do have || break; sleep 0.2; done; echo "sentryd goes on, rule gone $(up)"; systemctl is-active virtax-sentry-boot ;;
passwd) sudo cp /etc/passwd /root/passwd.good 2>/dev/null; for l in none + empty; do sudo cp /root/passwd.good /etc/passwd; case $l in +) sudo sed -i '1a +::::::' /etc/passwd ;; empty) sudo sed -i '1a \\' /etc/passwd ;; esac; head -3 /etc/passwd | cat -A | tail -2; sudo systemctl restart sentryd; sleep 6; echo "$l: $(sudo journalctl -u sentryd --no-pager -n 40 | grep -o 'gw_uids=.*' | tail -1)"; done; sudo cp /root/passwd.good /etc/passwd; sudo systemctl restart sentryd ;;
after) look "after a reboot"; total "since the boot" ;;
esac
