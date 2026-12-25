#!/bin/bash
. ~/virtax-one/env; s() { sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY sentryctl "$@"; }; up() { cut -d' ' -f1 /proc/uptime; }
total() { echo "-- probe: $1"; sudo sh -c 'tail -qn1 /var/log/probe/$(cat /proc/sys/kernel/random/boot_id).log' | cut -c1-230; }
case $1 in
journal) b=$(sudo journalctl --list-boots --no-pager | awk '{print $1, $2}' | grep 43e27d07 | cut -d' ' -f1); echo "boot $b"; sudo journalctl -b $b -o short-monotonic --no-pager | awk -F'[][]' '$2+0 > 247 && $2+0 < 286' | cut -c1-210 | head -150 ;;
machine) m=$(vx --json machine list | jq -r '.. | .id? // empty' | grep ^mch_ | head -1); echo "stop $(up)"; vx machine stop $m; sleep 6; echo "start $(up)"; vx machine start $m; sleep 25; echo "end $(up)"; uptime ;;
control) total "gate on"; s gate off; echo "off $(up)"; sleep 3; s gate on; echo "on $(up)"; sleep 1.5; total "after the gate was off for 3 s"; sleep 3; total "3 s later" ;;
watcher) sudo sh -c 'while :; do a=$(sentryctl doctor 2>&1 | grep -E "FAIL|cannot|not answer" | cut -c1-150 | tr "\n" ";"); [ "$a" = "$b" ] || { echo "$(cut -d" " -f1 /proc/uptime) ${a:-doctor finds nothing}"; b=$a; }; sleep 0.3; done' > ~/w.txt 2>&1 & sleep 3; echo "sentryd stops $(up)"; sudo systemctl stop sentryd; sleep 2; sudo systemctl start sentryd; echo "started $(up)"; sleep 6; sudo pkill -f "sentryctl docto[r]"; cat ~/w.txt ;;
esac
