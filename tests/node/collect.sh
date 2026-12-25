#!/usr/bin/env bash
# Logs of every unit of virtax and sentry and of the kernel, without the cluster's key: collect.sh DIR
set -uo pipefail
out=${1:?out dir}; mkdir -p "$out"; [ -f ~/virtax-one/env ] && . ~/virtax-one/env
for u in $(systemctl list-units --all --no-legend --plain 'virtax*' sentryd.service | awk '{print $1}'); do sudo journalctl -u "$u" --no-pager -o short-precise > "$out/$u.log" 2>&1; done
sudo dmesg -T > "$out/dmesg.log" 2>&1; command -v vx >/dev/null && { vx node list; vx machine list; } > "$out/vx.log" 2>&1
sudo chown -R "$USER" "$out"
if [ -f ~/virtax-one/.virtax-state/api-key ]; then
  key=$(cat ~/virtax-one/.virtax-state/api-key); grep -rlF -- "$key" "$out" | xargs -r sed -i "s|$key|REDACTED|g"
fi
exit 0
