#!/usr/bin/env bash
# dry-run.sh SCRIPT [MODE] ; runs a machine proof on standin.py instead of virtax and sentry (its head names the modes). Needs sudo, Linux 6.6
# and no cluster; everything lives in a network and a mount namespace of its own. It shows whether the script can pass and can fail, nothing else.
# u4-gate.sh and u5-tree.sh run whole. Of breach.sh a) to d2), of u1-state.sh b): cut the rest out, the stand-in has no /healthz, guest memory or kills.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ME=$(id -un); [ -f "$HERE/$1" ]
sudo systemd-run -q --wait --pipe -p MemoryMax=1G -p MemorySwapMax=0 --setenv=MODE="${2:-gate}" --setenv=HERE="$HERE" --setenv=ME="$ME" --setenv=SCRIPT="$1" \
  ${DRY:+--setenv=DRY="$DRY"} unshare -nmp --fork --kill-child bash -ec '
  mount --make-rprivate /; mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t bpf -o mode=700 bpf /sys/fs/bpf
  D=/run/standin; mkdir -p $D /run/netns /run/virtax-sentry /run/etc-up; for d in $D /run/netns /run/virtax-sentry /run/etc-up; do mount -t tmpfs tmpfs $d; done
  mkdir /run/etc-up/up /run/etc-up/work; mount -t overlay overlay -o lowerdir=/etc,upperdir=/run/etc-up/up,workdir=/run/etc-up/work /etc
  mkdir -p /etc/virtax-sentry $D/bin; cp /usr/sbin/bpftool $D/bpftool
  for w in vx sentryd systemctl bpftool journalctl; do
    if [ $w = vx ]; then s="sudo -n"; else s=; fi
    printf "#!/bin/sh\nexec %s env MODE=%s python3 -B %s %s \"\$@\"\n" "$s" "$MODE" "$HERE/standin.py" $w > $D/bin/$w; chmod 755 $D/bin/$w; done
  for w in systemctl journalctl; do mount --bind $D/bin/$w /usr/bin/$w; done; mount --bind $D/bin/bpftool /usr/sbin/bpftool
  chmod 755 $D; python3 -B "$HERE/standin.py" serve 2> $D/serve.err & for i in $(seq 50); do [ -S /run/virtax-sentry/ctrl.sock ] && break; sleep 0.1; done
  # shellcheck disable=SC2086
  sudo -u "$ME" env $DRY PATH="$D/bin:$PATH" bash "$HERE/$SCRIPT" || rc=$?; cat $D/serve.err; exit ${rc:-0}'
