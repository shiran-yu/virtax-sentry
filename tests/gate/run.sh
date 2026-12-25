#!/usr/bin/env bash
# Exit gate test: run.sh SENTRYD SENTRY_OBJECT UPSTREAM_WORKER_OBJECT LOADER   (as root; about 40 s)
# UPSTREAM_WORKER_OBJECT is virtax's worker/ebpf, built. LOADER is `loader` beside this file, built with cargo.
# Mounts of its own hide the namespaces of a virtax that runs here, whose names the lab uses.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); pins=/sys/fs/bpf/gate-test
if [ -z "${GATE_INSIDE:-}" ]; then GATE_INSIDE=1 exec unshare -m "$0" "$(realpath "$1")" "$(realpath "$2")" "$(realpath "$3")" "$(realpath "$4")"; fi
mount --make-rprivate /; mkdir -p /run/netns; mount -t tmpfs none /run/netns
clean() { for n in gt-host gt-out vx-ingress; do ip netns del $n 2>/dev/null || true; done; rm -rf $pins; rm -rf /run/gate-test.sock /run/gate-test.d; }
trap clean EXIT
rm -rf $pins; mkdir $pins; uname -r
"$4" "$3" $pins/net at_the_machine from_this_host from_other_hosts
rm -rf /run/gate-test.log /run/gate-test.d; mkdir /run/gate-test.d; rc=0; python3 -B "$here/gate.py" "$1" "$2" || rc=$?
echo "-- sentryd"; grep -v "stale TAP\|ip=10.64.1\." /run/gate-test.log || true
exit $rc
