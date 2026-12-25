#!/usr/bin/env bash
# run.sh BUILD_DIR [OBJECT [SCRIPT...]]: loads the programs of OBJECT (gate-check), then
# runs the scripts, by default all: a replay of a trace, single cases, two processors on
# one flow, frames through a TAP. Root. Needs bpftool, ip, tc, ethtool and python3.
# BUILD_DIR holds the binaries gate-load and trace and the objects.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$1; object=${2:-gate-check}
shift $(($# < 2 ? $# : 2))
[ $# -gt 0 ] || set -- replay cases race offload
pins=/sys/fs/bpf/hello-gate-check
trap 'rm -rf "$pins"' EXIT
rm -rf "$pins"
SMALL=1 "$dir/gate-load" "$dir/$object" "$pins"
[ -s "$dir/trace.txt" ] || "$dir/trace" > "$dir/trace.txt"
rc=0
for script; do
    echo "== $script"
    python3 "$here/run/$script.py" "$pins" "$dir/trace.txt" || rc=1
done
exit $rc
