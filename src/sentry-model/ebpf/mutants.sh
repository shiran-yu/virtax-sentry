#!/usr/bin/env bash
# mutants.sh BUILD_DIR: builds gate-check with one wrong change to hello_gate.rs at a time.
# run.sh with that object and script has to fail.
set -eu
cd "$(dirname "$0")"
file=../../sentry-ebpf/src/hello_gate.rs
cp "$file" "$1/hello_gate.rs"
trap 'cp "$1/hello_gate.rs" "$file"' EXIT
: > "$1/mutants.txt"
mutant() { # NAME SCRIPT OLD NEW
    python3 - "$1/$2" "$file" "$OUT/hello_gate.rs" "$3" "$4" <<'PY'
import sys
_, name, file, source, old, new = sys.argv
text = open(source).read()
assert text.count(old) == 1, f"{name}: found {text.count(old)} times"
open(file, "w").write(text.replace(old, new))
PY
    cargo +nightly-2026-11-26 build --release --locked 2>&1 | grep -E -A9 '^error' || true
    cp "${CARGO_TARGET_DIR:-target}/bpfel-unknown-none/release/gate-check" "$OUT/$1"
    echo "$1 $2" >> "$OUT/mutants.txt"
}
OUT=$1
mutant no-checksum-rule offload 'if summed != CHECKSUM_PARTIAL {' 'if summed != 9 {'
mutant unknown-offsets-pass offload 'if at.csum_start_at == 0 {
        return false;' 'if at.csum_start_at == 0 {
        return true;'
mutant no-lock race 'if was & 1 == 0' 'if was & 1 < 2'
mutant guest-reads-the-server-before-the-lock race '    if !lock(flow) {
        return Verdict::Drop(reason::HELLO_BUSY);
    }
    let v = if through(unsafe { &mut *gate(flow) }, &peer(flow), &seg) {' '    let early = unsafe { (&raw const (*flow).peer).cast::<Peer>().read_volatile() };
    if !lock(flow) {
        return Verdict::Drop(reason::HELLO_BUSY);
    }
    let v = if through(unsafe { &mut *gate(flow) }, &early, &seg) {'
mutant server-busy-passes cases '    if !lock(flow) {
        return false;' '    if !lock(flow) {
        return true;'
mutant slot-kept replay 'if held && !holds(g) {' 'if held && !holds(g) && seg.len == 9999 {'
mutant multipath-passes replay 'r != 0 || multipath(&options, n as u32)' 'r != 0 && multipath(&options, n as u32)'
mutant options-are-payload replay '    seg.now = (now_ns / 1_000_000_000) as u16;' '    (seg.now, seg.at) = ((now_ns / 1_000_000_000) as u16, 54);'
mutant only-a-syn-has-a-time replay '    seg.now = (now_ns / 1_000_000_000) as u16;' '    if seg.flags & tcp::SYN != 0 { seg.now = (now_ns / 1_000_000_000) as u16; }'
mutant no-expiry cases 'now < slot.expires_ns.saturating_add(GRACE_NS)' 'now != slot.expires_ns'
mutant lock-kept cases 'pub fn give_up(flow: *mut FlowVal) {
    unlock(flow);' 'pub fn give_up(_flow: *mut FlowVal) {'
