#!/usr/bin/env python3
"""mutants.py [WORD...]: makes one wrong change at a time to a copy of the shipped rules, runs
the tests, and if none fails the model. A change that nothing notices is a hole in them.
WORD: only the changes whose name has it. The copy lies under CARGO_TARGET_DIR."""
import os, shutil, subprocess, sys

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(os.environ["CARGO_TARGET_DIR"], "mutants")
COPY, RULES = os.path.join(TARGET, "src"), "sentry-common/src/hello.rs"
# name, text in hello.rs, what it becomes
MUTANTS = [
    ('a new connection may start after 60 s','pub const QUIET: u16 = 61;','pub const QUIET: u16 = 60;'),
    ('a new connection may start after 20 s','pub const QUIET: u16 = 61;','pub const QUIET: u16 = 20;'),
    ('a confirmed first number may come again','(known || g.phase != phase::NONE','(known && start == 1 << 31 || g.phase != phase::NONE'),
    ('a reset does not count as sent','    g.since = g.since.wrapping_add(silent(g, s.now));\n    if s.flags & tcp::RST != 0 {\n        return;\n    }\n','    if s.flags & tcp::RST != 0 {\n        return;\n    }\n    g.since = g.since.wrapping_add(silent(g, s.now));\n'),
    ('silence is counted from the SYN on','    g.since = g.since.wrapping_add(silent(g, s.now));\n',''),
    ('a SYN sent again is as old as the first','    if step.act == PASS {','    if step.act == PASS && s.flags & tcp::SYN == 0 {'),
    ('after a reset the same SYN may follow at once','        if on(R, rule::CLOSE) {\n            g.phase = phase::CLOSED;','        if on(R, rule::CLOSE) && g.phase != phase::SYN {\n            g.phase = phase::CLOSED;'),
    ('nine hours of silence are none','if seconds > u16::MAX - 64 { 0 } else { seconds }','if seconds >= 1 << 15 { 0 } else { seconds }'),
    ('after 2 GB a new connection need not wait','g.phase != phase::NONE && silent','g.phase != phase::NONE && !(g.phase == phase::FREE && g.scan == 1) && silent'),
    ('on an open flow any answer counts','if g.phase < phase::FREE { SOON } else { WINDOW }','if g.phase < phase::FREE { SOON } else { u32::MAX / 2 }'),
    ('an answer far from the last one counts','if g.phase < phase::FREE { SOON } else { WINDOW }','if g.phase < phase::FREE { WINDOW } else { WINDOW }'),
    ('the guest may send a window ahead of an unread answer','.wrapping_add(reach(g)) <= 2 * reach(g)','.wrapping_add(WINDOW) <= 2 * WINDOW'),
    ('a window ahead of a gated byte that the server lacks','if g.phase < phase::FREE { SOON } else { WINDOW }','if g.phase < phase::OPEN { SOON } else { WINDOW }'),
    ('after 2 GB data may lie any way back','end.wrapping_sub(p.acked).wrapping_add(reach(g)) <= 2 * reach(g)','(g.phase == phase::FREE && g.scan != 0 && end.wrapping_sub(p.acked) >= 1 << 31 || end.wrapping_sub(p.acked).wrapping_add(reach(g)) <= 2 * reach(g))'),
    ('the segment that opens a flow may lie before it','    if g.phase == phase::FREE && on(R, rule::WINDOW) && !near(g, p, s) {\n        return drop(why::OUT_OF_ORDER);\n    }\n',''),
    ('the number of a FIN is not counted','        .wrapping_add(s.len)\n        .wrapping_add((s.flags & tcp::FIN) as u32);','        .wrapping_add(s.len);'),
    ('a server reset is not noted','        if s.seq.wrapping_sub(p.top) < WINDOW {\n            p.bits |= peer::RST;','        if s.seq.wrapping_sub(p.top) < WINDOW {\n            let _ = peer::RST;'),
    ('a second hello of 128 B or more opens','                hello = true;\n                break;','                if len >= 128 {\n                    return open(at + 6);\n                }\n                hello = true;\n                break;'),
    ('a second hello of 256 KB opens','                hello = true;\n                break;','                if at + 7 <= have && byte(raw, at + 6) >= 4 {\n                    return open(at + 7);\n                }\n                hello = true;\n                break;'),
    ('bytes after a long packet pass','(f.gso_size != 0 || f.len > 60)','(f.gso_size != 0)'),
    ('length 0 without GSO passes','if total == 0 && f.gso_size != 0 {','if total == 0 {'),
    ('checksum offset not compared','(start as u32 == l4 && offset == field)','(start as u32 == l4 && (offset == field || offset > 0))'),
    ('checksum start not compared','(start as u32 == l4 && offset == field)','(offset == field && l4 != 1)'),
    ('Multipath TCP not found','        } else if b == 30 {\n            return true;','        } else if b == 31 {\n            return true;'),
    ('a dot at the end counts',"== b'.' as u64 {","== b'!' as u64 {"),
    ('upper case counts in whole blocks','m |= (ascii_lower(byte(hs, at + i * 8 + j) as u8) as u64)','m |= (byte(hs, at + i * 8 + j) as u8 as u64)'),
    ('upper case counts in the last bytes','last |= (ascii_lower(byte(hs, at + blocks * 8 + j) as u8) as u64)','last |= (byte(hs, at + blocks * 8 + j) as u8 as u64)'),
    ('a clock behind counts as a long silence','if seconds > u16::MAX - 64 { 0 } else { seconds }','seconds'),
    ('no ACK passes after the server reset','let over = g.fin != 0 || p.bits & peer::RST != 0;','let over = g.fin != 0;'),
    ('an ACK of what was never sent passes after a reset','s.seq == g.top && reached(p.top, s.ack);','s.seq == g.top;'),
    ('an ACK passes after the guest reset','let over = g.fin != 0 || p.bits & peer::RST != 0;','let over = true;'),
    ('encrypted_server_name is not seen','if kind == 0xfe0d || kind == 0xffce {','if kind == 0xfe0d {'),
    ('any SYN-ACK counts','if s.flags & tcp::ACK == 0 || s.ack != g.start {','if s.flags & tcp::ACK == 0 {'),
    ('a second server number is ignored','            if first != p.first {','            if first != p.first && s.len != 0 {'),
    ('an old reset counts','s.seq.wrapping_sub(p.top) < WINDOW','p.top.wrapping_sub(s.seq).wrapping_add(WINDOW) < 2 * WINDOW'),
    ('every ServerHello may be a retry','        peer::TLS | peer::HELLO\n    }\n}','        peer::TLS\n    }\n}'),
    ('no ServerHello is a retry','    if other == 0 {','    if other == 0 && len == 1 {'),
    ('room is reused before it is acknowledged','} else if (acked || !on(R, rule::ACKED))','} else if (acked || p.bits & peer::TLS != 0)'),
    ('room is never reused','            && have == g.scan as u32\n','            && have == g.scan as u32\n            && have == 1\n'),
    ('data before the start on an open flow','        && (g.phase != phase::FREE || g.scan != 0 || s.seq.wrapping_sub(g.start) < 1 << 31)\n',''),
    ('far data on an open flow goes the short way','        || !near(g, p, s)\n    {','    {'),
]


def cargo(*args):
    r = subprocess.run(["cargo", "+1.100.0", *args, "--release", "--locked", "-p", "sentry-model"], cwd=COPY,
                       env=dict(os.environ, CARGO_TARGET_DIR=TARGET), capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def noticed():
    """what fails, None if nothing does"""
    rc, out = cargo("test", "--no-fail-fast")
    assert "could not compile" not in out, out[-3000:]
    failed = sorted({l.split()[1] for l in out.splitlines() if l.startswith("test ") and l.endswith("FAILED")})
    if failed:
        return "tests: " + ", ".join(failed)
    assert rc == 0, out[-3000:]
    rc, out = cargo("build")
    assert rc == 0, out[-3000:]
    for what in ("frames", "2", "0", "1"):
        try:
            r = subprocess.run([TARGET + "/release/sentry-model", "find", what], capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            continue
        if "VIOLATION" in r.stdout:
            return f"model, {what}: " + r.stdout.split("VIOLATION", 1)[1].strip().replace("\n", " ")[:160]
    return None


shutil.rmtree(COPY, ignore_errors=True)
shutil.copytree(SRC, COPY, ignore=shutil.ignore_patterns("target"))
path = os.path.join(COPY, RULES)
rules, missed = open(path).read(), []
# Written anew: cargo goes by the time of change, and the last run's wrong build would count as this one's.
open(path, "w").write(rules)
rc, out = cargo("test", "--no-fail-fast")
assert rc == 0, "the tests fail without any change:\n" + out[-3000:]
for name, old, new in MUTANTS:
    if sys.argv[1:] and not any(w in name for w in sys.argv[1:]):
        continue
    assert rules.count(old) == 1, f"{name}: found {rules.count(old)} times"
    open(path, "w").write(rules.replace(old, new))
    what = noticed()
    missed += [name] if what is None else []
    print(f"{name}: {what or 'NOBODY NOTICED'}", flush=True)
print(f"{len(missed)} missed")
sys.exit(bool(missed))
