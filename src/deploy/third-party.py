#!/usr/bin/env python3
"""Prints the licences of everything that is linked into the released programs: third-party.py CARGO_TOML[:PACKAGE,PACKAGE...] ...
Without packages all members count. Only normal dependencies on Linux, x86-64: build scripts and what they use stay out of the programs, and none of
these compiles C. A crate without a licence file is named, and the exit code is 1. Needs the nightly of build-all.sh, whose rust-src has the notices."""
import json, pathlib, re, subprocess, sys

# What the toolchain links in, which cargo does not list.
TOOLCHAIN = """Rust standard library (MIT OR Apache-2.0), in every static binary, and its core in sentry-ebpf. Copyright (c) The Rust Project Contributors.
  What it is made of: below as "std:". The Unicode tables in core: Unicode-3.0, text below under unicode-ident.
compiler-builtins with libm (MIT AND Apache-2.0 WITH LLVM-exception), in every static binary and in sentry-ebpf. Texts below.
LLVM libunwind (Apache-2.0 WITH LLVM-exception), in every static binary. Text below.
musl libc (MIT), in every static binary. Copyright (c) 2005-2020 Rich Felker, et al. The text of the MIT licence is below, also under libm."""
STD = ["library/compiler-builtins", "library/compiler-builtins/libm", "library/backtrace", "library/stdarch", "library/portable-simd", "src/llvm-project/libunwind"]
STD += [f"library/vendor/{c}-[0-9]*" for c in "addr2line adler2 cfg-if gimli hashbrown libc memchr miniz_oxide object rustc-demangle".split()]     # std's on Linux
FILES = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.I)
found, texts, bare = {}, {}, []
for arg in sys.argv[1:]:
    manifest, _, names = arg.partition(":"); m = json.loads(subprocess.run(["cargo", "+1.100.0", "metadata", "--format-version", "1", "--locked", "--filter-platform", "x86_64-unknown-linux-musl", "--manifest-path", manifest], stdout=subprocess.PIPE, check=True).stdout)
    nodes = {n["id"]: n for n in m["resolve"]["nodes"]}; by = {p["id"]: p for p in m["packages"]}; todo = [i for i in m["workspace_members"] if not names or by[i]["name"] in names.split(",")]
    if names and len(todo) != len(names.split(",")): sys.exit(f"{manifest}: not all of {names} are members")
    seen = set()
    while todo:
        i = todo.pop()
        if i in seen: continue
        seen.add(i); todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
        if by[i]["source"]: found[i] = by[i]
print("Third-party code in the released programs of virtax-sentry\n\n" + TOOLCHAIN + "\n")
def files_of(p): return sorted(f for f in pathlib.Path(p["manifest_path"]).parent.iterdir() if f.is_file() and FILES.match(f.name))
def add(f, user): texts.setdefault(re.sub(r"\s+", " ", f.read_text(errors="replace")).strip(), [f.read_text(errors="replace").strip(), []])[1].append(user)


for p in sorted(found.values(), key=lambda p: (p["name"], p["version"])):
    same = (q for q in found.values() if p["repository"] and q["repository"] == p["repository"] and q["license"] == p["license"])
    files = files_of(p) or next(filter(None, map(files_of, same)), [])     # some crates leave the file out that their repository has
    who = ", ".join(re.sub(r" *<[^>]*>", "", a) for a in p["authors"])
    print(f"{p['name']} {p['version']}: {p['license'] or 'see its licence file'}" + (f". {who}" if who else "") + (f". {p['repository']}" if p["repository"] else ""))
    if not files: bare.append(f"{p['name']} {p['version']} ({p['license']})")
    for f in files: add(f, f"{p['name']} {p['version']}")
rust = pathlib.Path(subprocess.run(["rustc", "+nightly-2026-11-26", "--print", "sysroot"], stdout=subprocess.PIPE, text=True, check=True).stdout.strip(), "lib/rustlib/src/rust")
for d in STD:
    [d] = rust.glob(d); files = files_of({"manifest_path": d / "Cargo.toml"})
    if not files: bare.append("std: " + d.name)
    for f in files: add(f, "std: " + d.name)
for text, users in texts.values(): print("\n" + "=" * 78 + "\n" + ", ".join(users) + "\n" + "-" * 78 + "\n" + text)
if bare: print("no licence file in the crate: " + ", ".join(bare), file=sys.stderr); sys.exit(1)
