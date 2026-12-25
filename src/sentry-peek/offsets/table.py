#!/usr/bin/env python3
"""Writes src/table.rs. usage: table.py bzImage offsets.s > src/table.rs

Addresses come from the shipped image's own kallsyms. Offsets come from a compile of offsets.c with the same source,
configuration and compiler, and are then held against that image: its first task, first files and first pid
namespace are laid out in its data, so an offset table for another kernel does not get past here.
"""
import re, struct, sys
from image import Image

image = Image(sys.argv[1])
offsets = {n: int(v) for n, v in re.findall(r'\.ascii\s+"->(\w+) \$?(-?\d+) ', open(sys.argv[2]).read())}
names = ["_text", "linux_banner", "init_top_pgt", "level4_kernel_pgt", "level3_kernel_pgt", "init_task", "socket_file_ops", "tcp_hashinfo", "udp_table", "init_net", "init_user_ns"]
symbols = {n.strip("_"): image.symbol(n) for n in names}

u64 = lambda va: struct.unpack("<Q", image.at(va, 8))[0]
u32 = lambda va: struct.unpack("<I", image.at(va, 4))[0]
task, files, o = image.symbol("init_task"), image.symbol("init_files"), offsets
signals, thread = image.symbol("init_signals"), task + o["TASK_THREAD_NODE"]
held = {
    "name": image.at(task + o["TASK_COMM"], 8) == b"swapper\0",
    "tasks": u64(task + o["TASK_TASKS"]) == u64(task + o["TASK_TASKS"] + 8) == task + o["TASK_TASKS"],
    "leader": u64(task + o["TASK_GROUP_LEADER"]) == task,
    "parent": u64(task + o["TASK_REAL_PARENT"]) == task,
    "signal": u64(task + o["TASK_SIGNAL"]) == signals,
    "threads": u64(signals + o["SIGNAL_THREADS"]) == thread and u64(thread) == signals + o["SIGNAL_THREADS"],
    "files": u64(task + o["TASK_FILES"]) == files,
    "pid": u64(task + o["TASK_THREAD_PID"]) == image.symbol("init_struct_pid"),
    "user": u32(u64(task + o["TASK_CRED"]) + o["CRED_UID"]) == 0 and u64(u64(task + o["TASK_CRED"]) + o["CRED_USER_NS"]) == image.symbol("init_user_ns"),
    "flags": u32(task + o["TASK_FLAGS"]) & o["FLAG_KTHREAD"] != 0,
    "table of files": files < u64(files + o["FILES_FDT"]) < files + 1024,
    "files at first": u32(u64(files + o["FILES_FDT"]) + o["FDT_MAX"]) == 64,
    "fd": files < u64(u64(files + o["FILES_FDT"]) + o["FDT_FD"]) < files + 1024,
}
wrong = [name for name, fits in held.items() if not fits]
print(f"{len(held) - len(wrong)} of {len(held)} checks against the image hold; wrong: {wrong}", file=sys.stderr)
if wrong:
    sys.exit(1)

banner = image.at(image.symbol("linux_banner"), 512).split(b"\0")[0].decode()
literal = banner.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
print(f"""//! Written by offsets/table.py for one kernel image. Do not edit.
//! bzImage sha256 {image.sha256} (upstream's pin in guest/linux/sums)

pub const BANNER: &str = "{literal}";
pub const BUILD_ID: [u8; 20] = [{", ".join(f"0x{b:02x}" for b in bytes.fromhex(image.build_id))}];

/// Link-time addresses.
pub mod at {{
    pub const BUILD_ID: u64 = {image.build_id_at:#x};""")
for name, value in symbols.items():
    print(f"    pub const {name.upper()}: u64 = {value:#x};")
print("}\n\n/// Offsets and sizes, in bytes.\npub mod of {")
for name, value in offsets.items():
    print(f"    pub const {name}: u64 = {value};")
print("}")
