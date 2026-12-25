#!/usr/bin/env python3
"""atomics.py OBJECT: fails if a program of the BPF object holds an atomic operation that does not return the
old value. With AtomicOrdering::Relaxed the compiler emits the plain add and hands back a wrong old value."""
import struct, sys

elf = open(sys.argv[1], "rb").read()
at, = struct.unpack_from("<Q", elf, 40)
size, count, names = struct.unpack_from("<HHH", elf, 58)
sections = [struct.unpack_from("<IIQQQQ", elf, at + i * size) for i in range(count)]
found, plain = 0, []
for name, kind, flags, _, start, length in sections:
    if kind != 1 or not flags & 4:   # PROGBITS, EXECINSTR
        continue
    n = sections[names][4] + name
    code, i = elf[start:start + length], 0
    while i < length:
        op, _, _, imm = struct.unpack_from("<BBhi", code, i)
        if op in (0xc3, 0xdb):   # STX | ATOMIC, 32 and 64 bits
            found += 1
            if not imm & 1:   # BPF_FETCH
                plain.append(f"{elf[n:elf.index(0, n)].decode()}+{i // 8}")
        i += 16 if op == 0x18 else 8   # a 64-bit constant takes two slots
print(f"{found} atomic operations, {len(plain)} without the old value: {plain}")
sys.exit(bool(plain) or not found)
