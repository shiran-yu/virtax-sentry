#!/usr/bin/env python3
"""Reads what the shipped guest kernel says about itself: its sha256, build id, banner and its own kallsyms.

usage: image.py bzImage [name ...]   prints JSON; with names, only those symbols (link-time addresses)
"""
import bisect, hashlib, json, re, struct, sys, zlib


class Image:
    def __init__(self, path):
        raw = open(path, "rb").read()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        setup = (raw[0x1F1] or 4) + 1
        offset, length = struct.unpack_from("<II", raw, 0x248)
        payload = raw[setup * 512 + offset :][:length]
        if payload[:2] != b"\x1f\x8b":
            sys.exit("the kernel's payload is not gzip")
        self.elf = zlib.decompressobj(31).decompress(payload)
        e = self.elf
        phoff = struct.unpack_from("<Q", e, 32)[0]
        self.loads = []
        for i in range(struct.unpack_from("<H", e, 56)[0]):
            kind, _, off, va, pa, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", e, phoff + i * 56)
            if kind == 1:
                self.loads.append((va, pa, off, filesz, memsz))
            if kind == 4:  # the kernel's own note: the vdso inside it has a build id too
                note = re.compile(rb"\x04\0\0\0\x14\0\0\0\x03\0\0\0GNU\0(.{20})", re.S).search(e, off, off + filesz)
        self.build_id_at, self.build_id = self.va(note.start(1)), note.group(1).hex()
        self.symbols = self.kallsyms()

    def va(self, offset):
        return next(va + offset - off for va, _, off, size, _ in self.loads if off <= offset < off + size)

    def at(self, va, size):
        return next(self.elf[off + va - v :][:size] for v, _, off, filesz, _ in self.loads if v <= va < v + filesz)

    def kallsyms(self):
        """The layout is that of scripts/kallsyms.c in 6.18: names, markers, token table and index, offsets, base."""
        e, digits = self.elf, b"".join(b"%d\0" % d for d in range(10))
        for hit in re.finditer(re.escape(digits), e):
            # The table's 256 strings start '0' strings before the digit 0; its index of u16 follows, 8-aligned.
            start = hit.start()
            for _ in range(ord("0")):
                start = e.rfind(b"\0", 0, start - 1) + 1
            index = start
            starts = []
            for _ in range(256):
                starts.append(index - start)
                index = e.index(b"\0", index) + 1
            index = (index + 7) & ~7
            # Padding before the table may be taken for empty strings.
            for lead in range(8):
                got = struct.unpack_from("<256H", e, index)
                if [s - starts[0] for s in got] == [s - starts[0] for s in starts] and got[0] == 0:
                    return self.names(start, starts, (index + 512 + 7) & ~7)
        sys.exit("no kallsyms in this kernel")

    def names(self, table, starts, offsets):
        e = self.elf
        tokens = [e[table + s : e.index(b"\0", table + s)] for s in starts]
        base = struct.pack("<Q", self.loads[0][0])
        at = offsets
        while e[at : at + 8] != base:
            at += 8
        most = (at - offsets) // 4
        # kallsyms_num_syms lies before the names; its value is what fits before the base.
        for count in (most, most - 1):
            first = e.rfind(struct.pack("<I", count) + b"\0\0\0\0", 0, table)
            if first < 0:
                continue
            p, found = first + 8, []
            for i in range(count):
                size = e[p]; p += 1
                if size & 0x80:
                    size = (size & 0x7F) | (e[p] << 7); p += 1
                found.append(b"".join(tokens[c] for c in e[p : p + size]).decode()); p += size
            values = struct.unpack_from("<%dI" % count, e, offsets)
            if list(values) == sorted(values) and p <= table:
                out = {}
                for name, value in zip(found, values):
                    out.setdefault(name[1:], []).append(self.loads[0][0] + value)
                return out
        sys.exit("the kallsyms do not read")

    def symbol(self, name):
        found = self.symbols.get(name, [])
        if len(found) != 1:
            sys.exit(f"{name}: {len(found)} symbols of this name")
        return found[0]


if __name__ == "__main__":
    image = Image(sys.argv[1])
    banner = image.symbol("linux_banner")
    print(json.dumps({
        "sha256": image.sha256, "build_id": image.build_id, "symbols": len(image.symbols),
        "banner": image.at(banner, 512).split(b"\0")[0].decode(),
        "at": {n: hex(image.symbol(n)) for n in sys.argv[2:]},
    }, indent=1))
