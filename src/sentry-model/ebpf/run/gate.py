"""What the scripts here share: bpf(2), the gate's maps, frames."""
import ctypes, json, os, socket, struct, subprocess, sys

libc = ctypes.CDLL(None, use_errno=True)
PINS = sys.argv[1]
SIZE = {"flow": 80, "buffer": 8096, "node": 40, "grant": 64}
FOREVER = (1 << 64) - 1
NEXT, DROP = -1, 2


def bpf(cmd, attr):
    b = ctypes.create_string_buffer(attr, max(len(attr), 128))
    r = libc.syscall(321, cmd, b, len(b))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), f"bpf {cmd}")
    return r, b.raw


def get(name):
    n = ctypes.create_string_buffer(f"{PINS}/{name}".encode())
    return bpf(7, struct.pack("<QII", ctypes.addressof(n), 0, 0))[0]


def lookup(fd, key, size):
    k, v = ctypes.create_string_buffer(key, len(key)), ctypes.create_string_buffer(size)
    try:
        bpf(1, struct.pack("<IIQQQ", fd, 0, ctypes.addressof(k), ctypes.addressof(v), 0))
    except FileNotFoundError:
        return None
    return v.raw


def update(fd, key, value):
    k, v = ctypes.create_string_buffer(key, len(key)), ctypes.create_string_buffer(value, len(value))
    bpf(2, struct.pack("<IIQQQ", fd, 0, ctypes.addressof(k), ctypes.addressof(v), 0))


def delete(fd, key):
    k = ctypes.create_string_buffer(key, len(key))
    try:
        bpf(3, struct.pack("<IIQQQ", fd, 0, ctypes.addressof(k), 0, 0))
    except FileNotFoundError:
        pass


def ready(fd, frame, repeat=1):
    """a call that does nothing but the run: return value, nanoseconds, frame afterwards"""
    i, o = ctypes.create_string_buffer(frame, len(frame)), ctypes.create_string_buffer(65536)
    a = struct.pack("<IIIIQQIIIIQQIIII", fd, 0, len(frame), 65536, ctypes.addressof(i), ctypes.addressof(o),
                    repeat, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    b = ctypes.create_string_buffer(a, 128)

    def go():
        if libc.syscall(321, 10, b, 128) < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e), "test run")
        f = struct.unpack("<IIIIQQIIIIQQIIII", b.raw[:80])
        return ctypes.c_int32(f[1]).value, f[7], o.raw[:f[3]]
    go.keep = i
    return go


def run(*a):
    return ready(*a)()


def skb_at():
    """`SkbAt`, from the running kernel's BTF"""
    raw = subprocess.run(["bpftool", "-j", "btf", "dump", "file", "/sys/kernel/btf/vmlinux"], capture_output=True).stdout
    types = {t["id"]: t for t in json.loads(raw)["types"]}
    at = {}

    def walk(t, base):
        for m in t.get("members", []):
            here = base + m["bits_offset"]
            if m["name"] in ("(anon)", "", "headers"):
                walk(types[m["type_id"]], here)
            else:
                at.setdefault(m["name"], here)

    walk(next(t for t in types.values() if t["kind"] == "STRUCT" and t["name"] == "sk_buff"), 0)
    byte = lambda n: at[n] // 8
    return struct.pack("<HHHHHBB", byte("head"), byte("data"), byte("csum_start"), byte("csum_offset"),
                       byte("ip_summed"), at["ip_summed"] % 8, 0)


Z, VID = bytes(4), 1
flows, buffers, grants, said = (get(n) for n in ("SENTRY_FLOWS", "SENTRY_HELLO", "SENTRY_GRANTS", "SAID"))
guest, server = get("from_guest"), get("from_server")


def setup(skb=None):
    update(get("SENTRY_JUMP"), Z, struct.pack("<I", get("sentry_hello")))
    update(get("SENTRY_HASH_KEY"), Z, struct.pack("<QQ", 7, 9))
    update(get("SENTRY_NODE"), Z, bytes(28) + (skb_at() if skb is None else skb))


def grant(ip, name_hash, until=FOREVER):
    update(grants, struct.pack("<II", VID, ip), struct.pack("<QQ", name_hash, until) + bytes(48))


def flow_key(ip=0, sport=40000, dport=443):
    return struct.pack("<IIHHB3x", VID, ip, sport, dport, 6)


def reason():
    return struct.unpack("<I", lookup(said, Z, 4))[0]


def slots():
    """slots of this machine that are taken"""
    return [i for i in range(64) if lookup(buffers, struct.pack("<II", VID, i), SIZE["buffer"])]


def forget(key):
    """drops the flow and its buffer, as sentryd's sweep does"""
    for i in range(64):
        if (lookup(buffers, struct.pack("<II", VID, i), SIZE["buffer"]) or b"")[:16] == key:
            delete(buffers, struct.pack("<II", VID, i))
    delete(flows, key)


def tcp(seq, ack, flags, payload, sport=40000, dport=443, check=0, src=bytes(4), dst=bytes(4), now=0, options=b""):
    t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, 5 + len(options) // 4 << 4, flags, 65535, check, 0)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 40 + len(options) + len(payload), now, 0x4000, 64, 6, 0) + src + dst
    return bytes(12) + b"\x08\0" + ip + t + options + payload


def siphash(data, k0=7, k1=9):
    m64, rot = FOREVER, lambda x, b: (x << b | x >> 64 - b) & FOREVER
    v = [k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573]

    def rounds(n):
        for _ in range(n):
            v[0] = v[0] + v[1] & m64; v[1] = rot(v[1], 13) ^ v[0]; v[0] = rot(v[0], 32)
            v[2] = v[2] + v[3] & m64; v[3] = rot(v[3], 16) ^ v[2]
            v[0] = v[0] + v[3] & m64; v[3] = rot(v[3], 21) ^ v[0]
            v[2] = v[2] + v[1] & m64; v[1] = rot(v[1], 17) ^ v[2]; v[2] = rot(v[2], 32)

    whole = data + bytes(-(len(data) + 1) % 8) + bytes([len(data) & 255])
    for i in range(0, len(whole), 8):
        m = int.from_bytes(whole[i:i + 8], "little")
        v[3] ^= m; rounds(2); v[0] ^= m
    v[2] ^= 255; rounds(4)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def hello(name, size=0):
    """a ClientHello record, filled up to `size` bytes"""
    ext = lambda kind, b: struct.pack("!HH", kind, len(b)) + b
    exts = ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    fixed = 5 + 4 + 34 + 1 + 4 + 2 + 2
    if size:
        exts += ext(0x7777, bytes(size - fixed - len(exts) - 4))
    body = b"\3\3" + b"R" * 32 + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack("!H", len(exts)) + exts
    m = b"\1" + len(body).to_bytes(3, "big") + body
    return b"\x16\3\3" + struct.pack("!H", len(m)) + m
