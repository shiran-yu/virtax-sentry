"""Raw bpf(2) on pinned maps."""
import ctypes, os, struct

libc = ctypes.CDLL(None, use_errno=True)


def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr, 128)
    r = libc.syscall(321, cmd, buf, 128)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), f"bpf command {cmd}")
    return r


class Map:
    def __init__(self, path):
        name = ctypes.create_string_buffer(path.encode())
        self.fd = bpf(7, struct.pack("<QII", ctypes.addressof(name), 0, 0))

    def _elem(self, cmd, key, value=None):
        k = ctypes.create_string_buffer(key, len(key))
        v = ctypes.addressof(value) if value is not None else 0
        bpf(cmd, struct.pack("<IIQQQ", self.fd, 0, ctypes.addressof(k), v, 0))

    def get(self, key, size):
        v = ctypes.create_string_buffer(size)
        self._elem(1, key, v)
        return v.raw

    def set(self, key, value):
        self._elem(2, key, ctypes.create_string_buffer(value, len(value)))

    def delete(self, key):
        self._elem(3, key)


def hash_of_u32(entries):
    """A new BPF_MAP_TYPE_HASH from u32 to 4 bytes."""
    return bpf(0, struct.pack("<IIIII", 1, 4, 4, entries, 0))


def pin(fd, path):
    name = ctypes.create_string_buffer(path.encode())
    bpf(6, struct.pack("<QII", ctypes.addressof(name), fd, 0))


def run_first(ifindex, verdict):
    """Puts a classifier that only returns `verdict` ahead of all others on the device's tcx ingress."""
    code = ctypes.create_string_buffer(struct.pack("<BBhiBBhi", 0xB7, 0, 0, verdict, 0x95, 0, 0, 0))
    gpl = ctypes.create_string_buffer(b"GPL")
    fd = bpf(5, struct.pack("<IIQQ", 3, 2, ctypes.addressof(code), ctypes.addressof(gpl)))
    bpf(8, struct.pack("<IIIIIIQ", ifindex, fd, 46, 1 << 3, 0, 0, 0)); os.close(fd)


def run(prog_id, frame, mark=0, came_by=0, repeat=1):
    """BPF_PROG_TEST_RUN of a classifier: verdict, mark afterwards, ns per run."""
    fd = bpf(13, struct.pack("<I", prog_id))
    data = ctypes.create_string_buffer(frame, len(frame))
    skb = bytearray(192)
    struct.pack_into("<I", skb, 8, mark); struct.pack_into("<I", skb, 36, came_by)
    ctx, out = ctypes.create_string_buffer(bytes(skb), 192), ctypes.create_string_buffer(192)
    at = ctypes.addressof
    attr = ctypes.create_string_buffer(struct.pack("<IIIIQQIIIIQQIII", fd, 0, len(frame), 0, at(data), 0, repeat, 0,
                                                   192, 192, at(ctx), at(out), 0, 0, 0), 128)
    r = libc.syscall(321, 10, attr, 128)
    e = ctypes.get_errno(); os.close(fd)
    if r < 0: raise OSError(e, os.strerror(e), "test run")
    return struct.unpack_from("<i", attr.raw, 4)[0], struct.unpack_from("<I", out.raw, 8)[0], struct.unpack_from("<I", attr.raw, 36)[0]
