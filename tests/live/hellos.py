"""Which names went out in a whole ClientHello? hellos.py CAPTURE ADDRESS ; reads a tcpdump of the outside, full packets.
Puts every flow to ADDRESS:443 together twice, once with the first and once with the last version of a byte, and prints per name
the flows in which a server could have read it. Shares no code with sentry."""
import collections, json, socket, struct, sys
import ledger


def name(stream):
    """The server_name of the first ClientHello; "" if it has none, None if the hello is not whole."""
    body, at = b"", 0
    while at + 5 <= len(stream):
        kind, size = stream[at], int.from_bytes(stream[at + 3:at + 5], "big")
        if kind == 0x16:
            body += stream[at + 5:at + 5 + size]
            if len(body) >= 4 and len(body) >= 4 + int.from_bytes(body[1:4], "big"): break
        elif kind not in (0x14, 0x15): return None
        at += 5 + size
    else: return None
    if len(body) < 4 or body[0] != 1 or len(body) < 4 + int.from_bytes(body[1:4], "big"): return None
    i = 4 + 34; i += 1 + body[i]; i += 2 + int.from_bytes(body[i:i + 2], "big"); i += 1 + body[i]
    end = i + 2 + int.from_bytes(body[i:i + 2], "big"); i += 2
    while i + 4 <= end:
        kind, size = struct.unpack_from("!HH", body, i); i += 4
        if kind == 0: return body[i + 5:i + 5 + int.from_bytes(body[i + 3:i + 5], "big")].decode("latin1")
        i += size
    return ""


def flows(path, to):
    """(client, port, ISN) -> [(offset, bytes)] in the order of arrival. IP fragments are put together first."""
    out, isn, parts = collections.defaultdict(list), {}, {}
    for _, _, _, ip, _ in ledger.packets(path):
        if ip[0] >> 4 != 4 or ip[9] != 6 or ip[16:20] != socket.inet_aton(to): continue
        h = (ip[0] & 15) * 4; body = ip[h:int.from_bytes(ip[2:4], "big")]; frag = int.from_bytes(ip[6:8], "big")
        if frag & 0x3fff:
            key = ip[12:16] + ip[4:6]; have = parts.setdefault(key, {}); have[(frag & 0x1fff) * 8] = (body, not frag & 0x2000)
            whole, more = b"", True
            while more and len(whole) in have: p, end = have[len(whole)]; whole += p; more = not end
            if more: continue
            body = whole; del parts[key]
        if len(body) < 20: continue
        port, dport, seq = struct.unpack_from("!HHI", body); src = socket.inet_ntoa(ip[12:16])
        if dport != 443: continue
        if body[13] & 2: isn[src, port] = seq
        if (src, port) not in isn and len(body) <= (body[12] >> 4) * 4: continue     # the end of a connection from before the capture
        if (src, port) not in isn: raise SystemExit(f"flow {src}:{port} without its SYN: the capture began too late")
        start = isn[src, port]; data = body[(body[12] >> 4) * 4:]
        out[src, port, start]     # also a flow without data is one
        if data: out[src, port, start].append(((seq - start - 1 + (body[13] & 2 > 0) + 2**31) % 2**32 - 2**31, data))
    return out


def read(pieces):
    """Every name a server could have read."""
    found = set()
    for order in (pieces, pieces[::-1]):
        stream = {}
        for at, data in order:
            for i, b in enumerate(data[:16384], at): stream.setdefault(i, b)
        n = 0
        while n in stream: n += 1
        if (x := name(bytes(stream[i] for i in range(n)))) is not None: found.add(x)
    return found


if __name__ == "__main__":
    there = flows(*sys.argv[1:3]); names = collections.Counter(n for p in there.values() for n in read(p))
    print(json.dumps(dict(flows=len(there), names=names)))
