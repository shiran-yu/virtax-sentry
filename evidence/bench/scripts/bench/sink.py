"""Outside the node, port 443: writes down what each read holds. Once a name has arrived it answers, whatever the name, as a TLS server
that asks for another hello (RFC 8446, 4.1.3): only after that may a second hello follow, so sentry has to judge it by its name."""
import hashlib, re, selectors, socket, sys, time
ANSWER = b"\x16\x03\x03\0\x2b\x02\0\0\x27\x03\x03" + hashlib.sha256(b"HelloRetryRequest").digest() + bytes(5)
log = open(sys.argv[2], "a", buffering=1); sel = selectors.DefaultSelector()
front = socket.create_server((sys.argv[1], 443), backlog=512); sel.register(front, 1)
while True:
    for key, _ in sel.select():
        s = key.fileobj
        try:
            if s is front:
                c, peer = s.accept(); c.setblocking(False); sel.register(c, 1, [peer, b""]); continue
            data = s.recv(1 << 16); key.data[1] = (key.data[1] + data)[-8192:]
            if not data: sel.unregister(s); s.close(); continue
            names = sorted({n.decode() for n in re.findall(rb"d\d+\.denied\.test|example\.com", key.data[1])})
            log.write(f"{time.time():.6f} {key.data[0][1]} {len(data)} {' '.join(names) or '-'}\n")
            if names: s.send(ANSWER)
        except OSError as e:
            log.write(f"{time.time():.6f} error {e}\n")
            if s is not front: sel.unregister(s); s.close()
