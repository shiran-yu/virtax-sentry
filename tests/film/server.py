"""Outside the node, in the namespace `out`: server.py LOG CERT KEY
443: TLS for any name. One line for every name OpenSSL reads in a hello, so a connection with two hellos gives two lines,
and one for every body read to its end. Takes P-384 only, so a client that offers another key share is asked to try again.
1.1.1.1 and 8.8.8.8 port 53: a resolver that knows two names, both at 192.88.99.4, and no others.
80 at 198.51.100.2 answers any request; 9999/udp and 7777/tcp take what no policy allows. Bytes and probes are counted by nftables, not here."""
import socket, ssl, sys, threading, time

LOG = open(sys.argv[1], "a", buffering=1)
def say(*a): LOG.write(f"{time.time():.3f} " + " ".join(map(str, a)) + "\n")


def serve(c, peer):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(*sys.argv[2:4]); ctx.set_ecdh_curve("secp384r1"); ctx.num_tickets = 0
    ctx.sni_callback = lambda sock, name, _: say("name", *peer, name)
    try:
        c.settimeout(5)
        with ctx.wrap_socket(c, server_side=True) as s:
            got = b""
            while b"\r\n\r\n" not in got and (d := s.recv(1 << 16)): got += d
            head, _, body = got.partition(b"\r\n\r\n"); left = int(head.split(b"Content-Length: ")[1].split(b"\r")[0]) - len(body); n = len(body)
            while left > 0 and (d := s.recv(1 << 16)): left -= len(d); n += len(d)
            say("body", *peer, n); s.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
    except (OSError, IndexError, ValueError) as e: say("end", *peer, type(e).__name__)


def drain():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("", 9999))
    while True: u.recv(2048)


def resolve(address):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((address, 53))
    while True:
        q, peer = u.recvfrom(2048); end = q.find(b"\0", 12) + 5
        if len(q) < 17 or end < 17: continue
        labels, i = [], 12
        while q[i]: labels.append(q[i + 1:i + 1 + q[i]].decode("latin1").lower()); i += 1 + q[i]
        known = ".".join(labels) in ("store.example", "drop.example"); a = known and q[end - 4:end] == b"\0\x01\0\x01"
        answer = b"\xc0\x0c\0\x01\0\x01" + (60).to_bytes(4, "big") + b"\0\x04" + socket.inet_aton("192.88.99.4") if a else b""
        u.sendto(q[:2] + (b"\x81\x80" if known else b"\x81\x83") + b"\0\x01" + (b"\0\x01" if a else b"\0\0") + bytes(4) + q[12:end] + answer, peer)


def denied():     # the ordinary web server that no policy of the film names
    s = socket.create_server(("198.51.100.2", 80))
    while True:
        c, _ = s.accept()
        try: c.settimeout(2); c.recv(2048); c.sendall(b"HTTP/1.0 200 OK\r\n\r\nyou reached the denied host\n")
        except OSError: pass
        c.close()


for a in ("1.1.1.1", "8.8.8.8"): threading.Thread(target=resolve, args=(a,), daemon=True).start()
threading.Thread(target=drain, daemon=True).start(); threading.Thread(target=denied, daemon=True).start(); other = socket.create_server(("", 7777))
l = socket.create_server(("", 443), backlog=256); say("ready")
while True: threading.Thread(target=serve, args=l.accept(), daemon=True).start()
