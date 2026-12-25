"""Record what real TLS clients send first: capture.py GO_CLIENT RUSTLS_CLIENT > hellos.json

Every client runs once per name against a socket on loopback. For the HelloRetryRequest pairs the
socket forwards to `openssl s_server` that only takes P-384, and both directions are kept."""
import json, os, socket, subprocess, sys, tempfile, threading, time

GO, RUSTLS = sys.argv[1:3]
NAMES = ("good.tapwire.test", "evil.tapwire.test")
CLIENTS = {
    "openssl-pq": lambda p, n: ["openssl", "s_client", "-connect", f"127.0.0.1:{p}", "-servername", n],
    "openssl-x25519": lambda p, n: ["openssl", "s_client", "-connect", f"127.0.0.1:{p}", "-servername", n, "-groups", "X25519:P-384"],
    "openssl-tls12": lambda p, n: ["openssl", "s_client", "-connect", f"127.0.0.1:{p}", "-servername", n, "-tls1_2"],
    "curl-pq": lambda p, n: ["curl", "-sk", "-m", "3", "--resolve", f"{n}:{p}:127.0.0.1", f"https://{n}:{p}/"],
    "curl-x25519": lambda p, n: ["curl", "-sk", "-m", "3", "--curves", "X25519:P-384", "--resolve", f"{n}:{p}:127.0.0.1", f"https://{n}:{p}/"],
    "go-pq": lambda p, n: [GO, f"127.0.0.1:{p}", n],
    "go-x25519": lambda p, n: [GO, f"127.0.0.1:{p}", n, "x25519"],
    "rustls-pq": lambda p, n: [RUSTLS, f"127.0.0.1:{p}", n],
    "rustls-x25519": lambda p, n: [RUSTLS, f"127.0.0.1:{p}", n, "x25519"],
}
# rustls shuffles its extensions, so one hello says little about it
TIMES = {"rustls-pq": 6, "rustls-x25519": 3}

def records(b):
    """(type, whole record) for each complete record in b"""
    out = []
    while len(b) >= 5 and len(b) >= 5 + int.from_bytes(b[3:5], "big"):
        n = 5 + int.from_bytes(b[3:5], "big"); out.append((b[0], b[:n])); b = b[n:]
    return out

def run(cmd):
    return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def listen():
    s = socket.create_server(("127.0.0.1", 0)); s.settimeout(10); return s, s.getsockname()[1]

def first(cmd, name):
    s, port = listen(); p = run(cmd(port, name)); c, _ = s.accept(); c.settimeout(5); b = b""
    while not records(b): b += c.recv(65536)
    c.close(); s.close(); p.kill(); p.wait()
    assert len(records(b)[0][1]) == len(b), "bytes behind the first record"
    return b

def retry(cmd, name, server):
    s, port = listen(); p = run(cmd(port, name)); c, _ = s.accept()
    up = socket.create_connection(("127.0.0.1", server)); sent, back = [], []
    def pump(a, b, log):
        try:
            while d := a.recv(65536): log.append((time.monotonic(), d)); b.sendall(d)
        except OSError: pass
    ts = [threading.Thread(target=pump, args=x, daemon=True) for x in ((c, up, sent), (up, c, back))]
    for t in ts: t.start()
    time.sleep(1.0); c.shutdown(2); up.shutdown(2); s.close(); p.kill(); p.wait()
    client, srv = b"".join(d for _, d in sent), b"".join(d for _, d in back)
    r = records(client); hello = r[0][1]; second = b""
    for kind, rec in r[1:]:
        second += rec
        if kind == 0x16: break
    assert second and rec[5] == 1, f"no second hello: {cmd(0, name)} {[(k, len(x)) for k, x in r]} {srv[:80].hex()}"
    answer = b""
    for kind, rec in records(srv):
        if answer and kind != 0x14: break
        answer += rec
    return hello, answer, second

def main():
    d = tempfile.mkdtemp(); key, crt = d + "/k", d + "/c"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", crt,
                    "-days", "30", "-subj", "/CN=tapwire.test"], check=True, capture_output=True)
    s, server = listen(); s.close()
    srv = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{server}", "-key", key, "-cert", crt, "-groups", "P-384", "-www"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5); out = []
    try:
        for client, cmd in CLIENTS.items():
            for name in NAMES:
                for turn in range(TIMES.get(client, 1)):
                    out.append({"client": client, "turn": turn, "name": name, "hello": first(cmd, name).hex()})
                if client in ("openssl-x25519", "go-x25519", "rustls-x25519", "openssl-pq"):  # the others get no HelloRetryRequest from this server
                    h, a, second = retry(cmd, name, server)
                    out.append({"client": client, "turn": 0, "name": name, "hello": h.hex(), "retry": a.hex(), "second": second.hex()})
    finally: srv.kill(); srv.wait()
    print("[\n" + ",\n".join(json.dumps(x) for x in out) + "\n]")

main()
