#!/usr/bin/env python3
"""Records what real TLS clients send to a local `openssl s_server`.

capture.py OUT WORKDIR: everything stays on 127.0.0.1. A client that is not
installed or fails is reported on stderr and left out. Lines in OUT:
  # case name            then, in the order seen by a relay between the two:
  c HEX                  bytes from the client
  s N HEX                N bytes from the server, and up to 43 of the first
"""
import os, shutil, socket, subprocess, sys, threading, time

out, work = sys.argv[1], sys.argv[2]
os.makedirs(work, exist_ok=True)
CERT, KEY = f"{work}/cert.pem", f"{work}/key.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", KEY, "-out", CERT, "-days", "30", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,DNS:api.example.com"], check=True, capture_output=True)


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    n = s.getsockname()[1]
    s.close()
    return n


class Relay:
    """Relays one connection after another and keeps each one's log."""

    def __init__(self, to):
        self.to, self.logs = to, []
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                a, _ = self.s.accept()
            except OSError:
                return
            log = []
            self.logs.append(log)
            b = socket.create_connection(("127.0.0.1", self.to))
            for x, y, who in ((a, b, "c"), (b, a, "s")):
                threading.Thread(target=self.pump, args=(x, y, who, log), daemon=True).start()

    @staticmethod
    def pump(x, y, who, log):
        try:
            while d := x.recv(65536):
                log.append((who, d))
                y.sendall(d)
            y.shutdown(socket.SHUT_WR)
        except OSError:
            for s in (x, y):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


SERVERS = {
    "tls13": [],
    "retry": ["-groups", "P-384"],
    "retry-p256": ["-groups", "P-256"],
    "tls12": ["-tls1_2"],
}
env = {**os.environ, "NODE_TLS_REJECT_UNAUTHORIZED": "0", "SSL_CERT_FILE": CERT, "GH_TOKEN": "none",
       "GH_CONFIG_DIR": f"{work}/gh", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
       "UV_CACHE_DIR": f"{work}/uv", "UV_NO_CONFIG": "1", "HOME": work}
PY = """
import socket, ssl, sys
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
c.set_alpn_protocols(["h2", "http/1.1"])
s = c.wrap_socket(socket.create_connection(("127.0.0.1", int(sys.argv[1]))), server_hostname="api.example.com")
s.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n"); s.recv(100)
"""
JS = "require('https').get({host:'127.0.0.1',port:+process.argv[1],servername:'api.example.com'},r=>process.exit()).on('error',()=>process.exit())"
S = ["openssl", "s_client", "-servername", "api.example.com"]


def clients(p, kind):
    at = f"127.0.0.1:{p}"
    sess = f"{work}/{kind}.sess"
    yield "openssl", "api.example.com", S + ["-connect", at, "-ign_eof", "-sess_out", sess]
    yield "openssl-resumed", "api.example.com", S + ["-connect", at, "-sess_in", sess]
    yield "openssl-many-records", "api.example.com", S + ["-connect", at, "-max_send_frag", "512", "-split_send_frag", "512"]
    yield "openssl-chacha", "api.example.com", S + ["-connect", at, "-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305"]
    yield "python", "api.example.com", [sys.executable, "-c", PY, str(p)]
    yield "curl", "api.example.com", ["curl", "-sk", "--resolve", f"api.example.com:{p}:127.0.0.1", f"https://api.example.com:{p}/"]
    yield "node", "api.example.com", ["node", "-e", JS, str(p)]
    yield "go-gh", "localhost", ["gh", "api", f"https://localhost:{p}/"]
    yield "gnutls-git", "api.example.com", ["git", "-c", "http.sslVerify=false", "-c", f"http.curloptResolve=api.example.com:{p}:127.0.0.1",
                                            "ls-remote", f"https://api.example.com:{p}/x"]
    yield "rustls-uv", "localhost", ["uv", "pip", "compile", "--no-config", "--allow-insecure-host", f"localhost:{p}",
                                     "--index-url", f"https://localhost:{p}/simple", f"{work}/req.in"]


open(f"{work}/req.in", "w").write("some-package\n")
with open(out, "w") as f:
    for kind, args in SERVERS.items():
        p = port()
        server = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{p}", "-cert", CERT, "-key", KEY, "-www", "-quiet", *args],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        relay = Relay(p)
        for name, sni, cmd in clients(relay.port, kind):
            if not shutil.which(cmd[0], path=env["PATH"]):
                print(f"{kind}/{name}: not installed", file=sys.stderr)
                continue
            relay.logs.clear()
            try:
                subprocess.run(cmd, env=env, input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=2.5)
            except subprocess.TimeoutExpired:
                print(f"{kind}/{name}: timed out", file=sys.stderr)
            time.sleep(0.2)
            log = relay.logs[0] if relay.logs else []
            if not any(w == "c" for w, _ in log):
                print(f"{kind}/{name}: sent nothing", file=sys.stderr)
                continue
            f.write(f"# {kind}/{name} {sni}\n")
            for who, d in log:
                f.write(f"c {d.hex()}\n" if who == "c" else f"s {len(d)} {d[:43].hex()}\n")
        f.flush()
        server.kill()
