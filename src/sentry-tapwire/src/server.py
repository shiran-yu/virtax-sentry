"""TLS server for the live part: logs the name of every hello OpenSSL reads, answers 200 KB. server.py LOG"""
import os, socket, ssl, subprocess, sys, tempfile, threading

d = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", d + "/k",
                "-out", d + "/c", "-days", "30", "-subj", "/CN=tapwire.test"], check=True, capture_output=True)
log = open(sys.argv[1], "a", buffering=1)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(d + "/c", d + "/k")
ctx.sni_callback = lambda s, name, c: print(name, file=log)

def serve(raw):
    try:
        raw.settimeout(8)
        with ctx.wrap_socket(raw, server_side=True) as s:
            b = b""
            while b"\r\n\r\n" not in b:
                if not (x := s.recv(65536)): return
                b += x
            s.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 200000\r\n\r\n" + os.urandom(200000))
    except OSError: pass

l = socket.create_server(("198.51.100.10", 443), backlog=64)
print("ready", file=log)
while True: threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()
