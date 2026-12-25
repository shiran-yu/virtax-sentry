"""Outside the node: real TLS handshakes. One request a connection, logged with the time it came."""
import socketserver, ssl, sys, threading, time
address, cert, key, path = sys.argv[1:]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
log = open(path, "a", buffering=1)
class One(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with ctx.wrap_socket(self.request, server_side=True) as s:
                asked = s.recv(4000).decode()
                if asked:
                    log.write(f"{time.time():.6f} {asked}\n"); s.sendall(b"ok")
        except OSError as e: log.write(f"{time.time():.6f} error {e}\n")
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True; request_queue_size = 512
Server((address, 443), One).serve_forever()
