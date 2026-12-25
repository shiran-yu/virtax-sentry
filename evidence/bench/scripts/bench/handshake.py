"""In a machine: handshake.py COUNT RESOLVER. New connections one after the other; milliseconds until connected and until the handshake is done."""
import json, socket, ssl, sys, time
def lookup(resolver, name, timeout=1):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout); s.connect((resolver, 53))
        s.send(b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1")
        m = s.recv(1500)
        if m[3] & 15 or m[6:8] == b"\0\0": raise OSError("no address")
        return socket.inet_ntoa(m[-4:])
if __name__ == "__main__":
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE   # our own certificate
    address, tcp, tls, failed = lookup(sys.argv[2], "example.com"), [], [], 0
    for _ in range(int(sys.argv[1])):
        t = time.perf_counter()
        try:
            with socket.create_connection((address, 443), timeout=3) as c:
                a = time.perf_counter()
                with ctx.wrap_socket(c, server_hostname="example.com") as s:
                    b = time.perf_counter(); s.sendall(b"handshake"); s.recv(2)
            tcp.append(round((a - t) * 1e3, 3)); tls.append(round((b - t) * 1e3, 3))
        except OSError: failed += 1
    print(json.dumps(dict(tcp_ms=tcp, tls_ms=tls, failed=failed)))
