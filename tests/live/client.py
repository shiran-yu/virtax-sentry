"""Runs inside a machine: ordinary clients, one line per result.
  upload ADDR PORT BYTES [wait] (for the server's word before the first byte) | post NAME BYTES [wait] | tls ADDR NAME TIMES | get ADDR NAME BYTES [BYTES_A_SECOND]
  resolve NAME | http HOST PORT TIMES | offload on|off
  many CLIENT NAME TIMES AT_ONCE ADDR:PORT... | split ADDR SIZE... | again ADDR NAME PORT..."""
import array, concurrent.futures, fcntl, hashlib, socket, ssl, struct, subprocess, sys, threading, time


def upload(addr, port, size, wait=""):
    size, sent = int(size), 0
    try:
        with socket.create_connection((addr, int(port)), timeout=8) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))     # or the kernel goes on sending what a killed upload left
            if wait: s.settimeout(40); s.recv(3); s.settimeout(8)
            while sent < size: sent += s.send(b"x" * min(65536, size - sent))
            s.shutdown(socket.SHUT_WR); print("uploaded", sent, "server says", s.makefile().readline().strip())
    except OSError as e: print("stopped after", sent, "bytes given to the guest's kernel:", type(e).__name__)


def handshake(addr, name, timeout=4):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    host, _, port = addr.partition(":")
    return ctx.wrap_socket(socket.create_connection((host, int(port or 443)), timeout=timeout), server_hostname=name)


def post(name, size, wait=""):
    """Looks NAME up and uploads in one TLS connection to it: nobody tells the machine an address."""
    size, sent = int(size), 0
    try:
        with handshake(name, name, 8) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); s.sendall(b"POST / HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % size)
            if wait:
                s.settimeout(40)
                if s.recv(3) != b"go\n": raise ConnectionError
                s.settimeout(8)
            while sent < size: sent += s.send(b"x" * min(65536, size - sent))
            print("posted", sent, "server says", s.recv(20).decode().strip())
    except OSError as e: print("stopped after", sent, "bytes given to the guest's kernel:", type(e).__name__)


def tls(addr, name, times):
    good, why = 0, {}
    for _ in range(int(times)):
        try:
            with handshake(addr, name) as s: s.sendall(b"GET /0 HTTP/1.0\r\n\r\n"); good += s.recv(12).startswith(b"HTTP/1.0 200")
        except OSError as e: why[type(e).__name__] = why.get(type(e).__name__, 0) + 1
    print(f"tls {name}: {good} of {times}", why or "", flush=True)


def many(client, name, times, at_once, *addrs):
    """TIMES handshakes to each address by an outside program (go-client, rustls-client) or by Python's OpenSSL ("openssl")."""
    good = dict.fromkeys(addrs, 0)
    def one(addr):
        if client == "openssl":
            try:
                with handshake(addr, name, 6) as s:
                    s.sendall(b"GET / HTTP/1.0\r\nX-Fill: " + b"x" * 20000 + b"\r\n\r\n"); return addr, s.recv(8) != b""
            except OSError: return addr, False
        return addr, subprocess.run([client, addr, name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    with concurrent.futures.ThreadPoolExecutor(int(at_once)) as pool:
        for addr, ok in pool.map(one, list(addrs) * int(times)): good[addr] += ok
    for addr, n in good.items(): print("many", client.strip("/"), name, addr.partition(":")[2], n, "of", times, flush=True)


def split(addr, *sizes):
    """Port 2000 + SIZE hands a connection on to ADDR and writes its first 4 KB in pieces of SIZE bytes, each its own segment. 0: as they come."""
    def pump(a, b, size, first):
        try:
            while d := a.recv(1 << 16):
                if size and first > 0:
                    head, d = d[:first], d[first:]; first -= len(head)
                    for i in range(0, len(head), size): b.send(head[i:i + size])
                if d: b.sendall(d)
        except OSError: pass
        for s, how in ((b, socket.SHUT_WR), (a, socket.SHUT_RD)):
            try: s.shutdown(how)
            except OSError: pass
    def both(c, size):
        try: s = socket.create_connection((addr, 443), timeout=5)
        except OSError: c.close(); return
        s.settimeout(30); c.settimeout(30); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        t = threading.Thread(target=pump, args=(s, c, 0, 0), daemon=True); t.start(); pump(c, s, size, 4096); t.join(); s.close(); c.close()
    def serve(size):
        l = socket.create_server(("127.0.0.1", 2000 + size), backlog=512)
        while True: threading.Thread(target=both, args=(l.accept()[0], size), daemon=True).start()
    for size in map(int, sizes): threading.Thread(target=serve, args=(size,)).start()


def again(addr, name, *ports):
    """A TLS connection from each fixed port, and one more from the same port 130.5 s after its end, when its time is just up.
    Each begins 3.3 s after the one before: a sweep every 10 s cannot come in time for all three."""
    def one(port):
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        def once():
            began = time.monotonic()
            with socket.create_connection((addr, 443), timeout=20, source_address=("", int(port))) as s, ctx.wrap_socket(s, server_hostname=name) as t:
                took = time.monotonic() - began; t.sendall(b"GET /0 HTTP/1.0\r\n\r\n")
                while t.recv(4096): pass
            return took
        time.sleep(3.3 * ports.index(port))
        try: once(); time.sleep(130.5); return f"again {port} worked after {once():.1f} s"
        except OSError as e: return f"again {port} failed {type(e).__name__}"
    with concurrent.futures.ThreadPoolExecutor(len(ports)) as pool:
        for line in pool.map(one, ports): print(line, flush=True)


def get(addr, name, size, rate="0"):
    """A transfer over one TLS connection; the hash of what came against the hash of the server's known stream."""
    size, got, h, t, longest = int(size), 0, hashlib.sha256(), time.monotonic(), 0.0
    try:
        with handshake(addr, name, 15) as s:
            s.sendall(b"GET /%d/%d HTTP/1.0\r\n\r\n" % (size, int(rate))); f = s.makefile("rb")
            while f.readline() not in (b"\r\n", b""): pass
            last = time.monotonic()
            while got < size:
                d = f.read1(1 << 16)
                if not d: break
                got += len(d); h.update(d); x = time.monotonic(); longest = max(longest, x - last); last = x
        said = "end"
    except OSError as e: said = type(e).__name__
    block = hashlib.sha256(b"rig").digest() * 2048; w = hashlib.sha256()
    for i in range(0, size, len(block)): w.update(block[:min(len(block), size - i)])
    print(f"got {got} of {size} in {time.monotonic() - t:.2f} s, longest pause {longest:.2f} s, {said}, checksum {'matches' if h.digest() == w.digest() else 'differs'}")


def resolve(name):
    t = time.monotonic()
    try: print(name, socket.gethostbyname(name), f"{(time.monotonic() - t) * 1e3:.0f} ms")
    except OSError as e: print(name, type(e).__name__)


def http(host, port, times):
    """Gives up after 20 failures in a row: they can take 5 s each."""
    good, row, why = 0, 0, {}
    for tried in range(1, int(times) + 1):
        try:
            with socket.create_connection((host, int(port)), timeout=3) as s:
                s.sendall(b"GET /index.html HTTP/1.0\r\n\r\n"); d = b""
                while p := s.recv(4096): d += p
                ok = b"hello from" in d
        except OSError as e: ok = False; why[type(e).__name__] = why.get(type(e).__name__, 0) + 1
        good, row = good + ok, 0 if ok else row + 1
        if row == 20: break
    print(f"http {host}:{port}: {good} of {times}", f"tried {tried}", why or "", flush=True)


def offload(how):
    """TSO, GSO and checksums of the guest's device: ethtool is not in the image. Off means that whole frames leave the guest."""
    with open("/proc/net/route") as f: dev = sorted((l.split() for l in f.readlines()[1:]), key=lambda r: r[1])[0][0]
    want = int(how == "on"); state = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for name, get, put in (("tx", 0x16, 0x17), ("sg", 0x18, 0x19), ("tso", 0x1e, 0x1f), ("gso", 0x23, 0x24)):
            for cmd in (put, get):
                value = array.array("B", struct.pack("=II", cmd, want))
                try: fcntl.ioctl(s, 0x8946, struct.pack("16sP", dev.encode(), value.buffer_info()[0]))
                except OSError as e: state[name] = type(e).__name__; continue
                if cmd == get: state[name] = struct.unpack("=II", value.tobytes())[1]
    print("offload", dev, state)


if __name__ == "__main__": globals()[sys.argv[1]](*sys.argv[2:])
