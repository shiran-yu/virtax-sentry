"""In a machine: first.py fork|warm|cold. As soon as it runs under its own name: ask for example.com, connect, finish TLS, get one answer; again until it works.
warm: does all of it once before it is captured, so that a fork finds the code loaded. Every try is told with the milliseconds of each step."""
import socket, ssl, sys, time
born = socket.gethostname(); ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def lookup(resolver, name, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout); s.connect((resolver, 53))
        s.send(b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1")
        m = s.recv(1500)
        if m[3] & 15 or m[6:8] == b"\0\0": raise OSError("no address")
        return socket.inet_ntoa(m[-4:])
def first():
    me, tries, began, tale = socket.gethostname(), 0, time.monotonic(), []
    since = lambda t: (time.monotonic() - t) * 1e3
    while True:
        tries += 1; steps = []; t = time.monotonic()
        def done(step):
            nonlocal t
            steps.append(f"{step}:{since(t):.1f}"); t = time.monotonic()
        try:
            address = lookup("10.64.255.252" if me.startswith("ref") else "10.64.0.1", "example.com", 0.02); done("lookup")
            socket.getaddrinfo(address, 443, 0, socket.SOCK_STREAM); done("getaddrinfo")   # as create_connection does; no packet, but Python loads code for it
            with socket.create_connection((address, 443), timeout=0.02) as c:   # short, so that a lost first packet costs little and hides nothing
                done("connect"); c.settimeout(0.5)
                with ctx.wrap_socket(c, server_hostname="example.com") as s:
                    done("tls"); tale.append("+".join(steps) + f"=ok@{since(began):.0f}")
                    s.sendall(f"first {me} {tries} {','.join(tale[:8] + tale[8:][-8:])}".encode())
                    if s.recv(2) == b"ok": return
        except OSError as e: done("failed"); tale.append("+".join(steps) + f"={type(e).__name__}@{since(began):.0f}"); time.sleep(0.002)
if sys.argv[1] == "warm": first()
if sys.argv[1] != "cold":
    while socket.gethostname() == born: time.sleep(0.001)
first()
time.sleep(1e6)
