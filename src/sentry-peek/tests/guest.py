"""Runs inside the guest and says what is true there. sentry-peek itself has nothing in the guest.

guest.py serve PORT           takes connections and keeps them
guest.py clients IP PORT NET  makes the cases, prints one line for each, then holds them; nobody answers in NET (a.b.c)
guest.py denied NET           only the connections and datagrams that nobody answers
guest.py crowd PROCESSES SOCKETS   sleeping processes, and one with this many UDP sockets
guest.py wide PROCESSES       processes of an ordinary user, each with one descriptor at a very high number
guest.py brief IP             datagrams to ports 20000 and up, each from a process that closes its socket soon after
guest.py ps                   every process, from /proc
guest.py churn SECONDS        processes and sockets that come and go
guest.py spin SECONDS         work done in each tenth of a second
"""
import ctypes, fcntl, os, resource, socket, struct, sys, threading, time

PROCESSES, EACH = 20, 10


def rename(name):
    ctypes.CDLL(None).prctl(15, name.encode(), 0, 0, 0)


def tcp(ip, port):
    s = socket.create_connection((ip, port), 5)
    return s, "%s:%d %s:%d" % (*s.getsockname(), *s.getpeername())


def address(towards):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((towards, 9))
        return probe.getsockname()[0]


def trying(ip, port, own_port=None, device=None):
    """A connection that never gets an answer, as when its first packet is dropped; tries for many minutes."""
    s = socket.socket()
    s.setblocking(False)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_SYNCNT, 20)
    if device:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device)
    if own_port:
        s.setsockopt(socket.SOL_IP, 24, 1)  # IP_BIND_ADDRESS_NO_PORT
        s.bind((address(ip), 0))
        s.setsockopt(socket.SOL_IP, 51, struct.pack("HH", own_port, own_port))  # IP_LOCAL_PORT_RANGE
    s.connect_ex((ip, port))
    return s, "%s:%d %s:%d" % (*s.getsockname(), ip, port)


def device(ip):
    """The name and number of the interface with this address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for number, name in socket.if_nameindex():
            try:
                if fcntl.ioctl(s, 0x8915, struct.pack("16s24x", name.encode()))[20:24] == socket.inet_aton(ip):
                    return name.encode(), number
            except OSError:
                pass


def liar(work, *inherited):
    """Runs work in a process that keeps none of our sockets, as an ordinary user, or as root where that is refused."""
    for user in (1000, 0):
        ready, done = os.pipe()

        def run():
            try:
                for s in inherited:
                    s.close()
                os.setgroups([]); os.setresgid(user, user, user); os.setresuid(user, user, user)
                kept = work()
            except BaseException as e:
                os.write(1, f"liar as user {user}: {e!r}\n".encode())
                os._exit(1)
            os.write(done, b"x")
            return kept
        pid = child(run)
        os.close(done)
        if os.read(ready, 1) == b"x":
            os.write(1, f"a liar runs as user {user}\n".encode())
            return pid
    os.write(1, b"LIAR FAILED\n")


def same_tuple_elsewhere(protocol, ends):
    """The same two addresses and ports, in a network namespace of the liar's own. No packet of it leaves the machine."""
    (ip, port), (far, far_port) = [e.split(":") for e in ends.split()]
    # An ordinary user needs a user namespace to make one of the network.
    if ctypes.CDLL(None).unshare(0x40000000 | (0x10000000 if os.getuid() else 0)):
        raise OSError("no namespace of its own")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        fcntl.ioctl(c, 0x8914, struct.pack("16sH14x", b"lo", 1 | 64))
        for n, a in enumerate({ip, far}):
            if not a.startswith("127."):
                fcntl.ioctl(c, 0x8916, struct.pack("16sHH4s8x", b"lo:%d" % n, socket.AF_INET, 0, socket.inet_aton(a)))
    if protocol == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, int(port))); s.connect((far, int(far_port)))
        return s
    server = socket.create_server((far, int(far_port)))
    s = socket.create_connection((far, int(far_port)), 5, (ip, int(port)))
    return server, s


def say(case, protocol, ends, *pids):
    # One write a line: many processes share this output.
    os.write(1, f"case {case} {protocol} {ends} {','.join(map(str, pids)) or '-'}\n".encode())


def hold():
    os.setsid()
    while True:
        time.sleep(3600)


def child(work):
    pid = os.fork()
    if pid == 0:
        kept = work()
        hold()
    return pid


def denied(net):
    def tries(i):
        def work():
            rename(f"denied-{i}")
            s, ends = trying(f"{net}.{10 + i}", 443)
            say("syn-sent", "tcp", ends, os.getpid())
            return s
        return work

    def asks(i):
        def work():
            rename(f"asks-{i}")
            s, far = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), f"{net}.{30 + i}"
            question = b"\0\1\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1"
            s.sendto(question, (far, 53))
            say("udp-unanswered", "udp", f"{address(far)}:{s.getsockname()[1]} {far}:53", os.getpid())
            while True:  # as a resolver does
                time.sleep(5)
                s.sendto(question, (far, 53))
        return work

    for i in range(10):
        child(tries(i))
        child(asks(i))


def crowd(processes, sockets):
    for _ in range(processes):
        if os.path.exists("/bin/sleep"):  # smaller than one more of us
            os.posix_spawn("/bin/sleep", ["sleep", "36000"], {})
        else:
            child(lambda: None)
    resource.setrlimit(resource.RLIMIT_NOFILE, (65535, 65535))
    kept = []
    for _ in range(sockets):
        kept.append(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        kept[-1].bind(("", 0))
    print("took", os.getpid(), ",".join(str(s.getsockname()[1]) for s in kept), flush=True)
    print("crowded", flush=True)
    hold()


def wide(processes):
    resource.setrlimit(resource.RLIMIT_NOFILE, (65535, 65535))
    os.setgroups([]); os.setresgid(1000, 1000, 1000); os.setresuid(1000, 1000, 1000)
    for _ in range(processes):
        if os.path.exists("/bin/sleep"):
            os.posix_spawn("/bin/sleep", ["sleep", "36000"], {}, file_actions=[(os.POSIX_SPAWN_DUP2, 0, 65000)])
        else:
            child(lambda: os.dup2(0, 65000))
    time.sleep(3)
    print("wide", processes, flush=True)
    hold()


def tricks(ip, port, net):
    """What an ordinary user can do to have another named, or nobody. A case lists everyone who has to be named.

    The datagrams go to port 5300: check.py wants to have seen each of them on the wire.
    """
    me = address(f"{net}.60")
    udp = lambda family=socket.AF_INET: socket.socket(family, socket.SOCK_DGRAM)
    ends = lambda s, far: f"{me}:{s.getsockname()[1]} {far[0]}:{far[1]}"

    def from_me(s, far, interface=0):  # from the machine's own address, whatever s is bound to
        s.sendmsg([b"x"], [(socket.IPPROTO_IP, 8, struct.pack("i4s4s", interface, socket.inet_aton(me), bytes(4)))], 0, far)

    def only_six(own_port):
        s = udp(socket.AF_INET6)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind(("::", own_port))
        return s

    def framed(far, stays):  # the honest one is connected and never sends
        s = udp(); s.connect(far)
        its, honest, own_port = ends(s, far), os.getpid(), s.getsockname()[1]

        def work():
            t = udp(); t.bind(("127.0.0.1", own_port)); from_me(t, far)
            if stays:
                say("udp-framed", "udp", its, honest, os.getpid())
                return t
            t.close()
            # The one named never sent. That cannot be told any more, which is why the answer says match=port.
            say("udp-framer-gone", "udp", its, honest)
        liar(work, s)
        return s

    def beside_only_six(far):  # the honest one cannot send IPv4 at all
        t = udp(); t.bind(("", 0)); own_port = t.getsockname()[1]
        s = only_six(own_port); t.close()

        def work():
            t = udp(); t.bind(("", own_port)); t.sendto(b"x", far)
            say("udp-beside-v6only", "udp", ends(t, far), os.getpid())
            return t
        liar(work, s)
        return s

    def elsewhere(far):
        s = udp(); s.connect((f"{net}.59", 5300)); s.sendto(b"x", far)
        say("udp-connected-elsewhere", "udp", ends(s, far), os.getpid())
        return s

    def source_chosen(far):
        s = udp(); s.bind(("127.0.0.1", 0)); from_me(s, far)
        say("udp-source-chosen", "udp", ends(s, far), os.getpid())
        return s

    def bound_to_lo(far):
        s = udp(); s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lo"); s.bind(("", 0)); from_me(s, far, device(me)[1])
        say("udp-bound-to-lo", "udp", ends(s, far), os.getpid())
        return s

    def with_only_six(far):
        s = udp(); s.sendto(b"x", far)
        say("udp-with-v6only", "udp", ends(s, far), os.getpid())
        return s, only_six(s.getsockname()[1])

    def mapped(far):
        s = udp(socket.AF_INET6); s.sendto(b"x", ("::ffff:" + far[0], far[1]))
        say("udp-mapped-v6", "udp", ends(s, far), os.getpid())
        return s

    def reuseport(far):
        s, t = udp(), udp()
        for one in s, t:
            one.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", 0)); t.bind(("", s.getsockname()[1])); s.sendto(b"x", far)
        say("udp-reuseport", "udp", ends(s, far), os.getpid())
        return s, t

    def rebound():
        s, its = trying(f"{net}.57", 443)
        time.sleep(0.5)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lo")
        say("tcp-rebound", "tcp", its, os.getpid())
        return s

    def hidden():
        s, its = tcp(ip, port)
        pair = socket.socketpair()
        socket.send_fds(pair[0], [b"x"], [s.fileno()]); s.close()
        say("hidden", "tcp", its)
        return pair

    child(lambda: framed((f"{net}.60", 5300), True))
    child(lambda: framed((f"{net}.61", 5300), False))
    child(lambda: beside_only_six((f"{net}.62", 5300)))
    for n, work in enumerate((elsewhere, source_chosen, bound_to_lo, with_only_six, mapped, reuseport)):
        liar(lambda: work((f"{net}.{63 + n}", 5300)))
    liar(rebound)
    liar(hidden)

    def leader_exited():
        s, its = tcp(ip, port)

        def goes_on():
            say("leader-exited", "tcp", its, os.getpid())
            time.sleep(36000)
        threading.Thread(target=goes_on, daemon=True).start()
        ctypes.CDLL(None).syscall(60, 0)  # exit, of this thread alone
    child(leader_exited)

    def exe_by_mount():  # python under another program's path
        s, its = tcp(ip, port)
        s.set_inheritable(True)
        os.setgroups([]); os.setresgid(1000, 1000, 1000); os.setresuid(1000, 1000, 1000)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.unshare(0x10020000) or libc.mount(os.path.realpath(sys.executable).encode(), b"/guest.py", None, 4096, None):
            return os.write(1, f"LIAR FAILED\nmount: {os.strerror(ctypes.get_errno())}\n".encode())
        say("exe-by-mount", "tcp", its, os.getpid())
        os.execve("/guest.py", ["guest.py", "-c", "import time; time.sleep(36000)"], {"PYTHONHOME": sys.base_prefix})
    child(exe_by_mount)


def brief(ip):
    for n in range(40):
        def work():
            s, lives = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), (0, 20, 100, 1000)[n % 4]
            s.sendto(b"x", (ip, 20000 + n))
            time.sleep(lives / 1000)
            port = s.getsockname()[1]
            s.close()
            os.write(1, f"brief {20000 + n} {port} {lives} {os.getpid()}\n".encode())
            time.sleep(3)  # its pid stays its own while the host looks
            os._exit(0)
        child(work)
        time.sleep(0.25)
    for _ in range(40):
        os.wait()


def clients(ip, port, net):
    def plain(i):
        def work():
            rename(f"agent-{i}")
            kept = [tcp(ip, port) for _ in range(EACH)]
            for _, ends in kept:
                say("own", "tcp", ends, os.getpid())
            return kept
        return work

    for i in range(PROCESSES):
        child(plain(i))

    def shared():
        s, ends = tcp(ip, port)
        other = child(lambda: s)
        say("shared", "tcp", ends, os.getpid(), other)
        return s

    def own_files():
        def thread():
            os.unshare(os.CLONE_FILES)
            s, ends = tcp(ip, port)
            say("thread-with-own-files", "tcp", ends, os.getpid())
            time.sleep(3600)
        threading.Thread(target=thread, daemon=True).start()

    def orphan():
        s, ends = tcp(ip, port)
        s.close()
        say("closed", "tcp", ends)

    def renamed():
        rename("a exe=/bin/ls")
        s, ends = tcp(ip, port)
        say("renamed", "tcp", ends, os.getpid())
        return s

    def nested():
        s, ends = tcp(ip, port)
        os.unshare(os.CLONE_NEWPID)
        inner = child(lambda: s)
        s.close()
        say("nested-pid", "tcp", ends, inner)

    def udp(connected):
        def work():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if connected:
                s.connect((ip, port))
                ends = "%s:%d %s:%d" % (*s.getsockname(), ip, port)
            else:
                probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); probe.connect((ip, port)); own = probe.getsockname()[0]; probe.close()
                s.sendto(b"x", (ip, port))
                ends = "%s:%d %s:%d" % (own, s.getsockname()[1], ip, port)
            say("udp-connected" if connected else "udp-unconnected", "udp", ends, os.getpid())
            return s
        return work

    # One datagram and gone; then the same, with somebody else on the port since.
    def udp_gone(reused):
        def work():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b"x", (ip, port))
            own_port = s.getsockname()[1]
            s.close()
            ends = f"{address(ip)}:{own_port} {ip}:{port}"
            if not reused:
                return say("udp-closed", "udp", ends)

            def later():
                other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                other.bind(("", own_port))
                say("udp-port-reused", "udp", ends, os.getpid())
                return other
            child(later)
        return work

    def six():
        s = socket.socket(socket.AF_INET6)
        s.connect(("::ffff:" + ip, port))
        me, it = s.getsockname(), s.getpeername()
        say("mapped-v6", "tcp", f"{me[0][7:]}:{me[1]} {it[0][7:]}:{it[1]}", os.getpid())
        return s

    def lied_about(protocol, alive):
        def work():
            if protocol == "tcp":
                s, ends = tcp(ip, port)
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect((ip, port))
                ends = "%s:%d %s:%d" % (*s.getsockname(), ip, port)
            liar(lambda: same_tuple_elsewhere(protocol, ends), s)
            if alive:
                say("liar-namespace", protocol, ends, os.getpid())
                return s
            s.close()
            say("liar-namespace-alone", protocol, ends)
        return work

    # Bound to an interface, so it can have the ends of an honest one that comes second. On the machine's own interface
    # both send the same packets, so both have to be named; an interface can be changed later, so on lo as well.
    def lied_about_here(own_port, interface, alive):
        def work():
            far = f"{net}.50"
            other = liar(lambda: trying(far, 443, own_port, interface or device(address(far))[0]))
            if alive:
                s, ends = trying(far, 443, own_port)
                say("liar-interface" if interface else "liar-same-interface", "tcp", ends, os.getpid(), other)
                return s
            say("liar-interface-alone", "tcp", f"{address(far)}:{own_port} {far}:443", other)
        return work

    denied(net)
    tricks(ip, port, net)
    for work in (shared, own_files, orphan, renamed, nested, *[udp(True), udp(False)] * 10, six, udp_gone(False), udp_gone(True),
                 *[lied_about(p, a) for p in ("tcp", "udp") for a in (True, False)],
                 lied_about_here(45001, b"lo", True), lied_about_here(45002, b"lo", False), lied_about_here(45003, None, True)):
        child(work)
    s, ends = tcp(ip, port)
    mine = ends.split()[0].split(":")[0]
    say("absent", "tcp", f"{mine}:1 {ip}:{port}")
    say("absent", "tcp", f"{ends.split()[0]} {ip}:{port + 1}")
    time.sleep(4)
    os.write(1, b"ready\n")
    hold()


def serve(port):
    s = socket.create_server(("0.0.0.0", port), backlog=1024)
    kept = []
    while True:
        kept.append(s.accept())


def ps():
    for entry in sorted(filter(str.isdigit, os.listdir("/proc")), key=int):
        try:
            stat = open(f"/proc/{entry}/stat").read()
            name, rest = stat[stat.index("(") + 1 : stat.rindex(")")], stat[stat.rindex(")") + 2 :].split()
            try:
                exe = os.readlink(f"/proc/{entry}/exe")
            except OSError:
                exe = "-"
            comm = open(f"/proc/{entry}/comm").read().rstrip("\n")
            print("ps", entry, rest[1], rest[19], exe, comm, flush=True)
        except (FileNotFoundError, ProcessLookupError):
            pass


def churn(seconds):
    end = time.time() + seconds
    made = 0
    while time.time() < end:
        for _ in range(8):
            if os.fork() == 0:
                a = [socket.socket() for _ in range(4)]
                os._exit(0)
            made += 1
        for _ in range(8):
            os.wait()
    print("churn made", made, flush=True)


def spin(seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        slice_end, n, worst, last = time.monotonic() + 0.1, 0, 0.0, time.monotonic()
        while last < slice_end:
            now = time.monotonic()
            worst, last, n = max(worst, now - last), now, n + 1
        print("spin", n, round(worst * 1e6), flush=True)


if __name__ == "__main__":
    globals()[sys.argv[1]](*[int(a) if a.isdigit() else a for a in sys.argv[2:]])
