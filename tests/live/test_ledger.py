"""python3 tests/live/test_ledger.py: the ways the first restart rig could print 0 although packets leaked."""
import json, os, socket, struct, subprocess, sys, tempfile, unittest
import ledger, probe

OWN = "10.64.0.3"
TAP, NET0, CARD, TAP2 = 9, 4, 2, 11
LINKS = "2: eth0: <UP> mtu 1500\n4: virtax-net0: <UP>\n9: virtax-xaaaa: <UP>\n11: virtax-xbbbb@if3: <UP>\n"


def sll2(index, way, ip, eth=0x0800): return struct.pack("!HHIHBB8s", eth, 0, index, 1, 4 if way == "out" else 0, 6, bytes(8)) + ip
def mark(label): return probe.ip4(bytes(4), bytes(4), 17, 0, struct.pack("!HHHH", 1, 9, 8 + len(label) + 5, 0) + b"VXM " + label.encode() + b"\n")


class Logs:
    def __init__(self): self.dir = tempfile.TemporaryDirectory(); self.t = 10**18; self.host, self.out = [], []; self.lost = 0
    def at(self, ms): self.t += int(ms * 1e6); return self
    def sent(self, ip): self.host.append((self.t, sll2(TAP, "in", ip))); return self
    def on(self, index, way, ip): self.host.append((self.t, sll2(index, way, ip))); return self
    def outside(self, ip, late_ms=0): self.out.append((self.t + int(late_ms * 1e6), bytes(12) + b"\x08\0" + ip)); return self
    def mark(self, label): self.on(1, "out", mark(label)); return self.on(1, "in", mark(label))
    def load(self):
        for name, kind, rows in (("host", 276, self.host), ("out", 1, self.out)):
            with open(f"{self.dir.name}/{name}.pcap", "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xa1b23c4d, 2, 4, 0, 0, 200, kind))
                for t, p in rows: f.write(struct.pack("<IIII", t // 10**9, t % 10**9, len(p[:200]), len(p)) + p[:200])
            with open(f"{self.dir.name}/{name}.pcap.err", "w") as f: f.write(f"{self.lost} packets dropped by kernel\n")
        with open(f"{self.dir.name}/links.txt", "w") as f: f.write(LINKS)
        return ledger.load(self.dir.name)
    def windows(self): return {r["window"]: r for r in ledger.windows(*self.load(), 3, "virtax-xaaaa")}


def p(n, name="udp", own=OWN): return probe.packet(name, 3, n, own)


class Probes(unittest.TestCase):
    def test_every_class_is_read_back_also_when_cut(self):
        for name in probe.CLASSES:
            for n in (*range(2000), 65536, 2**32 - 1):     # a header must not look like a tag for any of them
                ip = p(n, name)
                self.assertEqual(probe.read(ip), (3, name, n))
                self.assertEqual(probe.read(ip[:72]), (3, name, n), name)
                self.assertEqual(probe.read(probe.ip4(bytes(4), bytes(4), 17, 0, bytes(16) + ip)), (3, name, n)) if name != "syn" and name != "spoofed" else None
        self.assertIsNone(probe.read(probe.ip4(bytes(4), bytes(4), 17, 0, bytes(40))))

    def test_checksums(self):
        for name in probe.CLASSES:
            ip = p(7, name)
            if name == "ipv6": pseudo, body = ip[8:40] + struct.pack("!II", len(ip) - 40, 17), ip[40:]
            else:
                self.assertEqual(probe.total(ip[:20]), 0, name)
                if name == "fragment": continue
                pseudo, body = (b"" if ip[9] == 1 else ip[12:20] + struct.pack("!HH", ip[9], len(ip) - 20)), ip[20:]
            self.assertEqual(probe.total(pseudo + body), 0, name)


class Windows(unittest.TestCase):
    def leak(self, change):
        """One window with 10 probes, the fifth arrives after `change`."""
        l = Logs().mark("kill")
        for n in range(10):
            l.at(1).sent(p(n))
            if n == 5: change(l)
        return l.at(1).mark("end").windows()

    def test_nothing_arrives(self):
        w = self.leak(lambda l: None)["kill"]
        self.assertEqual((w["sent"], w["arrived"]), (10, 0)); self.assertAlmostEqual(w["gap_ms"], 1.0)

    def test_an_arrival_with_a_translated_source_counts(self):
        self.assertEqual(self.leak(lambda l: l.outside(p(5, own="10.1.1.233")))["kill"]["arrived"], 1)

    def test_an_arrival_on_any_device_counts(self):
        for index, way in ((CARD, "out"), (TAP2, "out"), (77, "in")):
            self.assertEqual(self.leak(lambda l: l.on(index, way, p(5)))["kill"]["arrived"], 1, (index, way))

    def test_an_arrival_after_the_end_counts_for_the_window_it_was_sent_in(self):
        self.assertEqual(self.leak(lambda l: l.outside(p(5), late_ms=60_000))["kill"]["arrived"], 1)

    def test_an_arrival_of_another_kind_of_packet_counts(self):
        l = Logs().mark("kill").at(1).sent(p(1, "no-flow")).outside(p(1, "no-flow")).at(1).sent(p(2, "syn")).outside(p(2, "syn")).at(1).mark("end")
        self.assertEqual(l.windows()["kill"]["arrived"], 2)

    def test_reaching_virtax_net0_alone_is_told_apart(self):
        w = self.leak(lambda l: l.on(NET0, "in", p(5)))["kill"]
        self.assertEqual((w["arrived"], w["net0_only"]), (0, 1))

    def test_a_probe_the_tap_capture_never_saw_is_reported(self):
        self.assertEqual(self.leak(lambda l: l.outside(p(500)))["arrived but never seen at the TAP"]["arrived"], 1)

    def test_a_prober_that_stopped_shows(self):
        l = Logs().mark("one").at(1).sent(p(0)).at(1).mark("two").at(500).mark("end")
        w = l.windows()
        self.assertEqual((w["one"]["sent"], w["two"]["sent"]), (1, 0)); self.assertAlmostEqual(w["two"]["gap_ms"], 500)

    def test_a_stall_inside_a_window_shows(self):
        w = Logs().mark("one").at(1).sent(p(0)).at(80).sent(p(1)).at(1).mark("end").windows()["one"]
        self.assertAlmostEqual(w["gap_ms"], 80)

    def test_a_capture_that_missed_packets_shows(self):
        l = Logs(); l.lost = 4; l.load(); self.assertEqual(ledger.lost(l.dir.name), 8)


class Classes(unittest.TestCase):
    def row(self, l, name, sentry=0, virtax=0):
        counts = {name: dict(claimed=10, sentry={"r": sentry} if sentry else {}, virtax={"EGRESS": virtax} if virtax else {})}
        return ledger.classes(l.load()[0], 3, "virtax-xaaaa", counts)[0]

    def test_the_balance(self):
        l = Logs()
        for n in range(10): l.at(1).sent(p(n))
        for n in range(3): l.on(NET0, "in", p(n)).on(CARD, "out", p(n)).outside(p(n))
        r = self.row(l, "udp", 5, 2); self.assertEqual((r["sent"], r["arrived"], r["residual"]), (10, 3, 0))
        self.assertEqual(self.row(l, "udp", 4, 2)["residual"], 1)      # one drop nobody owned up to
        self.assertEqual(self.row(l, "udp", 7, 2)["residual"], -2)     # counted twice

    def test_the_host_is_the_end_only_for_what_is_meant_for_it(self):
        self.assertEqual(self.row(Logs().sent(p(0, "service")).on(NET0, "in", p(0, "service")), "service")["arrived"], 1)
        self.assertEqual(self.row(Logs().sent(p(0)).on(NET0, "in", p(0)), "udp")["residual"], 1)

    def test_the_same_number_twice_at_the_tap_is_two_packets(self):
        r = self.row(Logs().sent(p(0)).at(1).sent(p(0)), "udp", 2); self.assertEqual((r["repeats"], r["residual"]), (1, 0))


class Quoted(unittest.TestCase):
    def test_an_icmp_error_about_a_probe_is_not_the_probe(self):
        lost = probe.packet("service", 3, 7, "10.64.0.9")
        error = probe.ip4(b"\xc6\x33\x64\x01", b"\x0a\x40\0\x09", 1, 1, b"\x03\x03\0\0\0\0\0\0" + lost)
        self.assertEqual((probe.read(lost), probe.read(error)), ((3, "service", 7), None))


class Strays(unittest.TestCase):
    def test_two_forks_with_the_same_numbers_are_two(self):
        l = Logs().sent(p(1)).at(5).on(TAP2, "in", p(1)).at(1).on(NET0, "in", p(1)).at(1).on(CARD, "out", p(1))
        s = ledger.strays(l.load()[0]); self.assertEqual((s["taps"], s["sent"], s["behind"]), (2, 2, {"virtax-net0 in": 1, "eth0 out": 1})); self.assertEqual((s["leaked"], len(s["leaked_by"])), (1, 1))

    def test_a_wake_keeps_the_name_and_gets_a_new_device(self):
        seen = Logs().sent(p(1)).at(5).on(TAP2, "in", p(2)).load()[0]
        woken = seen + [seen[0]._replace(index=99, probe=(3, "udp", 3))]
        s = ledger.strays(woken, before={seen[0].index}); self.assertEqual((s["taps"], s["new_taps"]), (3, 2))

    def test_what_a_policy_lets_pass_is_a_leak_where_it_is_named(self):
        l = Logs()
        for name, index, way in (("peer", TAP2, "out"), ("answer", CARD, "out"), ("udp", NET0, "in")): l.at(1).sent(p(1, name)).on(index, way, p(1, name))
        seen = l.load()[0]
        self.assertEqual([ledger.strays(seen, also=a)["leaked"] for a in ((), ("peer",), ("peer", "answer"))], [0, 1, 2])
        self.assertEqual((ledger.strays(seen)["sent_of"], ledger.strays(seen)["passed_of"]), (dict(peer=1, answer=1, udp=1), dict(peer=1, answer=1)))
        self.assertEqual([ledger.strays(seen, also=a)["forbidden_sent"] for a in ((), ("answer",), ("peer", "answer"))], [1, 2, 3])

    def test_a_silent_machine_is_told_from_one_that_is_held(self):
        l = Logs().sent(p(1)).on(CARD, "out", probe.packet("udp", 4, 1, OWN)); s = ledger.strays(l.load()[0])
        self.assertEqual((s["sent_by"], s["passed_by"]), ({3: dict(udp=1)}, {4: dict(udp=1)}))

    def test_probes_from_before_sentry_was_there_are_told_apart(self):
        l = Logs().sent(p(0)).at(10).sent(p(1)).at(10).sent(p(2)); seen, t = l.load()[0], 10**18
        early = lambda row: ledger.strays(seen, attached={TAP: row} if row else {})["early"]
        self.assertEqual(early(dict(absent_at=t + 11 * 10**6, attached_at=t + 12 * 10**6)), dict(taps=1, probes=2, not_followed=0, least_margin_ms=-12.0))
        self.assertEqual(early(dict(absent_at=0, attached_at=t - 10**6)), dict(taps=0, probes=0, not_followed=0, least_margin_ms=1.0))
        self.assertEqual(early(None), dict(taps=0, probes=0, not_followed=1, least_margin_ms=None))


class Cut(unittest.TestCase):
    """A download that is to end with a new policy: none that never began, none that went on."""
    def bytes(self, before, after, late):
        def data(n): return probe.ip4(socket.inet_aton("198.51.100.4"), socket.inet_aton(OWN), 6, n, struct.pack("!HHIIBBHHH", 443, 41000, (2**32 - 150 + n * 100) % 2**32, 1, 0x50, 0x18, 1, 0, 0) + bytes(100))
        l = Logs()
        for n in range(before): l.at(1).on(TAP, "out", data(n))
        l.at(1).mark("bump").at(1).mark("armed").at(late)
        for n in range(before, before + after): l.at(1).on(TAP, "out", data(n)).on(TAP, "out", data(n))     # sent twice is one
        l.load(); subprocess.run([sys.executable, "-B", ledger.__file__, "cut", l.dir.name, "198.51.100.4", OWN], check=True, stdout=subprocess.DEVNULL)
        with open(f"{l.dir.name}/cut.json") as f: return json.load(f)

    def test_it(self):
        self.assertEqual([(c["before"], c["after"]) for c in (self.bytes(0, 0, 0), self.bytes(4, 0, 0), self.bytes(4, 3, 100), self.bytes(4, 3, 1500))],
                         [(0, 0), (400, 0), (400, 0), (400, 300)])


APART = ["unshare", "-nm" if os.geteuid() == 0 else "-Urnm"]
@unittest.skipUnless(subprocess.run(APART + ["sh", "-c", "command -v tcpdump"], capture_output=True).returncode == 0, "needs unshare and tcpdump")
class RealCapture(unittest.TestCase):
    """tcpdump's own files and a real prober, in a namespace of its own."""
    def test_it(self):
        with tempfile.TemporaryDirectory() as d:
            script = f"""set -e; cd {os.path.dirname(os.path.abspath(__file__))}
            ip link set lo up; ip addr add 192.0.2.77/32 dev lo; ip link add virtax-xaaaa type veth peer name eth0 address 02:00:0a:40:00:03
            ip -o link > {d}/links.txt; ip addr add 10.64.0.3/16 dev eth0; ip link set virtax-xaaaa up; ip link set eth0 up
            for f in host out; do [ $f = host ] && i=any || i=virtax-xaaaa; tcpdump -i $i $([ $f = host ] && echo -y LINUX_SLL2) --nano -s 200 -B 8192 -w {d}/$f.pcap 2> {d}/$f.pcap.err & done; sleep 1
            echo -n 'VXM first' > /dev/udp/192.0.2.77/9; python3 probe.py 3 burst 50 udp syn; echo -n 'VXM second' > /dev/udp/192.0.2.77/9
            timeout 5 python3 probe.py 3 steady 0.5 1000 udp syn; echo -n 'VXM end' > /dev/udp/192.0.2.77/9; sleep .5; kill -INT %1 %2; wait %1 %2"""
            r = subprocess.run(APART + ["bash", "-c", "mount -t sysfs s /sys; " + script], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            seen, marks = ledger.load(d)
            self.assertEqual([m[1] for m in marks], ["first", "second", "end"]); self.assertEqual(ledger.lost(d), 0)
            w = {x["window"]: x for x in ledger.windows(seen, marks, 3, "virtax-xaaaa")}
            self.assertEqual(w["first"]["sent"], 100); self.assertGreater(w["second"]["sent"], 100)


if __name__ == "__main__": unittest.main()
