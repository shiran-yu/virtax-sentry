"""Ask real TLS servers what they read: check.py GO_CLIENT streams.jsonl

Feeds every delivered stream to OpenSSL's server (through Python's ssl) and to Go's, and compares with
the rig's oracle. After a HelloRetryRequest case both servers only take P-384, so they ask again too. Go never
shows a second name; the column "go refused 2nd" counts its error "illegally modified second ClientHello"."""
import collections, json, os, ssl, subprocess, sys, tempfile

GO, path = sys.argv[1:3]
d = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", d + "/k", "-out", d + "/c",
                "-days", "30", "-subj", "/CN=tapwire.test"], check=True, capture_output=True)

def context(retry):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(d + "/c", d + "/k")
    if retry: c.set_ecdh_curve("secp384r1")
    c.sni_callback = lambda s, name, _: names.append(name and name.lower())
    return c

names = []; ctx = {False: context(False), True: context(True)}

def openssl(stream, retry):
    names.clear(); i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx[retry].wrap_bio(i, o, server_side=True); i.write(stream)
    try: s.do_handshake()
    except ssl.SSLError: pass
    return list(names)

def ask_go(lines):
    text = "".join(json.dumps({"Stream": x["stream"], "Retry": x["retry"]}) + "\n" for x in lines)
    return [json.loads(l) for l in subprocess.run([GO, "check"], input=text, capture_output=True, text=True, check=True).stdout.splitlines()]

refused = lambda g: "illegally modified second ClientHello" in g["error"]
lines = [json.loads(l) for l in open(path)]
go = ask_go(lines)
assert len(go) == len(lines)
rows = collections.OrderedDict(); missed = []
for x, g in zip(lines, go):
    o = openssl(bytes.fromhex(x["stream"]), x["retry"])
    said = {r["Name"] for r in x["oracle"] if isinstance(r, dict)}
    real = {n for n in o + g["names"] if n}
    # the rig may call more streams readable than a server does, never fewer
    if real - said: missed.append((x["family"], x["client"], x["label"], sorted(real), sorted(said)))
    r = rows.setdefault((x["family"], x["verdict"]), collections.Counter())
    r["streams"] += 1; r["oracle"] += bool(said)
    denied = lambda ns: any(n and n != "good.tapwire.test" for n in ns)
    r["oracle denied"] += denied(said); r["openssl denied"] += denied(o); r["go denied"] += denied(g["names"])
    r["go refused 2nd"] += refused(g)
    r["neither"] += denied(said) and not denied(o) and not denied(g["names"])
cols = ("streams", "oracle", "oracle denied", "openssl denied", "go denied", "go refused 2nd", "neither")
print(ssl.OPENSSL_VERSION)
print(f"{'family':18}{'verdict':22}" + "".join(f"{c:>16}" for c in cols))
for (f, v), r in rows.items(): print(f"{f:18}{v:22}" + "".join(f"{r[c]:>16}" for c in cols))
print(f"\nnames a real server read and the oracle did not: {len(missed)}")
for m in missed[:20]: print("  ", *m)

# the column can be 0 and can be more: a client's own second hello, and the same with nothing changed but the name
h = next(h for h in json.load(open(os.path.dirname(os.path.abspath(__file__)) + "/hellos.json")) if h.get("second") and h["name"] == "good.tapwire.test")
a, b = bytes.fromhex(h["hello"]), bytes.fromhex(h["second"])
own, other = ask_go([{"stream": (a + s).hex(), "retry": True} for s in (b, b.replace(b"good.tapwire", b"evil.tapwire"))])
print("\nGo on a retried handshake")
print("  client's own second hello:", own)
print("  only the name changed:    ", other)
assert own["names"] == other["names"] == ["good.tapwire.test"] and not refused(own) and refused(other)
