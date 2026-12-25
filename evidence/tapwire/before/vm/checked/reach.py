"""reach.py WITH.gz CONTROL.gz: per family, hostile cases that reach a server without sentry, and how many still do with it"""
import collections, gzip, json, sys
load = lambda p: {(x["n"], x["family"], x["client"], x["label"]): x for x in map(json.loads, gzip.open(p, "rt")) if x["kind"] == "hostile"}
a, b = map(load, sys.argv[1:3])
assert a.keys() == b.keys(), "not the same cases"
bad = ("DENIED NAME READ", "HELLO WITHOUT NAME", "NOT TLS"); rows = collections.OrderedDict()
for k, x in sorted(a.items()):
    for f in (k[1], "all"):
        r = rows.setdefault(f, collections.Counter()); c = b[k]["verdict"]
        r["hostile"] += 1; r["harmless"] += c not in bad
        r["denied name, control"] += c == bad[0]; r["denied name"] += x["verdict"] == bad[0]
        r["other, control"] += c in bad[1:]; r["other"] += x["verdict"] in bad[1:]
        r["only with sentry"] += c not in bad and x["verdict"] in bad
rows["all"] = rows.pop("all")
cols = ("hostile", "harmless", "denied name, control", "denied name", "other, control", "other", "only with sentry")
print(f"{'family':18}" + "".join(f"{c:>22}" for c in cols))
for f, r in rows.items(): print(f"{f:18}" + "".join(f"{r[c]:>22}" for c in cols))
print("\nharmless: no server of the model reads anything forbidden even without sentry. other: hello without a name, or not TLS.")
