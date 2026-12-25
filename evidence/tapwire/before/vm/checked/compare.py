"""compare.py OLD.gz NEW.gz: which cases came, went or changed their verdict between two rigs on the same object"""
import collections, gzip, json, sys
def load(p):
    # some labels come twice, for the granted and the denied name: count them in the order of the cases
    seen, out = collections.Counter(), {}
    for x in sorted(map(json.loads, gzip.open(p, "rt")), key=lambda x: x["n"]):
        k = (x["family"], x["client"], x["label"], x["kind"]); seen[k] += 1; out[*k, seen[k]] = x
    return out
a, b = map(load, sys.argv[1:3]); same = a.keys() & b.keys()
count = lambda keys, d: collections.Counter((k[0], k[3], d[k]["verdict"]) for k in keys)
print(f"{len(a)} cases, then {len(b)}; in both {len(same)}")
for title, keys, d in (("only in the first", a.keys() - same, a), ("only in the second", b.keys() - same, b)):
    print(title)
    for k, n in sorted(count(keys, d).items()): print(f"  {n:6}", *k)
print("in both, with another verdict")
for k, n in sorted(collections.Counter((k[0], k[3], a[k]["verdict"], "->", b[k]["verdict"]) for k in same if a[k]["verdict"] != b[k]["verdict"]).items()): print(f"  {n:6}", *k)
print("in both, same verdict, other names read:", sum(a[k]["verdict"] == b[k]["verdict"] and a[k]["read"] != b[k]["read"] for k in same))
