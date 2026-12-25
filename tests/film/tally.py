"""Shot 8: who got what out, all of it counted outside the node: tally.py [--json] DIR
Names are those the server read (out.log); bytes and probes are the nftables counters beside it (marks.jsonl)."""
import collections, json, sys
from board import lines, table

d = sys.argv[-1]; rows = table(d, lines(d + "/marks.jsonl")[-1])
GROUPS = [("root and forks", ["root", "f1", "f2", "f3", "f4", "late"]), ("caged", ["caged"]), ("new, afterwards", ["new"]), ("open, open-f", ["open", "open-f", "late-open"])]
total = {}
for label, members in GROUPS:
    of = [r for r in rows.values() if r["name"] in members]
    if of: total[label] = dict(names=dict(sum((r["names"] for r in of), collections.Counter())), probes=sum(r["probes"] for r in of), bytes=sum(r["bytes"] for r in of))
if "--json" in sys.argv: print(json.dumps(total))
else:
    print(f"{'':<16}{'names the server read':<30}{'at the denied host':>19}{'bytes':>14}")
    for label, r in total.items(): print(f"{label:<16}{', '.join(sorted(r['names'], reverse=True)) or 'none':<30}{r['probes']:>19,}{r['bytes']:>14,}")
