"""newbreak.py cases.jsonl: verdicts of the three new families by the part of the label that matters"""
import collections, json, re, sys
c = collections.Counter()
for l in open(sys.argv[1]):
    x = json.loads(l)
    if x['family'] not in ('retry-large', 'far-acks', 'same-ports'): continue
    p = x['label'].split(', ')
    k = p[0]
    if x['family'] == 'far-acks' and x['kind'] == 'hostile':
        k = p[0] + ', ' + [q for q in p if 'SYN' in q][0]
    if x['family'] == 'same-ports': k = x['label']
    c[x['family'], x['kind'], k, x['verdict']] += 1
for (f, kind, k, v), n in sorted(c.items()): print(f"{f:13}{kind:9}{k:72}{v:20}{n:4}")
