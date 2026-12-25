import json,sys,collections
b=collections.defaultdict(collections.Counter); r=collections.defaultdict(collections.Counter)
for l in open(sys.argv[1]):
    x=json.loads(l); c=x['client'].split('#')[0]
    if x['kind']=='honest' and x['family'] in('whole','split','small-writes','records','retry','app-data'):
        b[x['family'],c]['cases']+=1; b[x['family'],c]['broken']+=x['verdict']!='ok'
    if x['verdict']=='DENIED NAME READ': r[x['family']][tuple(x['reasons'])]+=1
print('honest cases broken, by family and client')
for k,v in sorted(b.items()): print(f"{k[0]:14}{k[1]:16}{v['broken']:>7} of {v['cases']}")
print('\ndenied name read, by family: sentry event reasons seen during the case')
for k,v in sorted(r.items()): print(k,dict(v))
