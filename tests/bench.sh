#!/usr/bin/env bash
# Median of several runs of sentry-proof's measurement. Private maps and network namespace: a running sentryd is not touched.
# bench.sh [OUT.json] ; TRIALS=5 ITERS=50000 OBJECT=/usr/local/lib/virtax-sentry/sentry-ebpf
set -euo pipefail
DIR=$(mktemp -d); trap 'rm -rf "$DIR"' EXIT
for t in $(seq "${TRIALS:-5}"); do
  sudo "${PROOF:-sentry-proof}" --ebpf-obj "${OBJECT:-/usr/local/lib/virtax-sentry/sentry-ebpf}" --bench-iters "${ITERS:-50000}" --json-out "$DIR/$t.json" > "$DIR/$t.txt" ||
    { cat "$DIR/$t.txt"; exit 1; }
done
python3 - "$DIR" "${1:-}" <<'PY'
import glob, json, statistics, sys
runs = [json.load(open(f)) for f in sorted(glob.glob(sys.argv[1] + "/*.json"))]
rows = {}
for r in runs:
    for b in r["benchmarks"]: rows.setdefault((b["datapath"], b["iterations"]), []).append(b["mean_ns_per_pkt"])
print(f"kernel {runs[0]['kernel']}, {len(runs)} runs, ns per packet inside the program")
out = [dict(datapath=d, iterations=n, median_ns=statistics.median(v), least_ns=min(v), most_ns=max(v)) for (d, n), v in rows.items()]
for o in out: print(f"{o['median_ns']:>7.0f} [{o['least_ns']:.0f} to {o['most_ns']:.0f}]  {o['datapath']} (n={o['iterations']})")
if sys.argv[2]: json.dump(dict(kernel=runs[0]["kernel"], object=runs[0]["object_siphash"], runs=len(runs), rows=out), open(sys.argv[2], "w"), indent=1)
PY
