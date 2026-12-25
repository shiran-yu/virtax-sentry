# tapwire on the build before the Hello Gate

`src/sentry-tapwire` writes frames with a virtio header into a TAP, through `sentry_ingress` at the TAP's tcx
hook and a counting stand-in for upstream's program, and reads what comes out on the wire behind them. A
model server joins the segments; what it would read as server name is decided by the tls-parser crate, not by
sentry's code. rustls is asked in the same run, OpenSSL and Go afterwards (`real-servers.txt`).

**Quote numbers from `vm/final` only** (and `live.txt` for real clients). An independent check found faults in the rig:
its server joined overlapping segments unlike Linux, its honest sender helped itself in a way Linux does not, and a few
"honest" cases were none. `vm/checked/README.md` has the repairs and the first runs after them, `vm/final` the runs with the rig as it is in this
tree. The other directories are the raw output of the older rig.

Object under test: `sentry-ebpf` of commit a604027 (hotfix build, run 50901219702). `old`: run 50895354418.

| Path | What it is |
|---|---|
| `vm/checked` | **the repaired rig**, all families, VM only: with and without SACK, control at every position |
| `vm/before`, `runner/before` | older rig, all cases, on virtax-dev (kernel 7.0.0-48-generic) and on the hosted runner (7.0.0-1024-azure, run 50980155164) |
| `*/control` | the same rig without sentry in the chain: every 5th position |
| `vm/old` | the build before the hotfixes, every 5th position |
| `*/live`, `*/live-control` | real OpenSSL, curl, Go and rustls clients through the chain, TSO on and off |
| `vm/new-cases/v1`, `.../control` | families added later: `retry-large`, `far-acks`, `same-ports` |
| `vm/new-cases/gate-f6eba8a` | the Hello Gate rules **before** their fix, as a kernel program: shows that the rig notices two faults that an outside review had found in them |
| `vm/digest-with-new-rig.txt` | rig 76ec81a, with three new families, still gives the `before` cases, digest a13dee45... |
| `vm/repeat-with-final-rig.txt` | the same check for commit ece617b, and the digests of `vm/before` and `runner/before` |
| `vm/c0-object-*.txt` | a later object of the old rules with `setup/v1.json` (same digest) and `setup/v2.json` (maps are filled, nothing reads them yet) |

In each directory: `table.txt` (summary), `cases.jsonl.gz` (a line per case), `streams.jsonl.gz` (up to 3 delivered
streams per family, client and verdict), `real-servers.txt` (what OpenSSL and Go read from those).
`build.txt`, `sha256.txt`, `host.txt`: commits, binaries, kernel.

## Run it again

These commands are for this old build. For the submitted one see [`tests/README.md`](../../../tests/README.md#without-guests).

```bash
cargo build --release --locked --target x86_64-unknown-linux-musl -p sentry-tapwire     # in src/
sudo ./sentry-tapwire --object sentry-ebpf --setup v1.json --out before --jobs 4        # 150 to 190 s on the VM
sudo ./sentry-tapwire --setup v1.json --out control --jobs 4
python3 hellos/check.py go-client OUT/streams.jsonl
sudo unshare -n python3 -I hellos/linux_tcp.py replay OUT/arrivals.jsonl
```

Needs root, `ip`, `tc`, `nsenter`, `ethtool`, `bpftool`; makes and removes its own namespaces and pins. For ABI v2 use
`--setup v2.json`: programs, maps and policy are data in `src/sentry-tapwire/setup/`. `sort cases.jsonl | md5sum` is
the digest: 20507a09... for `before` with the repaired rig, seen in two runs. The older a13dee45... belongs to the older
rig (up to 76ec81a) and cannot be had from the new one, because cases were added and removed.

## What the table does not show

- No guest is involved: the rig writes to the TAP as the VMM does, by `write()`, not by vhost. Behind the TAP stands a
  stand-in, not upstream's program. IPv4 only.
- `late` counts on a resend. In the older runs the sender joined segments that a server with SACK, the usual case, had
  acknowledged; Linux does not. BROKEN 19,097 is therefore too low for Linux guests, `vm/checked/before` has 24,015.
- `BROKEN` is not a share of real traffic. The families try every split position and every record cut once; most real
  hellos are not cut like that. `live.txt` has the figures for real clients.
- `DENIED NAME READ` means that a server could read the name if its TCP is Linux' or lets the newest, or the oldest, bytes
  win everywhere, and its TLS is lenient. Other ways to join overlaps are not covered. `real-servers.txt` tells how many of
  the kept streams OpenSSL or Go read that way. Its Go column is always 0 for retried handshakes; only the files in
  `vm/checked` show Go's refusal there. The attacker controls the
  guest's kernel; whether an address is granted at all still limits where he gets.
- Every case has one flow on one CPU, with time standing still: no races, no expiry, no full maps.
- 0 violations in a family means none in these cases, not that none exist.
