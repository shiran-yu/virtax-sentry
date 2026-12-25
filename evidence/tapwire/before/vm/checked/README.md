# The rig after its independent check (2026-12-22)

The numbers in README.md, CLAIMS.md and docs/design.md come from `../final`: the same runs on 24 December with the rig as it is in this tree, which has 16 more hostile cases in `retry`.

These runs replace `../before`, `../control` and `../new-cases` wherever a number is quoted. Those stay as raw output of
the older rig. Rig commit 10158e4, objects unchanged: `sentry-ebpf` of a604027 and the Hello Gate rules of f6eba8a.

| What was wrong | Repair | Shown by |
|---|---|---|
| The model server joined overlaps by one rule for the whole connection. Linux keeps the newer segment where that starts lower, the older one where the newer starts inside it, and may merge neighbours | The model also follows `tcp_data_queue_ofo()`, with every way to merge; family `overlap-mixed` | `linux-overlaps.txt`: a real socket read none of the kept cases in a way the rig does not list |
| The honest sender joined a refused head with a tail the server had acknowledged | It sends again only what is missing. `--no-sack` gives the other server, where Linux does join | `linux-resend.txt` |
| 46 honest cases began with, or held, an empty handshake record, which RFC 8446, 5.1 forbids | gone from the honest cases; family `prefix` has them as hostile | `honest_streams_have_no_empty_record` |
| The number of hostile cases included some that cannot reach a server with anything forbidden | `reach.txt`: control at every position beside the run with sentry | `reach.py` |
| "Go read it in none" of the retried handshakes could not have been otherwise: Go reports the first name only | `check.py` counts Go's error for a changed second hello, and tries it on one that must pass | `*/real-servers.txt`, last lines |
| Found on the way: the enlarged second hello of `retry-large` had record version 0x0301. Go refuses that | the version of the original record stays | `changed_hellos_keep_their_name` |

`tests-before-and-after.txt`: four new tests fail on the old code. One still failed on the first repair, because a mix of
many one-byte segments had too many ways to merge; the recorded mixes now fill each gap with one segment.
`tests-before-and-after-2.txt`: the version test fails before its repair, then all 9 pass, clippy and fmt too.

## Results

| Run | Hostile | Denied name read | Honest | Broken | Late |
|---|---|---|---|---|---|
| `before`: build a604027, server with SACK (Linux' default) | 65,970 | 5,023 | 60,335 | 24,015 | 31 |
| `before-no-sack`: same, server without SACK | 65,970 | 5,023 | 60,335 | 19,082 | 4,964 |
| `control`: without sentry | 65,970 | 62,984 | 60,335 | 0 | 0 |

- Of the 65,970 hostile cases 1,177 bring nothing forbidden to a server even without sentry (`reach.txt`): 320 in
  `prefix`, 833 random, 16 `overlap`, 8 `retry`. A denied name reaches a server in 62,984 without sentry, in 5,023 with it.
- In 18 random cases only the run with sentry lets a denied name through: the segment that hid it was the one dropped.
- `overlap-mixed`: 192 of 192 read without sentry, 96 of 192 on a604027 (all that begin one byte early), 0 of 192 on the
  gate rules f6eba8a. The rest of `gate-f6eba8a` is as before: 48 of 384 `far-acks`, 96 of 128 `same-ports`, 60 of 96 honest
  `retry-large` broken.
- `old-and-new-rig.txt`: against `../before`, with the server without SACK, only the changed families and 4 random cases
  differ. With SACK 4,933 more honest flows are broken; they were "late" before.
- `linux-overlaps.txt`, column "neither rule alone": cases the old model could not have listed. "missed by rig": 0.

## Files

`run.sh` (one run in the VM), `runs.txt` (its output, sha256 and digests), `compare.py`, `reach.py`. `arrivals.jsonl.gz`: what
came out where bytes of the stream came with two values, for `linux_tcp.py replay`; the control's is not kept (4 MB, sha256 182fffd0...).

```bash
sudo ./sentry-tapwire --object OBJECT --setup v2.json --out after --jobs 4       # digest: sort after/cases.jsonl | md5sum
sudo ./sentry-tapwire --setup v1.json --out control --jobs 4
sudo unshare -n python3 -I hellos/linux_tcp.py replay after/arrivals.jsonl control/arrivals.jsonl
```

## Not shown

- Linux is one server. A stack that decides overlaps in yet another way is not in the model: "newest wins" and "oldest wins"
  for all overlaps, and Linux, are.
- Linux' merging depends on buffers and on the shape of a tree. The model lists every outcome of merging. It agrees with
  400 random mixes recorded on kernel 6.18 (unit test) and with the kept cases on 6.18 and 7.0; more was not compared.
- "Late" and "broken" follow a sender model of 4 rounds. `../live` has real clients.
