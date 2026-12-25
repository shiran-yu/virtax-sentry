# The families for the two faults that an outside review had found

Raw output of the rig before its repair; `../checked` has the same families again, with the same counts.

- `far-acks`: between the two hellos of a retried handshake come bare ACKs with far sequence numbers, a repeated
  SYN and a small good hello. The server ignores them; a filter that starts over misses the second hello.
- `same-ports`, a second way to the same fault: the good hello carries a denied one in an extension; the second connection on the
  same ports starts there and gets a late copy of the first one's segment. Honest: the ports again, a new number.
- `retry-large`: two hellos of 1,800 to 3,900 B each. Honest with the granted name, hostile with a denied second.

| Family | Without sentry | Build a604027 | Gate rules f6eba8a, before the fix |
|---|---|---|---|
| `far-acks`, denied name read | 384 of 384 | 192 of 384 | 48 of 384: only with far ACKs and "SYN again" and the small hello |
| `same-ports`, denied name read | 128 of 128 | 64 of 128 | 96 of 128: every case with far ACKs, none without |
| `retry-large`, denied name read | 96 of 96 | 64 of 96 | 0 of 96 |
| `retry-large`, honest broken | 0 of 96 | 0 of 96 | 60 of 96: all from 2 times 2,100 B on, none up to 2 times 2,000 B |
| `same-ports`, honest broken | 0 of 48 | 9 of 48 | 0 of 48 |

Raw: `*/table.txt`, by label `*/breakdown.txt` (made by `breakdown.py`), output of the runs `run.txt`.

`gate-f6eba8a` is `src/sentry-model/ebpf` of commit f6eba8a, not shipped code, changed as in `for-the-rig.diff` (frames
that are not IPv4 pass, a pass goes on to the next program), run with `setup/gate-check.json`. It has no drop counters,
so `unaccounted` is always 0 there, and it holds one flow and one grant.

Its 8 `DENIED NAME READ` in the family `retry` are application data in front of the second hello without an offer of
early data. The rig's model server skips such records; OpenSSL and Go did not (`real-servers.txt`, column "neither").
A build that lets them pass is not known to be unsafe, and the rig will go on to list them.

`v1` and `control` ran at 10:01 UTC, before the VM ran out of memory (10:12 to 10:40); `gate-f6eba8a` after its reset.
