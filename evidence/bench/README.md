# What a connection costs: virtax alone, a relaying host service, sentry

One of virtax's authors asked why sentry parses TLS in eBPF, when with egress none a host service is the only way out and could read the name and relay the connection. This is the measurement for it.

Build: commit 4314cce, packed by the release workflow in our private repository, on virtax 0.1.20, 24 December 2026. The tables are in [`tables.md`](tables.md). From the root of a clone, this makes them again from the raw samples:

```bash
python3 evidence/bench/table.py evidence/bench/run-51674695227 evidence/bench/run-51673756392     # prints tables.md
```

## The arms
| | egress | who decides on the name |
|---|---|---|
| virtax alone | everything | nobody; no sentry program on any device, checked before each block |
| reference | none | `tests/bench/splice`, a small service of ours, registered as a host service. It answers allowed names with its own address, reads the hello with rustls, dials the name itself and relays with splice(2). "Copying" is the same program without splice(2). |
| sentry | everything, after `sentryctl arm` | sentry-gw for lookups, the eBPF programs for hellos |

Same guest image, same server and name server of ours in a network namespace behind a veth pair. The arms take turns inside each round and the order changes.

The reference is leaner than a real service: one list for all machines, no byte count, no log of refusals.

## Where sentry is worse
- **A lookup** takes 1.41 ms instead of 0.23, 6.3 times as long. For each name sentry-gw asks virtax which machine is asking, asks sentryd whether the name is allowed, asks the name server, and answers only after sentryd has confirmed that the address is granted (`src/sentry-gw/src/dns.rs`). How the time divides among these steps was not measured. The reference answers at once with its own address, so the two do different jobs. On our old build it was 1.5 times.
- **The first answer of a fork** comes 36 ms later (433 against 397 ms), 48 ms later if its program had connected before the capture (262 against 214). 12 starts each. That includes the operator's `sentryctl arm`.
- **Downloads** run at 0.90 (one) and 0.92 (eight) of the speed of virtax alone, uploads at 0.98 and 0.97.
- **With 8 connections of small requests** the median request takes 1.24 times as long, and 0.95 times as many are done.
- **A new TLS connection** took 1.12 times as long, 0.92 to 1.28 in the four rounds. In the earlier run it was 0.99, so this is within what we cannot tell apart.

## Files
- `run-51674695227`: a, b, c, d and f, one node, four rounds. `run-51673756392`: e, one node, 111 starts, every one with an answer.
- `earlier-51666872449`: the same as the first, on commit ec38d93, another node. The kernel programs are the same bytes, sentryd and sentryctl were changed after it. It is not part of `tables.md`; its own tables lie beside it.
- `failed-51668522760`: e on ec38d93, stopped after 16 starts. `sentryctl arm` gave up on every new fork (4 of 4): it took the answer from before the fork's origin was known for a refusal. Repaired in 4314cce. In `run-51673756392` it worked for all 37 machines.
- `before-50901219702`: our old build, seven runs on seven nodes, with its own README. It explains part e step by step.
- `scripts/`: as they ran, from a folder `ci/` of our private repository. The starter `ci.sh` is not here, so they do not run from this place as they are.

## How to read them
- **One node for each part.** On the old build nodes differed more than arms did in places. A difference under 5 to 10% cannot be told from noise.
- **With 8 connections both processors are busy all the time in every arm**, so CPU per GB is only the inverse of the throughput there.
- **c has no network delay**, so a few microseconds are a large share.
- **d, two different events.** "reference" and "both" kill the processes from outside. virtax takes that for a crash and pauses before it starts them again. "replaced" is the upgrade. For sentry the replaced service is sentry-gw, and new lookups fail for about 2.3 s then; connections to an address already known go on at once.
- **f.** A hello counts as answered once our server has read a whole name and replied. That is not the same test as in the runs of the old build. Each form was sent once for each arm.
- **f, two columns of the reference.** A fork does not inherit egress none. Made without repeating it, a fork of the reference's machine reached our server with all twelve forms, the nine with a denied name included.

## What the numbers do not show
- **A real network.** A veth pair has no round-trip time, no loss and no line rate.
- **A quiet machine.** Shared hosted runners with 2 processors; guest, server and node on the same two. Only ratios inside one round are put together.
- **More than one node at a time, another kernel line than 7.0, arm64.**
- **Encrypted bulk.** Only a and e do real TLS.
- **Memory, many machines at once, thousands of connections at once.**
