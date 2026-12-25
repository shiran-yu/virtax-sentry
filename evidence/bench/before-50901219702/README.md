# What a connection costs: virtax alone, a splicing host service, sentry (our old build)

A virtax author's question: *why parse TLS in eBPF, when with egress none a host service is the only way out and could read the name and splice the connection?* This is the measurement for it.

**Old numbers: build 50901219702 (commit a604027), before the flow table and the Hello Gate.** Those of the submitted build are one folder up.

## The arms
| | egress | who decides on the name |
|---|---|---|
| virtax alone | everything | nobody; no sentry program on any device (checked before each block) |
| reference | none | `tests/bench/splice`: a host service, registered as `[[cluster.host_services]]`. Answers allowed names with its own address, reads the ClientHello with rustls, checks the name, dials that name itself, relays with splice(2). "Copying" is the same program with `copy_bidirectional`. |
| sentry | everything, after `sentryctl arm` | sentry-gw for lookups, the eBPF programs for hellos |

Same guest image (python:3.14-alpine), same server and name server of ours in a network namespace behind a veth pair, same masquerading. Arms take turns inside each round and the order changes.

The reference is spared some work that sentry does: one list for all machines (no WhoIs), no byte counting, no event for what it refuses. It also answers a lookup itself, with its own address, where sentry-gw asks the name server outside and then notes the grant in the kernel; so the lookup row compares two different jobs. The machine must be told to use it as its name server, because virtax's own answers NXDOMAIN when egress is none; here the load asks it directly.

**It holds only a machine whose egress is none, and a fork does not inherit that.** Every Create must say `--egress NET=none` again; `../scripts/bench-start.sh` does. In run-51041308354 a fork of the reference's own machine made without it reached our server with all twelve hello forms, the nine denied ones included; with it, with none (table f, last two columns, one fork each).

## Files
- `../table.py RUN_DIR...` makes every table from the raw samples; its output is `table.md`.
- `run-51026263351`, `run-51034978737`, `run-51035315968`, `run-51039272195`, `run-51041308354`: a, b, c, d, f, five hosts. Copying ran in the first and the last two, a planned replacement (d) in the last two, sentry's own counters around each block too.
- `run-51033201397`, `run-51039137819`: e. The second tells each step of each try; `watched.txt` there is what crossed the devices. `unflagged.jsonl` there is **not used**: sentry was still attached to all machines while it ran; repeated without sentry in run-51041308354.
- `not-used-run-51030199405`: the first run of e, in no table. The script never removed disks, so virtax's pool was full (`pool-full.log`) and starts 57 on had no answer **in any arm**. Its forks are not used either: a 250 ms retry in the probe hid differences.
- The scripts of these runs are not kept here; `../scripts` holds the later ones. These were from a private repository (03e6af8; runs 51039137819 and 51039272195 from 5423854, the four before them from 627f671 or older).

## How to read them
- **Hosts differ more than arms do in places.** Pooled medians hide it, so `table.md` also gives the median of each run. With 4 rounds a host, a difference under 5 to 10% on one host cannot be told from noise. Sentry is not free: on two of five hosts 8 uploads were 8 and 9% slower, on one also 1 download, 8%, there in all 4 rounds.
- **With 8 connections both processors are busy all the time in every arm**, so CPU per GB is only the inverse of the throughput there, not a second result.
- **c has no network delay.** The server answers in some 30 us, so a few microseconds are a large share. The reference adds 8 to 28 us to a small request on one connection (copying 6 to 28); against a server 1 ms away that would be 1 to 3% (arithmetic, not measured).
- **Which relay is better depends on the host.** Copying loses in bulk, clearly but for one upload on the Intel host, where the two were level. For small requests it was better on the Intel host and level to slightly better on the two AMD hosts where both ran.
- **d, two different events.** "reference" and "both" kill the processes from outside. virtax takes that for a crash: it looks once a second and then pauses 1 s, doubled each time, so the seconds are its pause, not the price of an upgrade. "replaced" is the upgrade: one more allowed name in the worker's configuration and a restart of the worker, as `virtax-install up` does. The new copy then starts within some 5 ms of the old one's end (`worker-services.log`). For sentry the replaced service is sentry-gw. Connections through the reference are cut either way. It does not drain; from virtax's source a service that does would have 10 s, and the new copy starts only when the old one is gone.
- **e, Python's own part.** About 200 ms of every first answer in a fork are Python loading code at its first `getaddrinfo`, which sends nothing: no packet between the lookup's answer and the SYN (`watched.txt`). It is neither TLS (21 to 26 ms) nor the network. At a cold start the same step takes 36 to 45 ms; why it is slower in a fork was not looked for. In forks of a program that had connected once before its capture ("warm") it is 2 to 10 ms. A fork armed late spends it while it waits, so in "fork" it hides part of sentry's cost; "warm" and "the try that worked began" do not.
- **e, sentry has two groups.** sentryd attaches 100 to 340 ms after Create (it looks every 250 ms). In 18 of 48 forks of the two runs arming came later than 500 ms; in the second run `sentryctl arm` returned 401 to 508 ms after the attachment there, against 12 to 106 ms otherwise; lookups went through sentry-gw already, but SYNs did not leave, because egress stayed none (`watched.txt`, sentry-121). Where in `arm` the time goes is not found. In none of 12 warm forks did it happen; why is not known.

## What the numbers do not show
- **A real network.** A veth pair has no round-trip time, no loss and no line rate. 17 to 40 Gbit/s is what two processors moved here, so the bulk rows compare CPU cost; on a 10 Gbit/s card all arms may be equally fast. With a long way to the server, a relay that ends TCP near the machine may behave better or worse. Not measured.
- **A quiet machine.** Shared hosted runners with 2 processors, nested virtualisation, guest, server and node on the same two. Absolute numbers of different runs are not comparable; only ratios inside one round are put together.
- **More than one node, one kernel line (7.0) and one machine under load at a time.** No arm64, no 6.17, no move.
- **Encrypted bulk.** Bulk and small requests have TLS record framing without encryption; only a and e do real TLS.
- **sentry's time in e** includes the operator's commands (`vx`, `sentryctl arm`).
- **f** is twelve forms sent through ordinary sockets. The TCP-level forms (overlap, bad checksums, sequence tricks) are in `../../tapwire/before/runner/before/table.txt`, from the older rig; there this build let 4,607 of 65,193 cases through. A service that ends TCP is not open to that kind, by design; not measured here.
- The form "second hello" sends an unencrypted second ClientHello after an answered first one. An ordinary TLS server accepts that only after asking for a retry.
- Memory, many machines at once, and thousands of connections at once.
