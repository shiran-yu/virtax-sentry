# Which machine a fork comes from

Live runs on a hosted runner, one node, kernel 7.0.0-1024-azure, 2026-12-22. The node ran Virtax
0.1.16, the client `vx` was 0.1.17 (the only version that A:1 prints; both are in
`template-and-budget-51033057111/cluster-up.log`).
A = `origin-51022888595/script.log` (no sentryd), B = `fork-budget-before-51023248502/script.log`,
C = `template-and-budget-51033057111/script.log` (B and C: sentry build a604027). Upstream paths are
at virtax's commit 501444c. The rule that follows from this is `src/sentry-common/src/lineage.rs`,
which the submitted sentryd follows.

**Two traces last: the memory and the boot disk.** A fork's memory stands on layers named
`<machine that made it>.<time>` (`worker/bin/src/work.rs:2501`), lowest first: the first name is
that of the first ancestor, the topmost that of the machine it was made from. The worker keeps the
list in `/var/lib/virtax/worker/held.json` (mode 644, A:62).

| source | says | point, root, root's disk removed | who can change it | new machine on a copied disk |
|---|---|---|---|---|
| `held.json`, `under` | root and every ancestor (A:88, A:91) | stays (A:125, 148, 167); also worker and control restarts (A:188, 207) and the guest's own reboot (A:232) | host root only | empty list (A:38): no false positive |
| disk layers, `virtax-control layers` | the layers of every ancestor's disk, in order, but no machine's name (A:39, 42); whose a layer is has to be noted while it is live | stays, also after a stop and start (C:58) | host root, operator | looks like a fork (A:39): false positive |
| `Placed.from` | the point | last seen 98 to 478 ms after Create, first seen empty after 99 to 484 (A:6-28) | nobody | empty |
| `Point.of` | the captured machine (A:52) | goes with the point (A:124) | operator | - |
| Disk/Get | no origin field (A:53) | - | - | - |
| labels, tags | the point's, unless Create gives others: f2 (A:43) | stays | operator | none |
| vmm command line, cgroup, open files | no machine at all (A:67-75) | - | - | - |
| raft and control state on disk | holds the ids (A:76); a private format, not parsed | the root's id was still there (A:279) | host root | - |
| worker's journal | `captured point= machine=`, then `carry_on machine= point=` (A:282-287) | as long as the journal lasts | host root | - |
| boot_id | differed between root and fork here (A:78-80); a guest can overwrite it (A:83) | - | guest | differs |

**Where the memory loses it**
- Stop and start: the list is empty, as for a new machine (f2, A:241-244). The disk still shares a
  layer, as the copied disk does (A:244, 247).
- Many hibernations: over 8 layers are merged into one named after the machine itself. With
  relatives alive the root's layer stayed (A:258); with all of them removed it was gone at the 4th
  further cycle (A:269).
- **A parent can vanish while an older ancestor stays.** `kid` is a fork of `head`, `head` of a
  template. With `head` and its point removed and a sibling alive, kid's 6th sleep merged head's
  layer into one of kid's own (C:43, 44): the list then says template and kid, not head. Read alone
  it would put kid under nobody, also if head had a budget (nothing was armed here). head's disk layer was still there after 12
  sleeps (C:53) and after a stop and start (C:58). In upstream's source no change of the cluster's
  state takes a frozen layer out of a disk's chain; only an empty live one is renamed
  (`cluster/src/apply.rs:1969-1981`). That is so in 0.1.20 too, but no longer in 0.1.21
  (`7e5840b`): a cluster at rules 10 takes empty layers out ([what that does](rules-10/README.md), [LIMITS](../../LIMITS.md)).
- **A merged layer can be told by its name.** The number in a name is the time it was made. A merge
  makes a name that is later than that of the layer above it (`worker/bin/src/work.rs:7871-7884`; it
  runs on a machine whose own layer is there already). In A and C 49 different lists of layers are
  printed. 17 have a name later than the one above it, and these are 4 names, each from a merge:
  A:258, A:269, C:44, C:50. A list without one is whole since the last cold start.
- Hibernated or stopped: no entry (A:97, 239). It is back after the wake (A:106).

**Fork of a fork:** all ancestors in order (A:91). **Fork of a sleeping machine:** `from` is
`mch_<parent>.<time>`, not a point (A:100). **Four at once:** each has the root (A:21-28).

**A machine from a template whose source is gone:** its memory names the source (C:17, 20), and so
does `Point.of` (C:12). **A fork on another disk:** Virtax accepts a disk that is not a copy of the
parent's; the memory then names the parent, the disk does not (C:27-29).

**Timing**, 23 forks (A:6-28), ms after Create was sent, lowest / median / highest:

| | 12 plain | 3 with a guest service | 8 in two bursts of four |
|---|---|---|---|
| event of the new machine | 1.7 / 3.0 / 4.9 | 2.5 / 2.9 / 4.7 | 3.9 / 9.1 / 12.1 |
| Get right after it, answered | 5 / 7 / 12 | 7 / 8 / 8 | 14 / 17 / 22 |
| `held.json` has the fork | 40 / 50 / 68 | 49 / 55 / 58 | 58 / 81 / 131 |
| last Get with `from` | 98 / 113 / 137 | 338 / 348 / 353 | 307 / 340 / 478 |
| first frame on the TAP | 122 / 132 / 145 | 238 / 239 / 240 | 363 / 491 / 568 |

(The log counts all but the first row from the event; here `event_after_create_ms` is added.) The
Get right after the event saw `from` at 23 of 23. `held.json` was there before the first frame at 23
of 23, by 73 ms at least.

**Before forks shared a budget** (C): the root has 20 MB and spends 5 MB, then 4 forks offer 40 MB each. So the
total tells the cases apart: no budget 165 MB, one for each fork 85 MB, one for all of them 20 MB.

| bytes of the tree at the sink, IP level | | egress afterwards |
|---|---|---|
| forks made as anyone makes them | 165,195,209 (C:128) | 5 of 5 `everything` |
| each fork then armed with 20 MB of its own | 84,816,991 (C:248) | 4 forks `nothing`, root `everything` |
| one budget for the tree | built since: `evidence/live-guest/final/u5/` | |

- Forks are not armed: policy 0, flags 0, a name the root is denied is answered at 8 of 8 forks.
- The root alone is cut near its budget: 19,904,198 and 19,902,678 bytes, egress `nothing`. A fork
  made after that is open and sends 1 MB, in both cases.
- B is the first run, with forks that offered 20 MB each: 85,105,613 bytes (B:70). That equals the
  offer and is within 1 % of what a budget for each fork gives, so it does not show the cause.
- In B the payload of a sender that was cut off is logged late: B:112 says 5,001,034 for the root
  alone, 19,876,478 had arrived (B:95). The sink waited for another event before it wrote its count.
  Repaired for C. The IP-level column comes from nft counters and was right in both.
- The forks' first frames carry the root's address: 7 to 9 per fork in B (B:39-42), 5 to 16 in C.
  Upstream dropped as many as spoofed: 32 in B (B:37), 43 and 40 in C. The root's counters did not
  move. Own frames came 66 to 203 ms later.

`fork-budget.sh` (in the folder of C) fails on purpose with this build and is meant to run
unchanged as the after-measurement: at most 20 MB and 131,072 bytes of slack, and at least 19 MB, so
that forks that are simply blocked do not pass.

**Not shown:** a second worker or a machine that moves; `unsure: true`; sentryd down while forks are
made, and the rule itself on a node (only the tests in `lineage.rs`); the later build. `held.json` is
the worker's private file, and `virtax-control layers` prints for people: another shape of either
means that machines without a record are dropped.
