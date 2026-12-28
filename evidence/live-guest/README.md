# Runs with real guests

[`final/`](final/README.md) is the submitted build on virtax 0.1.20, [`virtax-0.1.21/`](virtax-0.1.21/README.md) four of its scripts on the next release, and [`public-v0.1.0/`](public-v0.1.0/README.md) all nine in public on both, with what failed; in [`public-v0.1.1/`](public-v0.1.1/README.md) all nine passed on 0.1.20 and 0.1.21 (and all 308 non-`sentry-peek` checks on 0.1.22); in [`public-v0.1.2/`](public-v0.1.2/README.md) all nine passed on 0.1.20, 0.1.21, and 0.1.22, and eight of nine (292 of 293 + 25 of 25, including `peek` and `breach` on `083012a2...`, with 1 `hello_closed` teardown drop in `u3-hello` b)) on 0.1.25. [`hotfix-new/`](hotfix-new/README.md) compares two old builds, `hotfix-old/` has the raw files of the older one. This file is about the other runs.

## `u3-hello-51664232975`: a check that failed

The build before the submitted one (`ec38d93`), virtax 0.1.20, kernel 7.0.0-1024-azure, 2026-12-24, 20:53 to 21:02 UTC. `u3-hello.sh` b) then wanted
all 6,000 allowed connections to work, and 64 timed out (limit 5 s, 62,534 ports): Linux took source ports again that it had used less
than 61 s before, and sentry drops such a SYN (LIMITS.md, Names and TLS). sentry was not changed for it. The check was: it now
counts the dropped SYNs, and fails if more connections fail than one for every four of them, or if fewer than 90 % work. The other 14 checks passed.

## Earlier runs, on one build of a part

Raw output of the script, not edited. GitHub-hosted `ubuntu-26.04`, kernel 7.0.0-1024-azure, one-node virtax 0.1.16,
2026-12-22, UTC. **Each on the older datapath, not on the submitted build.**

| Folder | Commit | When | What it shows |
|---|---|---|---|
| `breach-51038393097` | `0e8b7b3` | 10:49 | a breach closes the machine's net in virtax, also after sentryd or virtax-control was down; the old build leaves it open |
| `peek-51046844870` | `83a5db3` | 11:33 | which process holds a connection, read from the guest's memory: 6 settings, 270 lookups each |
| `exit-gate-51044683533` | `a834603` | 11:22 | a machine that starts while sentryd is stopped sends nothing to the outside |
| `u5-tree-51209184606` | `7f3d491` | 23 Dec, 00:38 | a machine and its 4 forks, which nobody armed, spend one budget of 20,000,000 bytes: 19,795,576 arrive outside; so do forks made after the breach, of a fork, while sentryd is dead, and after a sleep |
| `u5-tree-51224852349` | `d8ec802` | 23 Dec, 02:15 | the same, with all four forks sending at once: 19,795,696 bytes arrive; four forks of a machine without a policy, same offer, same run: 165,953,564 |

`u5-tree-51209184606`: the first two forks spent what was left in about 40 ms. The first packets of the other two came after
that and were refused for the budget (`sentryd-breach.log`), so only two forks spent at the same moment.
