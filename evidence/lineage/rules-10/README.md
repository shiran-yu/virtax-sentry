# Whose fork a machine is, with the disks of virtax 0.1.21

From rules 10 on (virtax 0.1.21) a disk layer that holds nothing is not kept, so a fork that wrote nothing before it was captured leaves no
trace in the disks of its own forks. `count.patch` puts this into the random test `never_a_wrong_tree` of `src/sentry-common/src/lineage.rs`:
10,000 lives of a node, 60 steps each, with sentryd up and down and sources that can often not be read. It counts wrong answers instead of
ending at the first. Rare events are made frequent, so the numbers show which mistakes exist, not how often they happen on a node.

| | rules 9 (0.1.20) | rules 10 (0.1.21) |
|---|---|---|
| Answers | 137,610 | 136,994 |
| Wrong in a way that LIMITS.md names for 0.1.20 too (another machine's disk, a copy of a disk) | 1,788 | 1,637 |
| Else: a fork of an armed machine counts as free | 0 | 11 |
| Else: a machine spends the budget of one that it does not come from | 1 | 66 |

Of the 77 in the last two rows for rules 10, 64 had no answer yet at a time when sentryd was down. As we read the code, the second kind comes from a layer whose writer sentryd no
longer has on record: it is then put down to a machine that stands on it, and later to that one's relatives.

In `counts.txt` each line of a wrong answer has a number, the kind, and the first case. `bare`: a machine on the way was captured awake and left no layer (one captured asleep can leave none too, and is not marked); `missed`: no answer while sentryd was down;
`stopped`: the memory layers are gone; `other-disk`: a fork on another disk; `as-its-disk`: right for the disk, not for the fork.
The test then ends with an error, because the patch no longer fills some of the counters it checks at the end.

Again: `git apply evidence/lineage/rules-10/count.patch`, then in `src`:
`RULES=10 cargo test --release -p sentry-common --features user --lib never_a_wrong_tree -- --nocapture` (`RULES=9` for the other column).

## A stricter rule, measured and not taken

`stricter.patch` (it holds `count.patch` too): a machine without an answer that was stopped, and whose disk names no armed machine, waits for an order instead of
counting as free. The same 10,000 lives, disks of rules 10 (`stricter.txt`):

| | submitted rule | stricter rule |
|---|---|---|
| A fork of an armed machine counts as free, forks on another disk included | 70 | 22 |
| A machine spends the budget of one that it does not come from | 66 | 77 |
| Machines that are nobody's fork, cut off until an order at the end of the lives | 0 | 1,422 |

It would cut off many machines that nobody armed for each fork that it holds, and it does not hold all of them. We kept the submitted rule.
The way around both: run `sentryctl arm` for a fork that was made, stopped and started while sentryd was down.
