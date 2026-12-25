# tapwire on the submitted build

- `vm/after`: all cases, one line for each family in `table.txt`. 0 of 65,986 hostile cases let a server read a name without a grant.
  `run.txt` has the date (24 December 2026), the kernel (7.0.0-48, our VM), the arguments and the hashes. The object, `sentry-ebpf` with
  sha256 `178965e1...`, is the one in [`live-guest/final/u5/build.txt`](../../live-guest/final/u5/build.txt).
- `vm/live`: real clients through sentry. `vm/live-control`: the same without sentry. These two logs record no hash, kernel or date.
- The control for the hostile cases, without sentry, is [`before/vm/final/control`](../before/vm/final/control/table.txt): 62,984 of 65,986.

What the rig is and what it does not show: [`before/README.md`](../before/README.md). How to run it: [`tests/README.md`](../../../tests/README.md#without-guests).
