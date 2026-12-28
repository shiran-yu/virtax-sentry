# Tests

## With real guests, on GitHub's runners

Fork the repository, enable Actions, choose the workflow **proofs** and give it a name from the first column:

| Name | What it shows |
|---|---|
| `l1-ledger` | 10,000 numbered packets of each of 13 kinds, from an armed and from a free machine: where did each one end? |
| `u1-state` | 100 kills of sentryd at random times; addresses used again; budgets spent while sentryd or virtax-control is down |
| `u2-flows` | published ports, neighbours, open connections, 1 GB counted against the wire |
| `u3-hello` | real TLS clients with split hellos, other names, hellos that no library sends |
| `u4-gate` | machines that send from their first instruction: 50 cold starts, 50 forks, 20 wakes |
| `u5-tree` | forks of an armed machine come up under its policy, names included, and share its budget; since v0.1.1 also when they look the name up and upload over TLS by themselves (part f) |
| `breach` | what a spent budget leaves behind, and who spent it |
| `peek` | sentry-peek against what the guests say themselves |
| `demo` | `tests/live-demo.sh`: one name, one budget and a fork, against servers on the internet |

- The other scripts are in `tests/live`, with `.sh` behind the name.
- `all` runs all nine on three nodes side by side. Names joined with `+`, such as `u1-state+u5-tree`, share one node; put `demo` or `breach` last.
- In our final runs the scripts took from 50 seconds (`l1-ledger`) to 8 minutes (`u3-hello`), `u5-tree` 2 minutes; the log of `demo` has no times. The build and the node come on top; the workflow stops the build after 25 minutes and a node after 50.
- Leave `node` at `ubuntu-26.04`: all our results are from there. `ubuntu-24.04` has another kernel; we show no result for it.
- The log and raw files of a node are the artifact `logs-NAME`, kept for 14 days. Those of our final runs are in [evidence](../evidence/live-guest/final/README.md).

- One check can fail by chance although sentry did nothing wrong: `peek` c). `sentry-peek` may answer `unknown` while the guest starts processes without pause; more than 1 in 10 overall, or more than half of any case with five or more, fails the script. `churn.txt` must then still say `wrong answers: 0`.
- Our own runs had 2 processors, the public ones 4. The first public runs, of v0.1.0, failed in `u3-hello` and `peek`: [what and why](../evidence/live-guest/public-v0.1.0/README.md). Those of v0.1.1 [passed on 0.1.20 and 0.1.21](../evidence/live-guest/public-v0.1.1/README.md) (and all 308 non-`sentry-peek` checks on 0.1.22). Those of v0.1.2 [passed all nine scripts on 0.1.20, 0.1.21, and 0.1.22, and eight of nine on 0.1.25](../evidence/live-guest/public-v0.1.2/README.md) (292 of 293 + 25 of 25, including `peek` on 0.1.25's guest kernel, with 1 `hello_closed` teardown drop in `u3-hello` b)).

GitHub's hosted `ubuntu-26.04` runners have `/dev/kvm`, and a public fork pays nothing for them. The workflow builds sentry from
source, sets up a virtax 0.1.20 node from its stock release, installs sentry as the README says, and runs the script. With a tag in
the field `release` it builds nothing and tests the archive of that release; run it on that same tag. A fork has none until you push a tag `v*` to it.

## With real guests, on a host of your own

`tests/node/cluster.sh` is meant for a **throwaway** x86-64 host with Ubuntu 26.04, `/dev/kvm`, 24 GiB free and a user with sudo without a password: its head says what it changes.
On a node that runs virtax and sentry already, use only `tests/live-demo.sh`: it makes two machines and a fork of one, and removes them.

```bash
tests/node/toolchain.sh && src/deploy/build-all.sh     # what build-all.sh needs, then target/dist
tests/node/cluster.sh && tests/node/sentry.sh target/dist
ln -s target/dist bin && tests/live/l1-ledger.sh        # or any other; logs/ledger/ has the raw files
. ~/virtax-one/env && tests/live-demo.sh               # the demo needs the login that cluster.sh wrote
```

`cluster.sh` pins virtax, its installer and `vx` to 0.1.20; `VIRTAX_VERSION=0.1.21` in the environment takes another release. Not everything is pinned: `install-vx.sh`, the script that fetches `vx`, has
no version, and the image of the guests, `mirror.gcr.io/library/python:3.14-alpine`, is a tag that can change. If a node or a machine does
not come up, look there first. `live-demo.sh` also needs the servers of example.com and example.org to answer under each other's name, as they did in our
runs; if not, its first lines, for the machine without a policy, fail.

The scripts from `l1-ledger` to `breach` count outside the guest and outside sentry (packet captures, a server in a namespace of its own,
`nft` counters) and first show that their probes arrive where nothing stops them. `peek` compares with what the guest says itself, and
`demo` with the answers of the guest, `sentryctl` and `vx`. All nine print a line `PASS` or `FAIL` for each check and end with 1 if one fails.
If a script gives up because the rig does not work, it ends with 3, and `demo` with 2; a single failed check of the rig (`RIG` in its name) ends it with 1.
`tests/live/dry-run.sh SCRIPT [MODE]` runs `u4-gate.sh` or `u5-tree.sh` on a stand-in without virtax, to show that they can fail.

## Without guests

None of these needs KVM or a running virtax. The commands are for the root of a clone, after `build-all.sh`. Those with `sudo` also need
`bpftool`, which `toolchain.sh` does not install.

**Hostile hellos.** `src/sentry-tapwire` is the rig. It also needs `ip`, `tc`, `nsenter` and `ethtool`:

```bash
cargo +1.100.0 build --release --locked --target x86_64-unknown-linux-musl --manifest-path src/Cargo.toml --target-dir target -p sentry-tapwire
sudo target/x86_64-unknown-linux-musl/release/sentry-tapwire --object target/dist/sentry-ebpf --setup src/sentry-tapwire/setup/v2.json --out OUT --jobs 3
```

`OUT/table.txt` is the table behind "0 of 65,986". Our run took 179 s with 3 rigs in a VM, kernel 7.0 ([log](../evidence/tapwire/after/vm/after/run.txt)).
Without `--object` it is the control; ours ran with `--setup src/sentry-tapwire/setup/v1.json`.

**The programs on test frames.** `datapath.py` runs frames through the loaded programs. A small loader loads and pins them:

```bash
cargo +1.100.0 build --release --locked --manifest-path tests/gate/loader/Cargo.toml
sudo tests/gate/loader/target/release/loader target/dist/sentry-ebpf /sys/fs/bpf/sentry-check
sudo python3 src/sentry-ebpf/check/datapath.py /sys/fs/bpf/sentry-check; sudo rm -r /sys/fs/bpf/sentry-check
```

**The exit gate** against virtax's own programs, in namespaces: `sudo tests/gate/run.sh SENTRYD SENTRY_OBJECT VIRTAX_WORKER_OBJECT LOADER`.
The first two are in `target/dist`, the third is virtax's `worker/ebpf`, which you have to build, and the last is the loader above.

**virtax's own packet tests** with sentry in front: `tests/upstream/programs.patch`; its head says how.

**The hello rules** in a model checker: `src/sentry-model` ([how to run it](../docs/design.md)).

## The benchmark

The workflow does not run it. The scripts in `evidence/bench/scripts` are kept as they ran, from a folder `ci/` that is not in this
repository, so they do not start from where they lie. The relaying service and the load program are in `tests/bench/splice`.
[evidence/bench](../evidence/bench/README.md) has the raw samples and the command that makes the tables from them.
