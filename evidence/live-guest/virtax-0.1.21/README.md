# The submitted build on virtax 0.1.21

virtax 0.1.21 was released on 25 December 2026, 11:51 UTC, after our final runs on 0.1.20. This is one run on it the same day, 12:24 to 12:38 UTC,
on a GitHub-hosted `ubuntu-26.04`, kernel 7.0.0-1024-azure, 2 processors: a new one-node cluster from the stock release, which virtax
starts with its rules 10 (`cluster.txt`, last line). The programs are those of the archive of commit `4314cce`, not built again (`build.txt`). The
scripts are those in `tests` under the tag v0.1.0; only the version in `tests/node/cluster.sh` was another.

| Script | Checks | Files |
|---|---|---|
| `live/u4-gate.sh` | 62 passed, 0 failed | `u4/` |
| `live/u1-state.sh` | 29 passed, 0 failed | `u1/` |
| `live/u5-tree.sh` | 75 passed, 0 failed | `u5/` |
| `live-demo.sh` | 25 passed, 0 failed | `demo.log` |

- Fork tree: 19,791,616 of 20,000,000 bytes got out of a root and 4 forks, 165,952,876 out of 4 forks of a machine without a policy.
- Kills: 0 of 96,064 forbidden probes arrived over 96 deaths of sentryd in 100 kills.
- **Not in this run:** `l1-ledger`, `u2-flows`, `u3-hello`, `peek`, `breach`. They ran later [in public](../public-v0.1.0/README.md), where `u3-hello` and `peek` failed. An upgrade from 0.1.20 was tried [in the lab](../../lab/upgrade/README.md).
- The printouts of the three `live/` scripts, the logs of the services and the captures are left out here. The times are those of the job on GitHub.
