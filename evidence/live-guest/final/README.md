# The submitted build with real guests

Commit `4314cce`, virtax 0.1.20, GitHub-hosted `ubuntu-26.04`, kernel 7.0.0-1024-azure, 24 December 2026, 21:50 to 22:18 UTC (the log of `demo` has no times).
All nine `build.txt` are the same: they name the commit, the SHA-256 of each installed file, the kernel and virtax's version.

| Folder | Script in `tests` | Checks |
|---|---|---|
| `ledger` | `live/l1-ledger.sh` | 10 passed, 0 failed |
| `u1` | `live/u1-state.sh` | 29 passed, 0 failed |
| `u2` | `live/u2-flows.sh` | 24 passed, 0 failed |
| `u3` | `live/u3-hello.sh` | 18 passed, 0 failed |
| `u4` | `live/u4-gate.sh` | 62 passed, 0 failed |
| `u5` | `live/u5-tree.sh` | 75 passed, 0 failed |
| `breach` | `live/breach.sh` | 42 passed, 0 failed |
| `peek` | `live/peek.sh` | 17 passed, 0 failed |
| `demo` | `live-demo.sh` | all passed |

- `checks.txt` has a line for each check; `demo` has them in `script.log`.
- A check with `RIG` in its name, or `control` at its start, is about the test itself, for example whether the probes arrive where nothing stops them.
- `script.log` is everything the script printed. Except in `demo`, it begins with the time, the commit of the build and the commit of the test scripts. The second is of the private repository for the runs; the scripts there are the same as in `tests` under the tag v0.1.0 here.
- `sentryd.log` and `sentry-gw.log` are the logs of the two services, `server.log` that of our server in a network namespace on the same host. `demo` has none of them.
- The packet captures are not kept. `*.pcap.err` is what `tcpdump` said while it made them.
