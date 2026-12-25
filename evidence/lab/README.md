# Lab runs: no real guest

Raw output, not edited. "Runner" is a GitHub-hosted `ubuntu-26.04` machine, kernel 7.0.0-1024-azure; "VM" is our
QEMU machine, kernel 7.0.0-48. Dates are 2026-12-22 where none is given, UTC. Line numbers in CLAIMS.md and LIMITS.md are lines of these files.

| Folder | Commit | Where, when | What it ends with |
|---|---|---|---|
| `datapath-51046958626` | `5491f68` | runner, 11:33 | 43 cases, 0 failed; the same cases on the build before, `63f99bd`, below: 18 fail |
| `datapath-vm` | the kernel programs that are submitted; tests of `eea6db9` | VM, 24 December, 18:52 | 85 cases, 0 failed |
| `datapath-kernels` | the kernel programs that are submitted, tests of the submitted tree | VM with Ubuntu's kernels 6.17.0-42 and 7.3.0-23, 25 December, 17:21 to 17:27 | on each: all seven programs load; 85 cases, 0 failed; then the hello rules alone, in test programs of their own: 500 connections, 15,724 guest segments, 0 differences between kernel and user space |
| `reboot` | the programs of release `v0.1.0-try2` | VM, 25 December, 19:50 to 19:58 | before the exit gate stood, in three boots: 0 of 14,740 frames got through; without the hold 4,177 of 4,192; 6 after nft's rules were emptied three times |
| `upgrade` | the programs of release `v0.1.0-try2` | VM, 25 December, 21:55 to 22:06 | virtax upgraded from 0.1.20 to 0.1.21 under sentry: 0 of 54,629 frames got through; the boot unit beside a hung sentryd; lines in `/etc/passwd` that hide sentry-gw's user |
| `install-upgrade-vm` | `4314cce` | VM, 24 December, 21:50 | install, upgrade, kills and uninstall: 60 checks, 0 failed; the scripts of `aa83dcf` for comparison |
| `unit-tests` | `b41520f`: `4314cce` with other texts and evidence | a Kaggle machine with 4 processors, built from scratch, 24 December, 23:04 | all crates under `src`: 363 passed, 0 failed, the ignored ones are named; the lines of the compiler are left out |
| `exit-gate-51043122093` | before `2fda08c` | runner, 11:14 | 1 check failed, a missing wait in the test |
| `exit-gate-vm` | working tree just before `2fda08c` | VM, 11:18 | 159 checks, 0 failed |
| `exit-gate-kernels` | the programs of release `v0.1.0-try2`, tests of the submitted tree | VM with Ubuntu's kernels 6.17.0-42 and 7.3.0-23, 25 December, 21:12 to 21:17 | on each: 169 checks of the exit gate, 0 failed; 5 tests of sentryd's sweep passed |
| `gateway-51050110296` | `f339062` | runner, 11:50 | `test.log`: 29 passed; `script.log`: the test of clients with search domains failed at its start |
| `install-51037334797` | `2d853a1` | runner, 10:44 | all checks passed; virtax's maps, sentryd's answers and `vx` are stand-ins |
| `hello-rules` | `91c8272` or shortly after | VM, 11:25 | 500 connections, 15,500 guest segments, 0 differences between kernel and user space |
