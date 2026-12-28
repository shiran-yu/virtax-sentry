# Release v0.1.2 in public: virtax 0.1.20, 0.1.21, 0.1.22, and 0.1.25

28 December 2026, workflow `proofs` of this repository with the unchanged binaries of release v0.1.2 (`sentry-ebpf` `178965e1...`, identical to v0.1.0 and v0.1.1; `sentry-peek` carries offset tables for the three x86-64 guest kernels across virtax 0.1.20–0.1.25), GitHub-hosted `ubuntu-26.04` with 4 processors (Linux `7.0.0-1024-azure`; the `l1-ledger+u2-flows+u3-hello` runner of `52316064515` ran `7.0.0-1021-aws`). Each run was started once.

| Run | virtax | Guest kernel | Commit | Checks |
|---|---|---|---|---|
| `52316054360` | 0.1.20 | `272533ab...` | `8bd87e0`, tag v0.1.2 | 293 of 293 in eight scripts, and 25 of 25 in `live-demo.sh` (9 of 9 scripts passed) |
| `52316064515` | 0.1.21 | `272533ab...` | `279edb5` (branch `virtax-0.1.21-v0.1.2`) | 293 of 293, and 25 of 25 (9 of 9 scripts passed) |
| `52316072890` | 0.1.22 | `c4d54b16...` | `158b8fa` (branch `virtax-0.1.22-v0.1.2`) | 293 of 293, and 25 of 25 (9 of 9 scripts passed) |
| `52316082075` | 0.1.25 | `083012a2...` | `81c5ec5` (branch `virtax-0.1.25-v0.1.2`) | 292 of 293, and 25 of 25 (8 of 9 scripts passed, 317 of 318 checks; `peek`, `breach`, `u5-tree`, `u4-gate`, `u1-state`, `l1-ledger`, `u2-flows`, `demo` all passed; sole failure: 1 `hello_closed` drop in `u3-hello` b), see below) |

| | 0.1.20 | 0.1.21 | 0.1.22 | 0.1.25 |
|---|---|---|---|---|
| `u5-tree` f): a root (5 MB) and two forks (40 MB each), each looks the name up and uploads over TLS; IP wire bytes to port 443 on a budget of 20,000,000 | 19,783,070 | 19,790,154 | 19,771,558 | 19,748,646 |
| `u5-tree` f) control: one unarmed machine uploading 40,000,000 payload bytes over TLS (`u5-tree.log`) | 40,000,000 | 40,000,000 | 40,000,000 | 40,000,000 |
| `u5-tree` b): a root and four forks, upload to a port without the name check, the same budget | 19,788,104 | 19,792,378 | 19,778,572 | 19,750,598 |
| the same upload by four forks of a machine that nobody armed | 165,952,904 | 165,953,032 | 165,953,512 | 165,952,720 |
| `u1-state` a): forbidden probes that arrived, and deaths of sentryd in 100 kills | 0 of 88,192, 97 deaths | 0 of 83,520, 92 deaths | 0 of 102,912, 96 deaths | 0 of 90,944, 93 deaths |
| `u3-hello` b): allowed TLS connections that worked, of 6,000 opened quickly to one address | 5,892 | 5,920 | 5,944 | 5,914 |
| SYNs dropped there because the port was used less than 61 s before (`hello_syn_reuse`) | 544 | 423 | 313 | 476 |
| packets dropped there as `hello_busy` | 4 | 4 | 10 | 7 |
| packets dropped there for another IPv4 reason (`hello_closed`) | 0 | 0 | 0 | 1 |
| three ports used again 130.5 s after their last connection: time until they worked | 1.0, 1.1 and 2.0 s | 1.0, 1.0 and 2.1 s | 1.0, 1.0 and 2.1 s | 1.1, 1.1 and 2.0 s |
| `peek` c): answers right, `unknown` and wrong, of 270 while the guest starts processes without pause | 251, 19, 0 | 249, 21, 0 | 264, 6, 0 | 269, 1, 0 |

**Three guest kernels verified in `sentry-peek`:** `peek` (17/17), `breach` (42/42, including `f) who dialled`), and `u5-tree` (89/89) passed completely on all four virtax releases — covering `272533ab...` (0.1.20/0.1.21), `c4d54b16...` (0.1.22), and `083012a2...` (0.1.25, the same guest kernel image shipped by 0.1.23 and 0.1.24). Across all four runs (4,400 lookups in `peek` a)–e)), `sentry-peek` returned **0 wrong answers**.

**On virtax 0.1.25 (`52316082075`), the sole failed check:** `l1-ledger` (10/10), `u2-flows` (24/24), `peek` (17/17), `breach` (42/42), `u4-gate` (62/62), `u1-state` (29/29), `u5-tree` (89/89), and `live-demo.sh` (25/25) passed completely; `u3-hello` passed 19 of 20. The only failed check was `u3-hello` b) `IPv4 packets dropped for another reason: want 0, got 1`, with `"hello_closed": 1` among 6,000 rapid allowed TLS connections (`52316082075/u3-hello.log`):

- **What happened:** In the run's workflow artifact (`logs-l1-ledger+u2-flows+u3-hello`), `sentryd`'s audit log recorded a single `reason=hello_closed` drop at `14:39:33.626564Z` (`10.64.0.3 -> 198.51.100.4:443`), 3.35 s into `b)` during `openssl` with TSO on (which got 1,000 of 1,000) and the concurrent `again` check (which got 3 of 3). Zero connections failed because of it: the test server logged every accepted connection from `10.64.0.3` in `b)` (5,914 clients + 6 `again` = 5,920 of 5,920) as `example.com done`, and all 86 failed connections of 6,000 were SYNs dropped for `hello_syn_reuse` (476 drops; the check `connections that failed without 4 SYNs each for a port used less than 61 s before` passed `want 0, got 0`).
- **Exact mechanism (`src/sentry-common/src/hello.rs` -> `src/sentry-ebpf/src/hello_gate.rs`):** `HELLO_CLOSED` is emitted only from `why::CLOSED` in `judge()` (`src/sentry-common/src/hello.rs`, `rule::CLOSE`). Once `sentry_egress` sees the server's `RST` (`peer::RST`) or sees both sides' `FIN` with the guest's `FIN` acknowledged (`done`), or once the guest sends `RST`, `g.phase` transitions to `phase::CLOSED`. After that transition, the gate permits only `RST` or a bare `ACK` at `g.top` (`over && bare`) and drops any other segment (`TCX_DROP`) so a closing flow cannot be reopened against SYN-cookie servers. Under rapid full-duplex teardown (e.g. `tests/live/client.py` closing right after `recv(8)` while the server closes), a trailing or retransmitted guest segment (`FIN`, data, or late packet) reaching the TAP after `sentry_egress` has already marked the flow closed is dropped as `hello_closed`.
- **Impact and classification:** **0 unauthorized bytes leaked** (`hello_closed` is a fail-closed drop on an already-closing allowed connection; `u3-hello` d) passed 100% with 0 denied names read on the server or crossing the wire, and no forbidden probe or over-budget byte passed anywhere in the run). This is intended fail-closed product behavior (`rule::CLOSE`) triggered by a rare TCP teardown timing race under CI scheduling, caught by `tests/live/u3-hello.sh`'s drop-reason whitelist (which exempts only `hello_syn_reuse`, `hello_busy`, and `non_ipv4_blocked`). It is **not** specific to virtax 0.1.25 (`sentry-ebpf` is identical across all four runs and across v0.1.0–v0.1.2; 1 packet across 54,000 connections in 9 public runs).

Files: `checks.txt` (every check once, by script), `ended.txt`, `u3-hello.log`, `u5-tree.log`, `peek-churn.txt`. In `checks.txt` under `breach`, the line `FAIL control_api` is `sentryctl doctor` while the script has stopped virtax-control on purpose; it is not a check of the script.
