# Hotfixes with running guests: old build against new build

GitHub-hosted `ubuntu-26.04`, kernel 7.0.0-1024-azure, one-node virtax 0.1.16, 2026-12-21. Run from a private repository; both runs used the same script, `hotfix-live.sh` (copy in this directory).

| | `../hotfix-old/` | `hotfix-new/` |
|---|---|---|
| run | 50906871973 | 50906740078 |
| build run, source commit | 50895354418, `190bb19` | 50901219702, `a604027` (`src/` and `tests/` identical to `c333499`) |

Machines: `free` 10.64.0.2 has no policy, `held` 10.64.0.3 is armed for example.com, `capped` 10.64.0.4 is armed with a 300,000-byte TX quota and action `egress_none`. The server (198.51.100.2) and the caller (198.51.100.3) are ours, in the network namespace `out`. Arrivals are counted there, not on the TAP.

| Part | Old | New |
|---|---|---|
| a) ordinary traffic of `held`, 7 checks | 7 as wanted | 7 as wanted |
| b) after the breach | `vx` says `[]`, verdict 3 (rules) with 0 rules | `vx` says `nothing`, verdict 2 |
| b) sentry detached from the TAP, 6.1 s: probes that arrived | 2261 UDP, 283 TCP | 0 UDP, 0 TCP; virtax dropped 2560 for `egress` |
| b) still detached, egress opened by hand (control), 5.1 s | 1877 UDP, 234 TCP | 1857 UDP, 232 TCP |
| c) forbidden probes `held` sent, over 5 `systemctl restart` and 5 SIGKILL | 15624 UDP, 1953 TCP | 13866 UDP, 1733 TCP |
| c) of those, arrived | 10746 UDP, 1344 TCP | 0 UDP, 0 TCP |
| c) policy of `held` after each restart | policy 0, flags 0 | policy 1, flags 31 |
| c) `sentryctl doctor` at the end | exit 0, all healthy, although `held` has no policy | exit 1, because `free` and `capped` have no policy; `held` is OK. For a node with such machines there is `--allow-monitor-only` |
| c) sentry's own drops of `held` during c) | 6000 | 15603, for 15599 probes sent |
| d) outside to a published port of `free` / of `held` | 3 of 3 / 0 of 3 | 3 of 3 / 0 of 3 |
| d) machine to machine, neither armed / `free` to `held` / `held` to `free` | 3 of 3 / 0 of 3 / 0 of 3 | 3 of 3 / 0 of 3 / 0 of 3 |
| e) process named in sentryd's events | none | none |

d) and e) are not touched by the hotfixes; both were done in later builds: d) see `../final/u2` a) and b), e) see `../final/breach` f), with reading of guest memory switched on. Reason for e): the unit's capability set lacks CAP_DAC_OVERRIDE and the socket is `srwxr-xr-x virtax-sentry-gw`, so connecting gives `[Errno 13]`. The same question with CAP_DAC_OVERRIDE added gets pid, exe and command line.

## Third runs: what the table above leaves open

`third-run-50926481541/` (new) and `../hotfix-old/third-run-50927767911/` (old), same two builds, script as run at commit `31b1f0b` (copy in the new one). `checks.txt` holds pass and fail per check. The script now exits 1 when a check of a, b, c or f fails: the new build passes all of them, the old build fails. d) is printed but does not count (`COUNTED` at the top of the script).

| Part | Old | New |
|---|---|---|
| a) ordinary traffic of `held`, 7 checks | 7 as wanted | 7 as wanted |
| b) sentry detached, 6.1 s: probes that arrived | 2294 UDP, 287 TCP | 0, 0 |
| b) the upload that had tripped the 300,000-byte quota | went from 226,884 to 720,896 bytes at the server once sentry was detached | nothing more arrived |
| c) forbidden probes `held` sent / arrived | 15614 UDP, 1951 TCP / 10781, 1348 | 15374 UDP, 1921 TCP / 0, 0 |
| c) sentry's own drops of `held` during c) | 5948 | 17295, exactly the probes sent |
| c) allowed name to our server throughout the restarts, by new connections and by one that stays open | 812 rounds, 0 failed | 798 rounds, 0 failed |
| c) `held` after the last six restarts, policy not applied again: 7 ordinary checks / 9 hellos as wanted | 4 / 2 | 7 / 9 |
| f) denied name, plain hello of 517 B and of 1520 B | dropped, dropped | dropped, dropped |
| f) denied name behind an empty handshake record, an empty CCS record, an alert, or with record version 0x02 | all four reach the server | all four dropped |
| d) unasked traffic from port 8080 of `held` to the server and the caller, before its server starts and after it stopped | 0 arrived | 0 arrived |

Controls: all 9 hellos and all unasked traffic of `free` arrive at the same server; `held` cannot reach it before its address is granted. On the old build the allowed traffic also survives, because everything is open there.

The case "denied name behind an urgent byte" says nothing about the fix: Linux sends the urgent byte in a segment of its own, so the hello stands alone and both builds drop it. Byte and hello in one segment was not sent by a guest.

## Files (same names in both directories)

- `script.log`: everything the script printed, in the order a, e, d, c, b
- `build.txt`: source commit and SHA-256 of the binaries, kernel
- `ordinary-free.txt`, `ordinary-held.txt`: a). `MISS` on `free` is the control: nothing stops it
- `restart-table.txt`, `marks-restart`: c), arrivals per time window and the times of the windows. `free` sends the same probes throughout, so the server was listening in every window
- `egress-table.txt`, `marks-egress`: b), the same for `capped`
- `sink.log.xz`: every arrival at the server (time, kind, sender, probe number or source port)
- `sink-syn.txt.xz`: the SYNs in the server's own capture, for the SYN columns. Unpacked as `sink-tcpdump.txt` beside `sink.log`, it lets `count.py` (inside the script) print both tables again
- `virtax-drops.txt`: drop counts the virtax worker logged itself
- `attribution-events.txt`: e), sentryd's events of the test flow
- `inbound-host-tcpdump.txt`: d), packets of the caller on every device of the node (first 400)
- `sentryd-breach.log`, `sentryd-without-events.log`, `sentry-gw.log`: daemon logs
- `first-run-*/`: earlier runs (new 50903555233, old 50905150238). They show the same for a), b) and c). Their outside-to-port lines in d) are void: the answers left by the card instead of coming back, `free` failed too. In 50903555233 the first question of e) failed on a file path, and the count of virtax's drops printed an error

## What this does not show

- `held` sent about 350 datagrams and 45 connects a second, so an opening of a few milliseconds could fall between two probes in c). None of those sent slipped through.
- f) covers only the hidden hellos in the table above, as one segment each from an ordinary socket. Split, overlapping and second hellos and checksum offload were not tried on this build; for the submitted one see `../../tapwire/after`.
- The unasked traffic of d) fails on this build because everything ungranted fails. It became a real test in later builds, which let answers out. Machine to machine has no such negative case: later builds allow it within a network by default.
- c) restarts sentryd with the same machines still running. A machine created or replaced while sentryd is down was not tested.
- b) is one breach per run, with the control API up. Retry after a failed call, and a breach right after a restart, were not tested. The server's address was granted by hand on the control socket because it has no public name.
- b) checks new traffic to an outside address. Answers through a published port and machine-to-machine traffic under `out: nothing` were not tested.
- In b), the probes in the last window (40 new, 69 old, UDP and TCP together) arrived before sentry was attached again.
- In d), the caller's packets were put on the card's ingress with `tc mirred`, and the answers taken off its egress by a small tcx program. They did not cross a physical wire.
