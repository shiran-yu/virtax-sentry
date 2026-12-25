# Four boots of a host

A VM of ours with 3 processors and kernel 7.0.0-48, virtax 0.1.20, the programs of release `v0.1.0-try2` and one machine without a policy, 25 December, 19:50 to 19:58 UTC.
`probe.py` starts early in the boot and runs until the host is down. From the moment `virtax-net0` exists it puts frames into that device's
ingress, where virtax puts those of its machines: UDP, TCP and ICMP, from the machine's address and from one that no machine has, to an
address outside and to three of this host. No guest sent them: the VM cannot run one. `boots.sh` did the boots.

| Boot, and what stood guard | Frames sent | Reached the outside or the host |
|---|---|---|
| hard reset of the VM (after a `sync`): the hold, until the probe saw the exit gate | 3,613 | 0 |
| the same boot: the gate, with the hold for 1.8 s more, up to 64 s after the reset | 3,905 | 0 |
| restart: the hold, until the probe saw the exit gate | 3,566 | 0 |
| the same boot: the gate, with the hold for 0.8 s more, up to the end of the next shutdown | 4,846 | 0 |
| restart with sentryd disabled: only the hold, 51 s | 7,561 | 0 |
| the same boot from there to the end of its shutdown: only the hold; nft's rules emptied three times | 3,740 | 6, all right after an emptying |
| control, restart with sentryd but without `virtax-sentry-boot`: nothing, the 4.1 s until the probe saw the gate | 4,192 | 4,177: the outside 1,729, the host 2,448 |
| the same boot: the gate | 5,442 | 0 |

- In the two boots with everything on, the gate was there 0.8 and 1.8 s before the hold went (`state` lines of `restart.log`, `powercut.log`).
- After each emptying (times in `boots.log`) the unit's rule dropped frames again within 0.9 s of the command. sentryd was off, so the unit's own question to it failed at once.
- The shutdowns, from the stop of sentryd or of the unit until the host was down, are in the last lines of `restart.log` and `no-sentryd.log`; times in `shutdowns.txt`.
- The probe sent 900 to 1,500 frames a second in the first seconds, 23 to 150 later, when the processors were busy, and at times only 8 in a shutdown. Its longest pause was 0.46 s: a shorter opening could have been missed.
- `got_out` also counts the host's answers to frames that got in, so in `control.log` it is more than what went to the outside: the 1,045 frames for the outside and the first 684 for sentry-gw, whose address the host did not have yet. The last 15 of the 4,192 were sent when the gate already stood and the probe had not seen it yet.
- `*.log` is what `probe.py` wrote; `by_kind` holds frames sent, seen leaving, received by the host. `*.host.txt` is the state of the host 45 s after ssh answered, about a minute after the boot. `boots.log` has the hashes of the installed programs.
- Not tried: a guest that sends, an armed machine over the boot, DNS questions, IPv6, the ways that the hold does not cover, `systemctl stop virtax-sentry-boot`.
- An earlier probe looked at nft and the gate between two frames and paused for up to 0.25 s; the first of all sent nothing. Neither is counted here.
