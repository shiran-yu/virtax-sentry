# virtax upgraded under sentry

A VM of ours with 3 processors and kernel 7.0.0-48, 25 December, 21:55 to 22:01 UTC: virtax 0.1.20, the programs of release `v0.1.0-try2`
(`sentry-ebpf` 178965e13812…), one machine armed with `--allow example.com --max-tx-bytes 1000000`. Then `version` in `cluster.toml` was
set to 0.1.21 and `virtax-install up` of 0.1.21 was run, first with the machine running, then with it stopped. sentry was not touched.
`steps.sh` holds the commands. `probe.py` is that of [the reboots](../reboot/README.md), without a guest: it puts frames where virtax puts those of its machines.

| What | Result | Where |
|---|---|---|
| `virtax-install up` while the machine runs | it refuses: "the cluster's only worker has to change and runs machines … nothing was changed" | `upgrade.txt` |
| the same with the machine stopped | 0.1.20 to 0.1.21 in 40 s; virtax's own programs at two exits are new ones (379 to 533, 380 to 534), sentry's are the same as before (264, 265, 278) and still first | `before.txt`, `upgrade.txt` |
| probe frames sent during those 40 s, about 1,360 a second | 54,629, of which 0 reached the outside or the host. The exit gate was seen in place all the time | `upgrade.log`, `at` 192.8 to 233.0 |
| `sentryctl doctor`, asked again and again during those 40 s | no `FAIL` | `upgrade.txt`, "doctor meanwhile": it prints changes only |
| the machine started again on 0.1.21 | both programs on its new TAP, before virtax's; policy and limit as before; `doctor`: 14 ok, 0 failed | `upgrade.txt` |
| a restart of the host after it | the same | `after-reboot.txt` |

Controls, on the same VM afterwards (`control.txt`): with `sentryctl gate off` for 3 s the probe saw 1,788 frames leave, the host's answers among them, and 2,655 arrive at the host, and none after `gate on`.
The loop around `doctor` showed a sentryd that was stopped within 0.3 s.

**Two more things that LIMITS.md had only from reading:**
- `hung.txt`: sentryd stopped by SIGSTOP, `virtax-sentry-boot` started, all nft rules emptied. The unit wrote its rule again after 13.4 s and 11.9 s. The exit gate stood meanwhile and nothing passed (`after-reboot.log`, 38,343 frames, 0).
- `passwd.txt`: with the line `+::::::` or an empty line near the top of `/etc/passwd`, sentryd comes up without sentry-gw's user (`gw_uids=[]`); without such a line it has it.

**Not shown:** a guest that sends, since the VM cannot run one to the point where it does; so the bytes spent were 0 before and after, and only the limit is shown to stay. No lookup through sentry-gw,
no fork on the upgraded node, no several workers, no upgrade that changes virtax's maps: they are the same in both releases.
Once, right after the upgrade, a command over ssh gave no answer for 20 s. sshd had accepted the login, and the VM was slow whenever its machine was starting (the probe fell from 1,300 to 30 frames a second).
Of 45 logins on the next try, around another start, none failed; the slowest took 2.9 s. The cause was not found.
