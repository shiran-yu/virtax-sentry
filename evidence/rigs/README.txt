Raw logs of the proof scripts themselves. Commits: "before" is 336ef5a, "after" is 5970ea1 or the commit that added the file.

stand-in/          the scripts of tests/live in the VM with tests/live/standin.py in place of virtax AND sentry: machines are network
                   namespaces, the gate is an nft rule. They show what a script catches, and NOTHING about sentry. The name gives the
                   protection that was there: gate, nogate, half (neighbours and published ports open), slow (guests start 3 s late),
                   deaf (egress already closed). The stand-in has no TLS, DNS or budgets, so u1, u2 and u3 cannot pass on it.
                   u4 with fewer machines than live. u2-gate-after ends d) with a Python error of ledger.py, corrected since.
live-old-build/    real guests, build run 50901219702 (sentry a604027, object aef12164..., before all hotfixes): what fails on it
                   is the "before" of l1-ledger, u1-state, u2-flows and u3-hello. Not the submitted build. The pcaps are not kept here.
                   l1-u1: run 51047636444. u2: 51049082940 (u3 behind it had no time left). u3-cut-off: 51053945602 with 50
                   handshakes a cell, ended by its time limit in b). So on this old build c) and d) of u3 and all of u4 did not run
                   with real guests. On the submitted build they did: ../live-guest/final/u3 and ../live-guest/final/u4.
systemd-and-bpffs.txt   NRestarts after kills and after a restart by hand; /sys/fs/bpf seen by a user and by root.
names.txt          the name that u2-flows.sh asked for before does not exist, so its refusal showed nothing.
live-demo-disk.txt      live-demo.sh with a vx that cannot create machines: is the disk removed?
l3-variables.txt        upstream's packet tests when SENTRY_OBJECT is lost on the way: before they pass, after they fail.
upstream-packet-tests-*.txt   virtax's own 110 tests and one of ours, in the VM, one at a time. The object is of commit 0a19723,
                   sha256 bd148f2f..., not the submitted build. policy-on-reasons.txt: why the tests failed with a policy, first assertion only.
sentry-proof-on-u2-object.txt   an object with the flow table, by sha256, built 2026-12-22 10:15 UTC, before the Hello Gate.
