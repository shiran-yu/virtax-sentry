# install.sh and the boot unit, before and after the repair

Ubuntu 26.04 in a small VM, kernel 7.0.0-48, a second systemd 259 in namespaces of its own. No virtax: its maps, a TAP,
the running sentry-gw and the gate's answer are stand-ins. No guest, no reboot of a host.

- `after.log`: `src/deploy/test-install.sh`, install.sh, oci-push.py, the units and the programs of 4314cce
  (24 December 2026). Its first lines are the hashes of the programs.
- `before.log`: install.sh, oci-push.py and the boot unit of aa83dcf under the tests of 95378f4 (22 December 2026).

The programs installed in `before.log` are those of an earlier build. The part "boot unit" sends UDP questions from a network namespace on
`virtax-net0` to the host, with the real unit file and a script in place of `sentryctl doctor`.
