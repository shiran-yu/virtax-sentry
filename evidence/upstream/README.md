# Virtax's own packet tests, with sentry in front

`worker/network/tests/programs.rs` of virtax 0.1.19 (`worker/network` and `worker/ebpf` are the same in 0.1.20) with `tests/upstream/programs.patch`: every packet goes through
sentry's programs before and after the machine's own. 110 tests are virtax's; one is ours and says that sentry was there.
Ubuntu 26.04 in a VM, kernel 7.0.0-48, 14 tests a call. The first lines of each log give the hashes of the object and the test program.

- `policy-off.txt`: with sentry, for a machine without a policy.
- `without-sentry.txt`: the same test program, virtax alone.
- With a policy the patch sets no offsets of the kernel's `sk_buff`, and a gate that enforces then drops every frame, so there is no
  such run here. An older build with a policy: `../rigs/upstream-packet-tests-policy-on.txt`.
