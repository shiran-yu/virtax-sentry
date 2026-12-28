# virtax-sentry

virtax-sentry gives a [virtax](https://github.com/boxd-sh/virtax) machine a list of hostnames and a byte budget. Forks made from it afterwards on the same node keep the list and spend the same budget, even if nobody repeats the rule ([exceptions](LIMITS.md#forks)). eBPF programs in the host kernel enforce both on the machine's network device (TAP); nothing is installed in the guest, so untrusted guest root cannot tamper with or bypass it.

In virtax 0.1.20 and 0.1.21, a machine forked without repeating `--egress` gets `everything`: in our test 12 of its 12 connections got out ([part f](evidence/bench/tables.md)). We [reported this](https://github.com/boxd-sh/virtax/issues/2174); virtax confirmed it, updated the guides, and fixed it in virtax [0.1.22](https://github.com/boxd-sh/virtax/releases/tag/v0.1.22) (rules 11, [#2201](https://github.com/boxd-sh/virtax/pull/2201): a net made from a point without `--egress` inherits the point's net's egress). Even with 0.1.22, virtax has no per-hostname egress rules and no byte limit, let alone one that forks share.

```bash
sudo sentryctl arm MACHINE --allow api.github.com --max-tx-bytes 20000000
```

| On running machines | Without a policy | With sentry |
|---|---|---|
| A root (5 MB) and two forks (40 MB each), each looking the name up and uploading over TLS; the budget for the tree is 20,000,000 IP wire bytes (v0.1.2 public runs) | 40,000,000 payload bytes from one unarmed machine ([log](evidence/live-guest/public-v0.1.2/52316054360/u5-tree.log)) | **19,783,070** wire bytes on 0.1.20, **19,790,154** on 0.1.21, **19,771,558** on 0.1.22, **19,748,646** on 0.1.25 ([summary](evidence/live-guest/public-v0.1.2/README.md)) |
| Four forks, made without repeating any rule, each try to upload 40 MB on a port without the name check; the budget for the tree is 20,000,000 bytes (virtax 0.1.20) | 165,953,252 bytes ([log](evidence/live-guest/final/u5/table-free.txt)) | **19,746,936** bytes, root included ([log](evidence/live-guest/final/u5/table.txt)) |
| A guest sends its first TLS message in 21 forms, cut, doubled or reordered, 16 of them with a name that is not allowed: such names the server read | 13 ([log](evidence/live-guest/final/u3/names.txt), [each form](evidence/live-guest/final/u3/raw-free.txt)) | **0** (same log, [each form](evidence/live-guest/final/u3/raw-held.txt)) |
| sentryd is killed 98 times: forbidden probes that arrived | each kind arrives | **0** of 103,040 ([log](evidence/live-guest/final/u1/checks.txt)) |

[Video, 2:10](https://youtu.be/35Sh_T47F9o) · [Try it on GitHub's runners](#check-it-yourself) · [Limits](LIMITS.md) · [Claims and their raw logs](CLAIMS.md) · [Design](docs/design.md)

Meant for machines that run code you do not trust, such as AI agents. Tested on one x86-64 node with virtax-control on the same host: in [public runs](evidence/live-guest/public-v0.1.2/README.md), release v0.1.2 passed all nine test scripts (293 of 293 + 25 of 25) on virtax 0.1.20, 0.1.21, and 0.1.22, and eight of nine (292 of 293 + 25 of 25, including `peek` and `breach` on the rebuilt guest kernel `083012a2...` shared by 0.1.23–0.1.25; sole failure 1 `hello_closed` teardown drop in `u3-hello` b), 0 bytes leaked) on virtax 0.1.25 (earlier v0.1.0 and v0.1.1 runs are detailed in [Results](#results) below). If egress inheritance (or repeating `--egress`) is enough and you need no shared budget, a host service behind `egress=none` is simpler ([comparison](#why-not-a-host-service-behind-egressnone)).

## What was hard

- **Reading a hostname that the guest wants misread.** The guest chooses every segment, and servers differ in which copy of an overlapping segment they keep. So until the server has acknowledged them, sentry lets out only one version of the bytes it judges: if the guest sends a part again with other bytes, sentry replaces them with the first ones. This runs in eBPF, under a lock for each connection, and the largest of the three programs at the TAP takes the kernel's verifier 697,408 of the 1,000,000 instructions it allows ([log](evidence/lab/datapath-vm/run.log)).
- **Knowing that those rules are right.** The same Rust code runs in a model checker. It leaves out each of the 29 rules in turn, 25 about the hello and 4 about the form of a frame, and finds a counterexample every time: for each of the 25, a server that reads a name it should not, or a hello without one. With all of them it went through 59,230,942 states, within stated bounds, and found 0 violations apart from two known gaps. Separate reviews had found two kinds of bypass that the checker missed at first, and for one of them three repairs in a row failed; the rule that stands goes by time, not by sequence numbers ([how it was tested](docs/design.md#how-the-hello-check-was-tested)).
- **Finding a fork's parent.** virtax's API names the Point a fork came from only until the fork runs. After that, and after a restart of sentryd, sentry works it out from the memory layers and disk layers that virtax keeps for each machine ([how](docs/design.md#the-details-that-took-the-most-work)). If it cannot tell, the machine sends nothing until you arm it with a byte limit, but for [rare cases](LIMITS.md#forks).
- **The first packets of a machine.** We found no supported way to hold a start in virtax 0.1.20. So a second program, the exit gate, sits at the exits of the node and drops a machine's packet that sentry has not checked. A machine or fork created with open egress gets nothing off the node before sentry is attached. Not covered are two such machines that reach each other, machines on a connected (routed, EVPN) network, and the first 25 ms or so after the host gets a new network card, longer while sentryd is stopped.

## What it does

- **Names.** To the outside, an armed machine opens TLS connections only to names its policy allows. sentry answers the DNS question itself and opens only the addresses it has answered with. The first message of TLS, the ClientHello, must then carry an allowed name too, except on ports you list. The server is taken to be an ordinary one: one that works with the guest gets past this check. If you allow encrypted hellos, only their outer name is checked.
- **One budget for a fork tree.** When it is spent, sentry drops in the kernel and, unless you choose another action, sets the egress of that net to none in virtax for every member.
- **Who was it.** For a dropped connection, `sentry-peek` names the guest process that holds the socket. It reads the running guest's kernel memory from the host and changes nothing. If it is not sure, it says `unknown`. Any process can mislead it and root in the guest can forge the name, so it never decides anything.

## What it looks like

`tests/live-demo.sh` on release v0.1.0 (`4314cce`), some of its lines ([whole log](evidence/live-guest/final/demo/script.log)). Each `PASS` checks that the refusal or cutoff held: the fork got neither to example.org's address nor to its name, and the spent budget closed both machines. The budget is spent with UDP packets to the gateway's DNS port, so that nobody outside is sent anything.

```text
== a budget of 200 kB
...
== a fork of guarded, made as anybody makes one: no label, no egress, no order to sentry
PASS  sentry holds the fork, on guarded's budget, which two machines spend
PASS  virtax itself lets everything out of the fork
...
PASS  the fork asks for example.org at example.com's address
PASS  the fork goes to example.org's address, which it never looked up, under the name example.com
PASS  60 kB that the fork sends count on guarded's budget
== the fork spends the rest
PASS  virtax itself lets nothing out of guarded any more
PASS  nor out of the fork
```

`sentry-peek who` for one connection of a fork, in the run of the fork tree ([log](evidence/live-guest/final/u5/cli.txt)):

```text
took_us=1461 held state=2 match=connection sockets=1 unheld=0 holders=1
  pid=113/40 ppid=112 uid=0 kernel=false started_ns=32007087622 namespace=first name=python3 exe=/usr/local/bin/python3.14
```

## How it works

```text
 guest (root is not trusted)
   |
   v
 virtax-x* TAP
   |-- tcx ingress, first:  sentry_ingress    own source address? DNS, flow, address granted? ClientHello, budget; then a mark
   |-- tcx ingress, last:   at_the_machine    virtax's own program, unchanged
   |-- tcx egress:          sentry_egress     bytes to the guest, what the server has acknowledged
   v
 ways out of the node:      sentry's gate     no mark on a machine's packet: drop
```

The order matters: in a tcx chain a program that gives a final verdict or redirects a packet keeps it from those behind it. sentry goes first and hands on what it allows, so virtax's own program still judges every packet a machine sends that sentry lets through. For a machine without a policy, virtax's own 110 packet tests pass with sentry's programs in front, in a lab without guests ([log](evidence/upstream/policy-off.txt)). The mark is a field of the host's packet buffer, so a guest cannot set it.

| Part | Runs as | Does |
|---|---|---|
| `sentryd` | systemd unit on the worker | loads the programs, owns policy and budgets, calls the virtax API |
| `sentry-gw` | virtax host service | answers DNS for armed machines; asks sentryd before it asks a resolver, and grants the address before it answers |
| `virtax-sentry-registry` | systemd unit on the worker | serves the image of sentry-gw on port 5000 of the node, read-only and without a login |
| `sentryctl` | command line | `arm`, `disarm`, `reset-budget`, `status`, `doctor`, `events`, `watch`, `mode`, `gate` |
| `sentry-peek` | command line | names the guest process behind one connection ([how to call it](docs/design.md#asking-for-a-process)) |

Of virtax it uses a host service that asks `Hosted/WhoIs` which machine is calling; the API, to follow machines and Points and to close a net or pause a machine after a breach; and machine labels, to choose a policy. It also uses [internals](docs/design.md#what-it-uses-of-virtax) that virtax does not promise to keep: its pinned maps and device names, the worker's list of memory layers and the control node's list of disk layers, to find a fork's parent, and `/dev/virtax-control`, to read a guest's process table. If they change, all machines can be cut off, armed or not. One change is known: since virtax 0.1.21, a fork of a fork can in rare cases be taken for a fork of an older ancestor, and then be free or spend that one's budget. It takes a fork that is captured before it wrote anything to its disk, and a stop and start of the next one while sentryd is down or has no answer for it yet ([rules 10](LIMITS.md#forks)). More often in our random test, a machine got the policy and budget of a relative: 66 such answers and 11 free ones of 136,994 ([test](evidence/lineage/rules-10/README.md)). With the disks of 0.1.20 it gave 1 and 0. If a device at the exits gets another name, packets through it are not checked, and `sentryctl doctor` fails in all cases but one ([LIMITS.md](LIMITS.md)).

Three small additions to virtax's API would remove most of that internal coupling ([design](docs/design.md#what-it-uses-of-virtax)): (1) the machine a fork came from, kept for as long as the fork exists; (2) the TAP of each net; and (3) a way to hold a new machine's network until a host program says go. Besides [#2174](https://github.com/boxd-sh/virtax/issues/2174), two faults we met on the way were confirmed by virtax and fixed in [0.1.22](https://github.com/boxd-sh/virtax/releases/tag/v0.1.22): [#2175](https://github.com/boxd-sh/virtax/issues/2175) ([#2184](https://github.com/boxd-sh/virtax/pull/2184), [#2185](https://github.com/boxd-sh/virtax/pull/2185)) and [#2176](https://github.com/boxd-sh/virtax/issues/2176) ([#2195](https://github.com/boxd-sh/virtax/pull/2195)).

## Results

What it costs is [further down](#why-not-a-host-service-behind-egressnone).

The hidden names row is from test frames without a guest, the others from running guests on a GitHub-hosted runner: one node, kernel 7.0. The tree's bytes are counted at a server of ours in a network namespace of the same host, probes in packet captures behind the TAP.

| What | Control | Release v0.1.0 (`4314cce`; identical `sentry-ebpf` in v0.1.1 and v0.1.2) |
|---|---|---|
| **Fork tree:** upload bytes that reached the outside from a root and 4 forks on a budget of 20,000,000 | 165,953,252 ([log](evidence/live-guest/final/u5/table-free.txt)), 4 forks of an unarmed machine in the same run | 19,746,936 ([log](evidence/live-guest/final/u5/table.txt)). The uploads are plain TCP to a port that the policy lists, so without the name check, and the test grants the server's address itself. With v0.1.2 a root and 2 forks also spent such a budget by TLS uploads to a name that each looked up itself: 19,783,070 bytes on 0.1.20, 19,790,154 on 0.1.21, 19,771,558 on 0.1.22, and 19,748,646 on 0.1.25 ([public runs](evidence/live-guest/public-v0.1.2/README.md)). That a fork is held to the names was tried in the same run as the numbers here, on port 443 with one fork ([log](evidence/live-guest/final/u5/checks.txt), a2) |
| **Names:** names that are not allowed and that a server at an allowed address read | 13, from 21 hand-made hellos without a policy, 16 of them with such a name | 0 in 1,221 connections: 1,200 by ordinary clients and the same 21 ([log](evidence/live-guest/final/u3/names.txt), [script](evidence/live-guest/final/u3/script.log)). One of the 16 gets an answer, but under the allowed name. Allowed ones can fail: one of the 5 forms, out of order and not sent again, and [96 of 6,000 connections](#four-limits-to-know-first) opened quickly to one address |
| **Hidden names:** hostile connections in which a server could read a name that is not allowed at its address | 62,984 of 65,986 without sentry ([log](evidence/tapwire/before/vm/final/control/table.txt)) | 0 of 65,986 ([log](evidence/tapwire/after/vm/after/table.txt)) |
| **Start of a machine:** forbidden probes that got out of machines that send from their first instruction | 2,293 of 2,293, one cold start without sentry ([log](evidence/live-guest/final/u4/control-cold/table.txt)) | 0 of 128,876 from 50 cold starts (58,936), 50 forks (62,441) and 20 wakes of one machine (7,499) ([log](evidence/live-guest/final/u4/checks.txt)). There sentry was on the TAP first. With sentryd dead or its program off the TAP, the gate alone let out 0 of 20,624 |
| **Kills:** forbidden probes that arrived while sentryd was killed again and again | without a policy every kind of probe arrives ([log](evidence/live-guest/final/u1/checks.txt), first line). An earlier build of ours let 12,090 of 17,577 through over 10 restarts and kills ([log](evidence/live-guest/hotfix-new/README.md), UDP and TCP added) | 0 of 103,040 over 98 deaths of sentryd in 100 SIGKILLs at random times, with a restart after 50 ms; the shipped unit waits 200 ms to 1 s ([log](evidence/live-guest/final/u1/checks.txt)). The probes were up to 7.6 ms apart, so a shorter opening could be missed. While virtax-worker was restarted once: 0 of 30,336 (same log, part f) |

**Public runs of v0.1.0, v0.1.1, and v0.1.2:** In [public runs of v0.1.2](evidence/live-guest/public-v0.1.2/README.md), all nine scripts passed on virtax 0.1.20 (`52316054360`), 0.1.21 (`52316064515`), and 0.1.22 (`52316072890`) (293 of 293 + 25 of 25 each), and eight of nine passed on virtax 0.1.25 (`52316082075`, 292 of 293 + 25 of 25, 317 of 318 checks). `sentry-peek` recognized all three guest kernels (`272533ab...`, `c4d54b16...`, and `083012a2...`), with 19, 21, 6, and 1 `unknown` of 270 under churn and 0 wrong across 4,400 lookups. On 0.1.25 (`52316082075`), `peek` (17/17), `breach` (42/42), `u5-tree` (89/89), `u4-gate`, `u1-state`, `l1-ledger`, `u2-flows`, and `demo` all passed; the sole failure was `u3-hello` b) `IPv4 packets dropped for another reason: want 0, got 1`, where 1 packet of 6,000 rapid allowed TLS connections hit `hello_closed` (`rule::CLOSE` during TCP teardown after the server had already completed the connection: 0 handshakes failed from it and 0 unauthorized bytes leaked; `u3-hello` d) passed 100%). Earlier, [public runs of v0.1.1](evidence/live-guest/public-v0.1.1/README.md) passed all nine scripts on 0.1.20 and 0.1.21 and all 308 non-`sentry-peek` checks on 0.1.22 (run `51990887579`, where only the 10 `sentry-peek` checks returned `unknown` on 0.1.22's rebuilt guest kernel). In our [first public runs](evidence/live-guest/public-v0.1.0/README.md), of v0.1.0, two scripts had failed; nothing forbidden got out. In `u3-hello` sentry refused some connections it should have let through, because their port was still blocked by an old connection; v0.1.1 cuts that wait from up to 11 s to usually 1 to 2 s, and the script now allows a few packets dropped for it (5, 4, and 15 in the v0.1.1 runs; 4, 4, 10, and 7 in v0.1.2). In `peek`, `sentry-peek` answered `unknown` in 15 of 270 lookups on 0.1.21, none wrongly, while the guest started processes without pause; there we only raised the script's limit, from 1 in 20 of each kind to 1 in 10 of all (7 and 5 of 270 in the v0.1.1 0.1.20/0.1.21 runs; 19, 21, 6, and 1 of 270 in v0.1.2).

**Other kernels, in the lab only:** on Linux 6.17, the oldest that virtax takes, and 7.3 the three programs at a TAP pass the same 85 tests on frames as on 7.0 ([logs](evidence/lab/datapath-kernels)), and sentryd with its exit gate passes 169 checks beside virtax's own kernel programs ([logs](evidence/lab/exit-gate-kernels)). No guest and no virtax daemon ran there.

**Not shown:** guests on another kernel than 7.0, arm64, a second worker, a guest that sends while the host boots, a machine under real load. [CLAIMS.md](CLAIMS.md) has all other results.

## Check it yourself

**On GitHub's runners, without a node of your own.**

1. Fork this repository, open Actions and enable them.
2. Choose the workflow `proofs`, type `u5-tree` into the first field (it holds another test by default) and run it. This covers the first two rows of the table at the top.
3. In the log of the job `guests (u5-tree)`, open the folded group `u5-tree` and look for `PASS b) bytes of the tree over its budget: want 0, got 0`.

It builds sentry from the commit, sets up a virtax node, installs the build with the same `install.sh` and runs the script with real guests. Expect about 10 minutes: in our runs the build took 3 to 4, and the node with this script 6. [tests/README.md](tests/README.md) has the other names; `all` runs all nine on three nodes. [Our own runs](https://github.com/shiran-yu/virtax-sentry/actions/workflows/proofs.yml) are public; GitHub shows a log only if you are signed in and keeps the raw files for 14 days, those of our final runs are in [evidence](evidence/live-guest/final).

**On a throwaway host with Ubuntu 26.04 and `/dev/kvm`.** Four commands build sentry and set up a virtax node with it: [tests/README.md](tests/README.md#with-real-guests-on-a-host-of-your-own).

**On your own node, with sentry installed.** From a clone, `tests/live-demo.sh` makes two machines, one armed and one not, and a fork of the armed one that nobody arms. It tries the ways out from all three, lets the fork spend the budget, and removes them. Run it on the worker of a cluster with that one worker and virtax's default addresses: it asks the gateway 10.64.0.1. It needs sudo, `vx` signed in, internet access (example.com, example.org, 1.1.1.1 and an image from mirror.gcr.io), no `default` in `policies.toml`, and more than 20 GiB and more than 2% of its disk free on the worker, or virtax holds the disks and the script waits.

**With a clone and Rust 1.100.** In `src`, `cargo test --release --locked -p sentry-model` runs the tests of the hello rules, without root, KVM or virtax. The same with `-p sentry-common -p sentryd -p sentry-gw -p sentryctl` runs the unit tests of those parts; the few that need more, such as the internet, are marked `ignored`. The rig behind the row of hidden names is in [tests/README.md](tests/README.md) too.

## Four limits to know first

- **One node.** Tested on a single node, x86-64, kernel 7.0. A machine on a worker without sentry is not protected. If sentry cannot tell which fork tree a machine belongs to, the machine sends nothing until you arm it with a byte limit (`--max-tx-bytes`). Outside its tree's policy and budget are forks made before `arm`, forks on another worker and, in [rare cases](LIMITS.md#forks), a fork whose origin sentryd could not read in time.
- **An allowed name is a way out.** sentry sees the name, not the content. If you allow api.github.com, a machine can upload to any account there. An allowed name on a shared CDN can also lead to other sites behind it, through the `Host` header inside TLS. Only the budget limits either. Two known gaps, not in the counts above: a guest can get a name that is not allowed read by a server that uses SYN cookies, and by one that ends a connection by itself just after an answer that a new handshake then overtakes ([LIMITS.md](LIMITS.md#names-and-tls)).
- **A machine without a policy is only watched.** It reaches whatever virtax lets it reach. Set `default` in `policies.toml` to give a policy to every machine that you have not disarmed.
- **sentryd holds an API key for the whole cluster** and has CAP_SYS_ADMIN. We found no narrower key in virtax 0.1.20.

[LIMITS.md](LIMITS.md) has the rest, such as machines with two nets, live moves and slow channels. From an armed machine to the outside, plain HTTP, other TCP that does not begin with TLS, and all UDP, HTTP/3 too, fail unless their port is listed. It cannot send a ping, only answer one, and IPv6 always fails. Encrypted ClientHello is refused by default. Published ports are a way out; so are neighbours and virtax host services, unless a policy file closes them. A machine that opens many short connections to one address can see some of them hang for a minute or time out: 96 of 6,000 failed on a real guest, with a limit of 5 s and twice the usual number of ports; with the usual number it would be more ([why](LIMITS.md#names-and-tls)).

## Why not a host service behind `egress=none`?

virtax's own egress rules name addresses and ports, not hostnames. In 0.1.20 and 0.1.21 a machine with such rules can also still send any name to the cluster's name servers, and data inside it; another team [reported this](https://github.com/boxd-sh/virtax/issues/2092), and virtax fixed it in [0.1.22](https://github.com/boxd-sh/virtax/releases/tag/v0.1.22) ([#2095](https://github.com/boxd-sh/virtax/pull/2095)). sentry-gw refuses a name that the policy does not allow before it asks a resolver.

In virtax 0.1.20 and 0.1.21, a fork gets its egress from its own create call (fixed in [0.1.22](https://github.com/boxd-sh/virtax/releases/tag/v0.1.22) under rules 11, [#2201](https://github.com/boxd-sh/virtax/pull/2201)). Repeat `--egress` there and the fork cannot go around a host service; leave it out and it can. A service sees which machine calls, but we found nothing in virtax's API that names a running fork's parent, so one budget for a tree needs the work described [above](#what-was-hard). sentry holds that fork to its parent's policy and budget. Open connections also go on while sentryd restarts, because the programs stay in the kernel.

sentry is slower for a DNS lookup (1.4 ms against 0.2 ms with virtax alone), because it grants an address before it hands it out, and for a single download. With eight connections the median small request takes 1.24 times as long as with virtax alone (2.04 with the relaying service). When sentry-gw is replaced, new lookups fail for about 2.3 s, while the replaced service took new connections again in about 0.2 s; connections to an address already looked up are not interrupted. sentry drops a hello of more than 3,968 bytes; those of OpenSSL, curl, Go and rustls with a post-quantum key have 1,539 to 1,580 ([captured hellos](src/sentry-tapwire/hellos/hellos.json)) and pass 200 of 200 ([log](evidence/tapwire/after/vm/live/live.txt)). Our small service takes up to 64 KiB.

virtax's authors describe the host service in [issue #1432](https://github.com/boxd-sh/virtax/issues/1432#issuecomment-7835001963): it reads the TLS server name, and the machine's egress is none, so the service is the only way out. It is simpler, and the kernel puts the TCP stream together for it. It can also swap placeholder secrets for real ones, which sentry cannot. If that is what you need, use it. We built a small one to compare with (`tests/bench/splice`).

| Median; virtax alone = 1 | relaying service | sentry |
|---|---|---|
| Small requests per second, one connection | 0.94 | 1.07 |
| Small requests per second, eight connections | 0.67 | 0.95 |
| Host CPU per GB, 1 upload | 1.23 | 1.06 |
| Host CPU per GB, 8 uploads, both processors full | 1.13 | 1.03 |
| Time for a new TLS connection | 1.37 | 1.12 |
| Time for a DNS lookup (the service answers at once with its own address, sentry asks the name server) | 0.38 | 6.34 |
| Speed of one download | 0.94 | 0.90 |
| Create to first allowed answer, fork of a program that had connected before; `sentryctl arm` is in the time | 1.00 | 1.22 |
| **Counted, not timed** | | |
| Open connections left after a restart of the user-space part: 5 over a restart of all of it, 10 over a replaced service (for sentry the DNS gateway) | 0 of 15 | 15 of 15 |
| A fork made without repeating the rule, so that its egress in virtax is `everything` and it goes past the service: hellos with a denied name that the server answered, 9 forms, each once (the 3 allowed forms were answered in both) | 9 of 9 | 0 of 9 |

Our service is leaner than a real one: one list for all machines, no counting, no log of refusals, port 443 only. One node for each part, 2 processors, a shared runner, and a virtual cable without delay, so times vary: for a new TLS connection the rounds overlap, and the 1.07 is no gain, as sentry only adds work and differences under 5 to 10% are noise here. [All rows and rounds](evidence/bench/tables.md), [how to read them](evidence/bench/README.md). The benchmark is not part of the workflow `proofs` ([why](tests/README.md#the-benchmark)).

## How to run it

To see it run without a node of your own, use the workflow in [Check it yourself](#check-it-yourself).

You need a worker with virtax 0.1.20, 0.1.21, 0.1.22, or 0.1.23–0.1.25 (in [public runs](evidence/live-guest/public-v0.1.2/README.md), v0.1.2 passed all nine scripts on 0.1.20, 0.1.21, and 0.1.22, and eight of nine — 292 of 293 + 25 of 25, including `peek` on `083012a2...`, with 1 `hello_closed` teardown drop in `u3-hello` b) — on 0.1.25; see [LIMITS.md](LIMITS.md#forks)) on x86-64, with virtax-control on the same host, python3 and nftables. virtax's installer takes the newest release unless `cluster.toml` says `version = "0.1.20"` under `[release]`. We tested with guests on Linux 7.0; virtax itself asks for Linux 6.17, where sentry was tried in the lab only, without guests. Use a cluster with one worker; several have never been tried. The design has [each step in detail](docs/design.md#install-in-detail): what is cut off meanwhile, what to do about a wrong key, and the way back.

**1. On the worker**, with all machines stopped or hibernated, in the unpacked [release](https://github.com/shiran-yu/virtax-sentry/releases/latest). `NODE_ADDRESS` is an address of this host, `API_KEY_FILE` a copy of `.virtax-state/api-key`, which lies beside your `cluster.toml`:

```bash
sudo deploy/install.sh --bin bin --node NODE_ADDRESS --key-file API_KEY_FILE
```

**2. Where you run `virtax-install`**, add the block of `deploy/cluster-services.toml.snippet` to `cluster.toml`, with the same address in place of `<WORKER_HOST_IP>`, and run `virtax-install up cluster.toml`. The names that armed machines look up then go to 1.1.1.1:53; for another resolver change `upstream_dns` (as `IP:port`) in the block.

**3. On the worker**, create a machine with `--egress eth0=none`; without that it is open until step 4. `sudo sentryctl doctor` must show no `FAIL`.

**4. Give the machine a policy** with `arm`, as shown at the top, before it starts work and before you fork it. `arm` opens its egress; for that you must be signed in to `vx` on the worker. Then test it from inside: a lookup of `api.github.com` gets an address, one of `example.org` fails. `sudo sentryctl status` shows what is spent, and `sudo sentryctl reset-budget MACHINE` sets the count back to 0 for the whole fork tree.

After a reboot no machine, armed or not, opens a connection to the outside until sentry's exit gate stands; some paths, such as answers on published ports, stay open ([limit 5](LIMITS.md)). This was tested with a restart and a hard reset of a VM, with frames from a program instead of a guest ([log](evidence/lab/reboot)). So was an upgrade of virtax from 0.1.20 to 0.1.21 with sentry installed: 0 of 54,629 frames passed, and the armed machine had its policy and limit again afterwards ([log](evidence/lab/upgrade)). If the gate does not come up, `sudo systemctl stop virtax-sentry-boot` opens the node, also for armed machines.

The design also has [policies for many machines](docs/design.md#policies-for-many-machines), [the upgrade](docs/design.md#upgrade) and [how to remove it](docs/design.md#remove-it).

## Prior art

Most of the single ideas here are known. boxd's hosted product [limits egress by name](https://docs.boxd.sh/guides/egress) and carries that to forks, [hostgate](https://github.com/tarasglek/hostgate) reads split hellos coming in to a web server, Linux cgroups limit whole trees, and VMwall named guest processes on Xen in 2008. New here, as far as we found: a byte budget that forks share and the kernel enforces, and split hellos read in eBPF on the way out, where the sender wants to be misread. We looked on 22 December 2026; the search was short and may have missed work. [The longer list](docs/design.md#prior-art) says where ours differs.

## Origin, dependencies, licence

All code here was written for this hackathon. Work started on 21 December 2026, in a private repository; this one began with one commit of v0.1.0, followed by v0.1.1, v0.1.2, and documentation updates. Code and film were made with the help of AI models.

Not ours, see [NOTICE](NOTICE): virtax's `.proto` files (Apache-2.0), a few structures after virtax's (MIT), and lines of virtax's own test that a patch in `tests/upstream` quotes (PolyForm Noncommercial License). Libraries come from crates.io; a release has their licences in `THIRD-PARTY.txt`.

Our user-space code and scripts: Apache-2.0. GPL-2.0-only: the kernel programs in `src/sentry-ebpf` and `src/sentry-model/ebpf`, and `src/sentry-peek/offsets/offsets.c`. `src/sentry-common`, which is compiled into both kinds, and the small kernel programs inside five scripts ([NOTICE](NOTICE)): either of the two.
