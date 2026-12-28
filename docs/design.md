# Design of virtax-sentry

What sentry does and the short way to install it are in the [README](../README.md); [the long way](#install-in-detail) is here. What it does not do is in [LIMITS.md](../LIMITS.md), which also explains the words armed, grant, hello, fork and TAP.

- [What it uses of virtax](#what-it-uses-of-virtax)
- [The details that took the most work](#the-details-that-took-the-most-work)
- [How the hello check was tested](#how-the-hello-check-was-tested)
- [Asking for a process](#asking-for-a-process)
- [Install in detail](#install-in-detail)
- [Policies for many machines](#policies-for-many-machines)
- [Clusters with other addresses](#clusters-with-other-addresses)
- [Upgrade](#upgrade)
- [Remove it](#remove-it)
- [Build it yourself](#build-it-yourself)
- [Prior art](#prior-art)
- [Repository](#repository)

## What it uses of virtax

- Documented: a host service with `Hosted/WhoIs`, the labels of machines, and the API: `Cluster/Events`, `Machine/List`, `Machine/Get`, `Machine/Egress`, `Machine/Pause`, `Point/List`.
- Internals, which virtax does not promise to keep:

| Internal | Used for | If it changes |
|---|---|---|
| tcx programs on its TAPs, its pinned maps (read-only) | everything | sentryd does not start if `VIRTAX_CONFIG`, `VIRTAX_NETS`, `VIRTAX_SERVICES` or `VIRTAX_TAPS` is missing (its systemd unit waits for these four), or if one of them or `VIRTAX_STAPS` has another size; programs already attached go on. A new layout of the same size is not noticed. If `VIRTAX_STAPS` (the TAPs of connected networks) or `VIRTAX_ANSWERED_FROM` is missing, no error is shown; without the second, the exit gate does not check answers of published ports that leave by the network card. Without a readable `VIRTAX_EGRESS`, sentryd starts but no armed machine gets an answer for an outside name. Read from the code, not tried |
| the names of its TAPs: `virtax-x` and a hash of machine and net | which machine a TAP belongs to | no machine is known any more: none gets anything out of the node, also those without a policy. If `virtax-x` itself changes, they reach each other unchecked |
| the worker's `held.json`, and the output of `virtax-control layers` with `/etc/virtax/control.toml` | the parent of a fork, also after a restart of sentryd | new machines send nothing until you arm them with a byte limit. If only the meaning of the layers changes, a fork can be taken for another machine's: so in rare cases since virtax 0.1.21 ([LIMITS](../LIMITS.md)) |
| the devices `virtax-net0` and `virtax-net-tun`, and `vx-ing0` inside the namespace `vx-ingress` | the exit gate | the rest of the gate stays; packets through the missing device are not checked there, sentryd tries again in every sweep and `sentryctl doctor` fails on `exit_gate`, but not if both the namespace `vx-ingress` and the pair `vx-ing` get other names. The hold after a boot goes by the name `virtax-net0` too: if that one changes, it holds nothing; if another one changes, it does not end by itself |
| `/dev/virtax-control` and the layouts of the three guest kernels virtax 0.1.20/0.1.21 (`272533ab...`), 0.1.22 (`c4d54b16...`), and 0.1.23–0.1.25 (`083012a2...`) ship | process names | with any other guest kernel the answer is `unknown`. If the device is missing or changes, `sentry-peek` ends with an error, and sentryd shows `unknown` |

**What would let us drop some of these:**

1. A machine's origin in the API, the machine it was forked from, for as long as the fork exists. Today `Placed.from` is gone 0.1 to 0.5 s after Create, so we read `held.json` and `virtax-control layers`.
2. The TAP of each machine and net in the API. Today we go by the device name.
3. A way to hold a new machine's network until a host program says go. The exit gate would then be only a second line.

The maps, the devices at the exits and `/dev/virtax-control` would remain. Apart from the internals, an API key limited to the calls listed above would reduce what somebody who takes over sentryd can do.

## The details that took the most work

### Hello

**Until the server has acknowledged them, all copies of the bytes that sentry judges are equal when they leave the host.** Receivers differ in which copy of an overlapping TCP segment they keep, so a filter that guesses can be made to read another name than the server does. sentry does not guess. It keeps the first copy that it let through. If the guest sends the same range again, sentry writes the kept bytes over it in the packet. A segment that would leave a hole is dropped, and TCP sends it again.

The name is judged in the segment that would complete it, and that segment is dropped if the name has no grant. So a server may see the beginning of such a hello, all of it only in the few cases that [LIMITS.md](../LIMITS.md) names, and only a server at an address that another allowed name has opened.

Each connection has a lock. It is held from before the check to after the verdict, also across the tail call to the program that reads the hello. The same Rust rules run in the kernel and in a [model checker](#how-the-hello-check-was-tested).

The guest also names the place where the host writes an offloaded checksum, after every tcx program has run. sentry reads that place from the kernel's `sk_buff` and drops the packet if it is not the checksum field of its own TCP or UDP header.

A new connection from the same port to the same place has to wait for 61 s of silence. Then no segment or answer of the old one can be taken for one of the new, if a segment and its answer take no more than 60 s together. Linux's TIME_WAIT counts on the same. [LIMITS.md](../LIMITS.md#names-and-tls) says who notices the wait.

### Forks

In virtax 0.1.20 and 0.1.21, egress is set in each create call, so a fork made without it is open (fixed in [0.1.22](https://github.com/boxd-sh/virtax/releases/tag/v0.1.22) under rules 11, [#2201](https://github.com/boxd-sh/virtax/pull/2201)). A fork also begins by sending with its parent's address, which virtax itself drops, but only after sentry has seen it. In the run we logged frame by frame, each of 4 forks did so for its first 7 to 9 frames, and its first own frame came 66 to 167 ms after its first frame ([log](../evidence/lineage/fork-budget-before-51023248502/script.log)). So sentry knows a machine by its network device, not by the address in the packet.

virtax's API names the Point a fork came from only until the fork runs. A question right after the event saw it at 23 of 23 forks, and 0.1 to 0.5 s after Create it was gone. A fork made while sentryd is down, or one stopped and started since, could not be placed that way. So sentry finds the parent through the memory layers that the worker lists in `held.json` and, if those no longer tell, through the disk layers that `virtax-control layers` prints ([how we know](../evidence/lineage/README.md)).

### Start of a machine

sentry's program is on a new TAP only some milliseconds after the TAP appears (2 to 27 ms in [the final run](../evidence/live-guest/final/u4/attach.jsonl)). So there is a second check at the exits. The last step of sentry's program on the TAP writes a mark, a random value chosen once for the node, into the upper 16 bits of `skb->mark`. That is a field of the host's packet buffer, not of the packet, so a guest cannot set it, and it stays through virtax's redirects. At the ways out of the node a packet without the mark is dropped if it is a machine's. Whose it is, sentry tells by the device it came in by, where packets leave the node directly, and by its source address, where they first enter the host. The gate takes the mark off again, except on the host's network cards, so that a VLAN or bond can ask once more.

In all 120 starts sentry was on the TAP before the machine sent, so the gate was not needed. A second test shows that the gate holds by itself, with sentryd dead or sentry's program taken off the TAP: 0 of 20,624 got out ([log](../evidence/live-guest/final/u4/checks.txt), the lines "sentryd dead" and "no program on the TAP"). In that test probes to a neighbour and answers on a published port, which the policy allows, count too.

### Budget

A budget belongs to one net, and the tree has one counter for it. A packet that the rules let through is added to it atomically before it may pass, and dropped if the sum is over the limit. All processors and all forks add to the same counter, and each looks at the sum after its own addition, so two packets at once cannot both take the last bytes. What comes to a machine is counted at its TAP, also what the rules then drop. ARP and DHCP are not counted. So between two resets the tree does not send more than its budget on that net. A byte limit that is taken away and given again counts as a reset, and so does the loss of sentryd's record of the machine, for example with a damaged `state.json`. The other exceptions are a few packets when a limit is reset or changed, and what was sent since sentryd last saved the count if the host crashes or reboots: up to 5 s, and all of the time sentryd was stopped ([LIMITS.md](../LIMITS.md#budgets)). Dropped packets can use up a little of the budget.

What is added is the length on the wire: a large offloaded frame costs one set of headers for each segment that the host will cut from it. An earlier build missed 46,170,564 bytes of a 1 GB upload with segmentation offload on and none with it off; this one misses 0 in both cases ([CLAIMS.md](../CLAIMS.md), rows 51 and 8).

### Connections

sentry keeps its own table of connections, with one entry for each that a machine with a policy opens. The kernel gives the memory of a removed entry to the next connection at once, even if a program on another processor is still writing to it. So the programs in the kernel never remove such an entry. Its time is up 130 s after the connection ended or if nobody answered, after 5 minutes of silence for UDP, and after 2 h 4 min for TCP. From then on it is dead for all programs, and sentryd removes it after every program that could have seen it alive has ended (one RCU grace period, through `membarrier`).

Before its time is up, a new connection on the same ports takes the entry over, a checked one after the 61 s above, or after 130 s if the old one was not checked. After that the ports are refused until the entry is removed. sentryd looks again after a rest of twenty times as long as the last look took, at least 1 s and at most 10 s, with a margin of one second. So this takes about 1 to 2 s, up to 12 s if a look takes half a second, more if it takes longer, and longer while sentryd is stopped.

### Restart

The tcx links are pinned, with the programs and maps. The kernel detaches a link that nobody holds. The pin holds it, so the programs go on enforcing while sentryd is down. When sentryd starts again it swaps its program into the same link (`BPF_LINK_UPDATE`), so the restart leaves no moment without one. A machine that starts while sentryd is down gets nothing out of the node until sentryd is back.

### Boot of the host

virtax starts machines before sentryd can guard them. The systemd unit `virtax-sentry-boot` goes first: until the exit gate stands, nothing a machine sends, armed or not, reaches the outside or this host, its DNS included. Not held are traffic to neighbours, answers on published ports, and a machine's calls to the ports of virtax's ingress node on this host (published ports, 53, 80 and 443). If something empties nft's rules meanwhile, packets pass until the unit writes its rule again, usually within a second. If the gate does not come up, `journalctl -u sentryd` says why, and `sudo systemctl stop virtax-sentry-boot` opens the node by hand, also for armed machines while sentryd does not run. The unit was tested alone on a node with a running machine, and by real boots with frames made by a program ([CLAIMS.md](../CLAIMS.md), rows 53 and 69).

## How the hello check was tested

The rig sends real frames through the real programs, without a guest: 65,986 hostile and 60,335 honest connections, with rustls as an independent reader of what comes out. "Before" is an earlier build of ours; its commit is of the private repository in which we worked.

| What | Before (`a604027`) | Release v0.1.0 (`4314cce`; identical `sentry-ebpf` in v0.1.1 and v0.1.2) | Raw file |
|---|---|---|---|
| Hostile cases in which a server could read a name without a grant | 5,023 | 0 | [before](../evidence/tapwire/before/vm/final/before/table.txt), [after](../evidence/tapwire/after/vm/after/table.txt) |
| Hostile cases in which other payload came out that should not: a hello without a name, or no TLS | 464 | 0 | same files |
| Honest cases that did not arrive whole. The 48 of v0.1.0/v0.1.1/v0.1.2 (`178965e1...`) are packets with IP options, which it drops on purpose. In 48 others the client opens the same ports again; for that build the rig sets sentry's time for the connection back by the 61 s it asks for | 24,018 | 48 | same files |
| Real clients of 8 kinds, allowed name, the same with TSO on and off | 170 of 200: rustls with a post-quantum key share 30 of 60, the other 7 kinds all | 200 of 200 | [before](../evidence/tapwire/before/runner/live/live.txt), [after](../evidence/tapwire/after/vm/live/live.txt) |

**Model checker for the hello rules.** In `src`, `cargo run --release --locked -p sentry-model --bin sentry-model` runs the search, which took 29 minutes on a machine with 4 processors; `cargo test` does not. 59,230,942 states, 0 violations, 0 searches stopped at their limit, within these bounds: one pair of ports, one allowed and one refused name, 211 sets of prepared byte streams whose pieces the guest sends in any order and number, 16 kinds of server, 8 of them for the last two groups; in 15 sets one segment and one SYN-ACK may come late, in 6 others the sequence numbers wrap, 4 of them with late arrivals too ([log](../evidence/model/search.txt)). The checker also leaves out each of the 29 rules in turn, 25 about the hello and 4 about the form of a frame, and has to find a counterexample, or it ends with `FAIL`. For 25 of them that is a server that reads what it should not, for the other 4 a frame that should not have passed or that sentry and the receiver read differently. For two parts of the lock, on the server's side and for data on an open flow, it finds none in the few sets tried and says `NO COUNTEREXAMPLE`; they stay in. The first of the two is not in the whole run: `sentry-model find torn`. Two ways past the full rules are known; it prints them as `KNOWN GAP`, and they are not in the count: a server that uses SYN cookies, and a server that gives its connection up by itself just after an answer that a new handshake then overtakes. The kernel code around the rules, that is the lock, the flow table and the removal of old flows, is not in the model; `src/sentry-ebpf/check/datapath.py` and `src/sentry-model/ebpf/run/race.py` test the lock and the table, and `src/sentryd/src/sweep.rs` has tests of the removal, without packets.

Separate reviews found two kinds of bypass that the checker had missed. In both the model did not send what the attack needs.

- Bare ACKs with far sequence numbers led the check back to the first hello. The model sends them now.
- An answer to an earlier connection on the same ports, long on its way, counted for the new one. Three repairs in a row compared sequence numbers, and each time the next review found a way past. The rule that stands goes by time, not by sequence numbers: a new connection waits until the machine has sent nothing on the old one for 61 s. If the old one was not checked, it waits until neither side has sent anything for 130 s. The second wait came from a fourth review and is not in the model. Behind this rule, as a second bar, an answer whose numbers lie far from the last one is still ignored. Apart from that, a SYN with the very number that the server has confirmed is refused as long as sentry has the old entry, as the server may still have that connection. The model holds one bare acknowledgement of the server back for up to 60 s, except with SYN cookies; a late answer with data is not in it.

## Asking for a process

`sentry-peek` runs when you call it. Give it the addresses that `sudo sentryctl events` shows:

```bash
sudo sentry-peek who MACHINE tcp 10.64.0.5:47890 192.0.2.11:443
```

sentryd can make the same lookup itself after a refusal. That is off unless you switch it on; the first lines of `deploy/sentryd-guest-memory.conf` have the commands.

## Install in detail

You need a worker with virtax 0.1.20, 0.1.21, 0.1.22, or 0.1.23–0.1.25 (in public, v0.1.2 passed all nine scripts on 0.1.20, 0.1.21, and 0.1.22, and eight of nine — 292 of 293 + 25 of 25, including `peek` on `083012a2...`, with 1 `hello_closed` teardown drop in `u3-hello` b) — on 0.1.25; see [LIMITS.md](../LIMITS.md#forks)) on x86-64, with virtax-control on the same host, python3 and nftables. virtax's installer takes the newest release unless `cluster.toml` says `version = "0.1.20"` under `[release]`; for `install-vx.sh` it is `VIRTAX_VERSION=0.1.20`. We tested with guests on Linux 7.0; virtax itself asks for Linux 6.17, where sentry was tried in the lab only, without guests. Use a cluster with one worker; several have never been tried. Tests, CLAIMS.md and the raw logs are only in [the repository](https://github.com/shiran-yu/virtax-sentry), not in the release.

Step 2 needs all machines stopped or hibernated. Do that before step 1, and the install cuts no running machine off: otherwise each is cut off until sentryd has read the list of machines from virtax-control.

### 1. On the worker

Download the [latest release](https://github.com/shiran-yu/virtax-sentry/releases/latest) and its `.sha256` file. `sudo ss -ltnp | grep -E ":(5000|9464) "` must print nothing: if something else holds 9464, sentryd cannot start, and running machines stay cut off until you free the port. Then, and keep the folder:

```bash
sha256sum -c virtax-sentry-*-x86_64.tar.gz.sha256 && tar -xzf virtax-sentry-*-x86_64.tar.gz && cd virtax-sentry-*-x86_64/
sudo deploy/install.sh --bin bin --node NODE_ADDRESS --key-file API_KEY_FILE
sudo sentryctl doctor
```

- `NODE_ADDRESS` is an address of this host, as `ip -4 addr` shows it. On AWS and GCP that is not the public address you may have in `VIRTAX_API`. sentryd looks for virtax-control there on port 7400.
- `API_KEY_FILE` is a copy of `.virtax-state/api-key`, which lies beside your `cluster.toml`, readable by you alone (`chmod 600`). `install.sh` keeps its own for root, so delete the copy afterwards.
- `install.sh` says `installed` even if the key is wrong. So in `doctor`, `control_api` and `machines` must be `OK`. If they are not after a few seconds, the key or the address is wrong and machines are cut off: run `install.sh` again with the right one. To give up instead, `sudo deploy/uninstall.sh --force` takes sentry off, and the machines have the egress that virtax gives them again. Without `--force` it refuses, because it takes a machine that sentryd does not know for an armed one.

### 2. Where you run `virtax-install`

Add the block of `deploy/cluster-services.toml.snippet` to `cluster.toml`, with the same address in place of `<WORKER_HOST_IP>`. Names that armed machines look up go to `upstream_dns` in the block, 1.1.1.1:53 as shipped, not to the `name_servers` of your cluster; put in your own resolver as IP:port if you want that. The block is for virtax's default addresses ([others](#clusters-with-other-addresses)). Then run `virtax-install up cluster.toml`. With only one worker it refuses while machines run.

### 3. On the worker: check

`sudo sentryctl doctor` must show no `FAIL`. Start or wake the machines and run it once more: only then does it check them. The one exception is a machine on a connected network: sentry does not cover it, so its row and the check `links` fail. `WATCH` is a machine without a policy; doctor then exits with 3, or with 0 if you add `--allow-monitor-only`. doctor does not ask sentry-gw, so `pgrep -x sentry-gw` must print a number too.

### 4. Give a machine a policy

Use `arm`, for example `sudo sentryctl arm MACHINE --allow api.github.com --max-tx-bytes 20000000`. `MACHINE` is the machine's id; if it has several nets, `arm`, `disarm` and `reset-budget` need `--net NET` too. It is best created with `--egress eth0=none`: `arm` changes that to everything, and only after it has read the policy back from the kernel; from then on sentry alone decides what the machine reaches outside. Address and port rules that you set in virtax stay, and a packet then has to pass both (from the code, not tried with guests). `--no-lift-egress` leaves `none` as it is. To open it, `arm` needs `vx` on the worker, with the user who calls sudo signed in (`vx login`). With a key in the environment instead, write `sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY sentryctl arm ...`.

Arm a machine before it starts work and before you fork it: `arm` cuts the TCP connections it had open without a policy, and does not reach the forks it already has. Then test it from inside the machine: a lookup of `api.github.com` gets an address, one of `example.org` fails.

All machines made from an armed machine share its one budget. If each is to have its own, `disarm` the template, on all its nets, before you capture it, and give each new machine a policy: with `arm`, with the label `sentry.policy=NAME`, or with a `default` in `policies.toml`. Without one it is only watched. `disarm` leaves the template's egress in virtax open if `arm` opened it: close it first with `vx machine egress --none MACHINE NET`.

`sudo sentryctl status` shows `SPENT` once a budget is spent. `sudo sentryctl reset-budget MACHINE` sets the count back to 0 for the whole fork tree and restores the egress from before.

After a reboot of the host, machines can open nothing to the outside until sentry's exit gate stands ([what is not held, and how to open the node by hand](#boot-of-the-host)).

## Policies for many machines

They go into `/etc/virtax-sentry/policies.toml`. The machine label `sentry.policy=NAME` selects one, as in `vx machine create ... --label sentry.policy=web`. A new machine whose label names no policy in the file sends nothing. A fork of an armed machine keeps that machine's policy, whatever its label says.

```toml
# default = "web"        # for machines without a label, running ones too; without it they are only watched

[policy.web]
allow = ["example.com", "*.example.org"]
east_west = false        # also refuse machines of the same network and virtax host services
budget = { tx_bytes = 20000000, rx_bytes = 0, action = "egress_none" }   # also: rate_bytes_per_sec, burst_bytes
# ports = [{ port = 5432, proto = "tcp" }]   # usable without TLS
# cidrs = ["10.1.0.0/16"]                    # ranges that are not public, but allowed names may lead there
# allow_ech = true                           # let hellos pass whose real name nobody can read
```

sentryd takes in a change of the file within seconds. It refuses a file with a mistake as a whole and keeps the policies from before; `journalctl -u sentryd` says why.

## Clusters with other addresses

The files of the release put sentry-gw at 10.64.255.253, in virtax's default range. If your cluster sets other `addresses`, choose a free one of them for sentry-gw. Put it in place of 10.64.255.253 in `deploy/sentryd.service` before you run `install.sh`, and at `at` in the block for `cluster.toml`. Change `deploy/sentryd.service` in each new release too, before you upgrade. This was not tried, and `sentryctl doctor` does not notice if the two differ.

## Upgrade

Unpack the new release in an empty folder and run its `install.sh` as in [step 1](#1-on-the-worker), with `--key-file /etc/virtax-sentry/api-key`. Skip the check of the ports: sentry itself holds them now. The programs stay on the TAPs, and `policies.toml` is kept. `install.sh` ends the running `sentry-gw`; new lookups fail until the worker has started the new one. Change `cluster.toml` only if the block in `deploy/cluster-services.toml.snippet` has changed. This was tested in the lab, not on a node with virtax.

An upgrade of virtax itself needs nothing of sentry: stop or hibernate the machines, change `version` in `cluster.toml` if it is set there, run `virtax-install up` with the installer of the new release, start the machines, and look at `sudo sentryctl doctor`. Tried once, from 0.1.20 to 0.1.21 ([log](../evidence/lab/upgrade)). Try a newer release on a spare node first: it can change what sentry relies on ([list](#what-it-uses-of-virtax)).

## Remove it

1. Close the egress of every armed machine and of all its forks: `vx machine egress --none MACHINE NET`. `sudo sentryctl status` shows both names. Stopped and hibernated machines are only in the line `armed_without_tap` of `sudo sentryctl doctor`.
2. Disarm the machine at the head of each fork tree: `sudo sentryctl disarm MACHINE`, with `--net NET` once for each net if it has several. `sentryctl status` names the machine; an armed net that is unplugged now is not in it, but `disarm` without `--net` lists it. From then on nothing filters the whole tree.
3. Run `sudo deploy/uninstall.sh` in the folder of the release. It refuses while a machine is armed or not known to sentryd, and while sentryd does not answer or its doctor does not say whether a stopped or hibernated machine is armed. `--force` goes on anyway, and then nothing filters the armed ones. It also deletes `/etc/virtax-sentry` with your `policies.toml`, and all orders and counts. Keep a copy of the file if you want it.
4. Do this before the worker or the host restarts: `cluster.toml` still names an image that nobody serves now, and what virtax does then was not tried. Take the block out of `cluster.toml` and run `virtax-install up` again. As when you installed it, a cluster with one worker refuses this while machines run: stop or hibernate them first. Then run `sudo userdel virtax-sentry-gw` on the worker.
5. The machines stay closed. `vx machine egress --all MACHINE NET` gives one full access again.

If only the exit gate gets in the way, `sudo sentryctl gate off` opens it. While it is off, `doctor` fails and `arm` opens no machine. `sudo sentryctl gate on` puts it back.

## Build it yourself

In a clone on Ubuntu 26.04:

- `tests/node/toolchain.sh` installs Rust, `bpf-linker` and the packages they need (with sudo).
- `src/deploy/build-all.sh` builds.
- `sudo src/deploy/install.sh` without `--bin` takes the result. The other options are those of [step 1](#1-on-the-worker).

In a clone, the release's `deploy/` is `src/deploy/`.

## Prior art

Most of the single ideas here are known. We looked on 22 December 2026; the search was short and may have missed work.

- **Egress by hostname for machines, carried over to forks:** boxd's hosted product has both: [the allowlist](https://docs.boxd.sh/guides/egress-allowlist), and ["a fork inherits its source machine's allowlist"](https://docs.boxd.sh/guides/egress). We build them for the open platform, which in 0.1.20 and 0.1.21 has static address and port rules set per create call (default point-egress inheritance was added in [0.1.22](https://github.com/boxd-sh/virtax/releases/tag/v0.1.22) under rules 11, [#2201](https://github.com/boxd-sh/virtax/pull/2201)). [E2B](https://docs.e2b.dev/sandbox/fork) and [Vercel](https://vercel.com/docs/rest-api/sandboxes/fork-a-named-sandbox) also copy network rules to forks.
- **Addresses allowed from DNS answers:** [Cilium toFQDNs](https://docs.cilium.io/en/stable/security/policy/layer3/) and [GKE FQDN policies](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/fqdn-network-policies). [Blacksmith](https://blacksmith.sh/blog/what-is-your-ci-job-talking-to) redirects a VM's DNS to a proxy on the host, as we do, and counts bytes per VM in eBPF.
- **Outgoing names in eBPF without a proxy:** [ebfw](https://github.com/dvrkn/ebfw) shows the DNS and TLS names of every Kubernetes pod and allows or denies by domain. In the version we read (`ba4f485`) the kernel decides by addresses learned from DNS; putting split hellos together and dropping by TLS name are on its roadmap. [ebpf-sni-filter](https://github.com/idoash4/ebpf-sni-filter) matches the name against a block list in XDP, one packet at a time.
- **Reading a split ClientHello in eBPF:** [hostgate](https://github.com/tarasglek/hostgate) does it for traffic coming in to a web server and checks its rules with a model. There the client gains little by being misread. In our case the guest chooses every segment and wants the filter to read another name than the server does, so missing state or a full buffer has to drop, and overlapping copies have to be kept equal.
- **TLS name rules through a proxy or firewall:** [Cilium](https://docs.cilium.io/en/stable/security/policy/layer4/), Vercel, [Modal](https://modal.com/docs/guide/outbound-policies.md) and others. Modal resolves the name itself and ignores the address the guest chose, which is stricter than our DNS grants. [AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/session-holding-tls.html), with TLS inspection on, can hold a connection back from the server until its name rules have run.
- **Closed until judged:** [AWS VPC CNI](https://github.com/aws/amazon-vpc-cni-k8s/blob/master/README.md) has a strict mode that starts pods with everything denied. Ours is a check at the exits, because we found no supported way to hold a start in the API of virtax 0.1.20 or 0.1.21. Marking packets is ordinary Linux practice.
- **One budget for a tree:** the idea of a limit for a whole tree is that of [Linux cgroups](https://docs.kernel.org/admin-guide/cgroup-v2.html). We did not find a sandbox product that documents a byte budget shared by forks. [virtax-pulse](https://github.com/AshunFeiyu/virtax-pulse), another entry of this hackathon, has a limit on cost, sent bytes among it, that all forks of a Point share. A program outside the kernel compares and then acts through virtax's API; its limit on bytes alone is for one machine (read on 25 December at `6c4c918`, `packages/pulse-sdk/src/breaker.ts`).
- **Naming a guest process from outside:** [VMwall](https://doi.org/10.1007/978-3-540-87403-4_3) did this on Xen in 2008 and also blocked on the answer. [GOODKIT](https://www.usenix.org/conference/osdi26/presentation/teguia) (OSDI 2026) inspects live Firecracker machines, their process list included, with less overhead than [LibVMI](https://github.com/libvmi/libvmi). Volatility's [`linux.sockstat`](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.sockstat.html) lists the sockets of every process in a memory image. Ours looks up one connection on a running virtax machine, through virtax's own control device.

## Repository

| Path | What |
|---|---|
| `src/sentry-ebpf` | the kernel programs |
| `src/sentry-common` | types and pure rules shared by kernel, daemon and model checker |
| `src/sentry-model` | the model checker for the hello rules |
| `src/sentryd`, `src/sentry-gw`, `src/sentryctl` | the parts in the table of the README |
| `src/sentry-peek` | guest process lookup from the host |
| `src/sentry-tapwire` | the rig |
| `tests/live`, `tests/node`, `.github/workflows/proofs.yml` | the scripts behind the live results, the node they run on, and the workflow that runs them |
| `evidence` | raw logs. The commits of sentry and the run numbers in them are of private repositories, except the runs in `evidence/live-guest/public-v0.1.0`, `public-v0.1.1`, and `public-v0.1.2`, which are of this one ([more](../evidence/README.md)) |
