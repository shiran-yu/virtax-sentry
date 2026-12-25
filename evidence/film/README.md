# Film: raw material

## `shot-2/`: a machine with a policy and a budget is forked (old build)

Recorded 2026-12-22 on running virtax machines: hosted runner, one node, kernel 7.0, virtax 0.1.16, run 51050604555, our old build `a604027`. 23 of 23 checks passed (`checks.txt`). This replaces shot 2 of `take-a/`, which did not show what its caption said. It is the "before": it shows a fault of our own build. `python3 tests/film/test_film.py` checks the statements marked (T) against the files here.

| What the viewer sees | Number | File |
|---|---|---|
| sentry holds a policy and 20,000,000 bytes for `root`, nothing for the four forks | `yes` / 20,000,000; 4 times `NO` / none | `sentry.jsonl`, `checks.txt` |
| `root` asks a host its policy does not name: stopped | 0 packets arrived (T); sentry's drop counter `D_POL` stood at 8 at the end | `board.jsonl`, `a2-sentryctl.txt` |
| `f1` sends the same request: it arrives | 5 packets, and the answer on screen | `board.jsonl`, `a2-shell.txt` |
| `root` and its forks pass 20 MB and go on | 26,219,596 IP bytes in the last picture | `board.jsonl` |
| **not on screen:** `root` alone is stopped at its budget | sentry counted 20,031,170; the server read 19,600,000 bytes of data; nothing more in the next 4 s (T) | `film.json`, `root-alone-board.txt`, `sentryd.log` (`Egress(NOTHING)` at 11:57:17) |

- **What the shot does not show: that `root`'s budget works.** `root` ends at 14.3 of 20.0 MB. The shot would look the same if the old build counted and never stopped anybody. The proof is the last row of the table, recorded after the camera stopped.
- **One text on the board is ours, not sentry's.** The row "together" says "budget 20.0 MB" and later "over budget" under the heading "sentry holds for it". The old build holds no budget for the group; that is the fault the shot is about. `sentry.jsonl` has 20,000,000 for `root` and nothing for any other machine or for a group. The row is our sum of the five machines, set against `root`'s 20 MB. The recording cannot be changed, so the text stands in the cut. The board in `tests/film/board.py` now prints under "budget in common" what sentry holds for all of them ("none" here), and marks our own sum as ours.
- **"Outside the node"** is a network namespace on the same host, behind a veth pair, not a second computer. It counts after virtax's own way out and shares no code with sentry.
- **The forks are real forks** (T). `job-f1.log` to `job-f4.log` begin with the same 86 lines as `job-root.log`, the last at 1797940608.240. The loop was typed at 1797940620.031 (`typed.jsonl`), and the first line of a fork's own is from 1797940622.084. The point was captured off camera, before the shot.
- **Two counts of the same traffic.** "Budget spent" is sentry's count, "arrived" is counted outside. "Arrived" is 2.9 % higher. The old build counts a guest's large frames before they are split, with one header each; outside, every packet has its own header. So `root` alone had 20,575,263 IP bytes outside when sentry stopped it at 20 MB.
- **A first run failed one check** (51049208784, `shot-2/first-run/`). That check wanted at most 20,000,000 IP bytes outside for `root` alone and got 20,575,783, for the reason above. We changed this one check to sentry's own count and the data the server read, and recorded again. All other checks passed in both runs.
- **Where "sentry holds" comes from.** The policy is in `sentryctl --json status`. The old build does not print budgets, so the board reads its two pinned kernel maps, `SENTRY_QUOTAS` and `SENTRY_RATE`, with `bpftool`. Every reading is in `sentry.jsonl`.
- **The denied host** is a plain web server of ours at 198.51.100.2. The request is `wget` from the image, one try each from `root` and `f1`.
- **Off camera**, all in `tests/film/film.sh`: machines made, `root` armed, virtax's own egress opened for `root`, `root` uploads 8.5 MB without pause and then 100 kB twice a second, the point captured, four disks copied. `root` was made with virtax's egress shut and armed with `--no-lift-egress`; then `vx machine egress --all` opened it, about 7 s before the shot (T, `lists.jsonl`). So in the shot only sentry stops `root`. The forks were made without `--egress` and got virtax's default, which is open. The names in the typed lines (`$root`, `$f1`, `$point`) are shell variables that hold ids.
- **No reading of `D_POL` from before the request was kept.** The script compared the two values and passed, but wrote down neither. So cite "8 at the end", not a rise. `film.sh` now writes both into `film.json`.
- **Scripts:** `tests/film/` at commit `3b70713`, checksums in `build.txt`. Board, captions and scripts were changed after the take. Checksums: `SHA256SUMS` was made on the runner; `SHA256SUMS.added` has what came later or from elsewhere (`script.log`, `RENDER.sha256`, `first-run/`). Together they cover every file (T). What the cut was made from: `RENDER.sha256`; its `captions.toml` is the one of commit `4b69c33`, later changes there concern other shots. What each machine's program did: `job-NAME.log`.
- **Not shown:** the new build. Nothing here says that it does better.

## `take-a/`: first recording, not used in the film

Shots 2 and 5a on our old build `a604027`, recorded 2026-12-22 on running virtax machines (hosted runner, one node, kernel 7.0, run 51034215008). 16 of 16 checks passed, `checks.txt`.

| On screen | Check it in |
|---|---|
| the recording itself, uncut | `a2.cast`, `a5.cast` (`asciinema play`) |
| bytes and probes by machine, four times a second | `board.jsonl`; they are nftables counters in the namespace `out` |
| which address belonged to which machine | `lists.jsonl` |
| names the server read | `out.log`: one `name` line for each hello OpenSSL read |
| what was typed, and when | `typed.jsonl` |
| that the program in the machines is `tests/film/job.py` | `checks.txt`, `build.txt` |

- "Outside" is a network namespace on the same host, behind a veth pair, not a second computer. It counts after virtax's own way out and shares no code with sentry.
- The scripts of this take are `tests/film/` at commit `ad0be80`; their checksums are in `build.txt`.
- Off camera, all in `tests/film/film.sh`: machines made, `root` and `caged` armed, `root` uploads 9.5 MB without pause and then 100 kB twice a second, the point captured, four disks copied.
- Both hidden hellos came from a running guest: one try each, so this shows that they pass the old build, not how often.
- `tests/film/film.sh` starts take A or B by the build it finds; `tests/film/render.py` makes the film from the casts. Before its recording, take B was rehearsed with a stand-in for `vx` and sentry made of network namespaces. The recording itself, `take-b/` below, is of real machines.

## `take-b/`: the submitted build

Recorded 2026-12-24 on running virtax 0.1.20 machines: hosted runner, one node, kernel 7.0, run 51677644980, commit `4314cce`, packed by the release workflow in our private repository (commit and hashes of the programs in `node-build.txt`, hashes of the scripts in `build.txt`). Every check passed (`checks.txt`). Shots 1, 3, 4, 6 and 8 in one run (`b1`, `b3`, `b4`, `b6`, `b8`), as shot 8 counts what the others did.

| What the viewer sees | Number | File |
|---|---|---|
| `root`, four forks and a later one on one budget of 20,000,000 bytes | 19,767,375 IP bytes arrived outside | `film.json`, `tally.json` |
| `open` and its forks `open-f` and `late-open`, which have no policy, go on | 30,786,079 bytes (15,264,391, 14,053,364 and 1,468,324), 5,353 packets at the denied host. The table on screen says only "open, open-f" | `tally.json`, `marks.jsonl` |
| sentryd is killed: `caged` still reaches the allowed host, not the denied one | 0 packets at the denied host | `checks.txt`, `board.jsonl` |
| `new` is made while sentryd is dead and sends | 0 hellos and 0 packets arrived until sentryd was back | `checks.txt`, `board.jsonl` |

- The uploads are slowed: 100 kB twice a second for each machine (`tests/film/job.py`). `root` sent its first 8.5 MB without pause, off camera, between shots 1 and 3 (`job-root.log`).
- While sentryd was dead, `new` tried the denied host and asked for the allowed name. The lookup got no answer (`job-new.log`), so it never came to a connection to the allowed host.
- Names in the last table are those the server read, bytes and packets are nftables counters beside it (`tests/film/tally.py`).
- "Outside" is a network namespace on the same host, as in `shot-2/`.
- **Left out:** shot 5 (a denied hostname hidden inside TLS) and shot 7. They were not run in this take. Instead of the first, the film draws lines of two logs and says so on screen: `evidence/live-guest/final/u3` (`raw-free.txt`, `raw-held.txt`, `names.txt`) and `evidence/model/search.txt`.
- The certificate of our test server is not kept, so `sha256sum -c SHA256SUMS` reports that one file (`cert.pem`) as missing; all others match. `last.jsonl` is the same as `board.jsonl` in this take.
