# Raw files

What a script printed or captured, kept as it was. [CLAIMS.md](../CLAIMS.md) says which claim rests on which file and line. One thing was changed for publication: the folder in which a log was made is written `/checkout`. No other character and no line number differs.

The commits of sentry and the run numbers (11 digits, also in folder names) are of private repositories: one in which this was built, one for the runs. They cannot be opened from here; they tell which files belong together. The submitted build is commit `4314cce`: `src`, `.github` and the scripts in `tests` are the same as in this repository. For the runs in `live-guest/final/`, `build.txt` has that commit and the SHA-256 of each program. The workflow `proofs` prints the SHA-256 of its own build in the step before "A virtax node"; that of `sentry-ebpf`, the kernel programs, should be the same, those of `sentryd` and `sentry-gw` differ, as they contain the path of the folder they were built in. Commits of virtax are named as such.

| Folder | What is in it | Which build |
|---|---|---|
| `live-guest/` | runs with real machines in virtax; its version stands in each README or log | named there too |
| `lab/` | sentry's programs on test frames or in network namespaces, no real guest | named in its README |
| `lineage/` | how a fork's parent can be known, and what forks send without a shared budget | our old build `a604027` |
| `upstream/` | virtax's own packet tests with sentry in front of its programs, and without | named in its README |
| `model/` | the search over the rules of the hello check | named in its README |
| `rigs/` | the test scripts on the old build and on a stand-in, and upstream's packet tests | named in its README |
| `tapwire/` | hostile and honest TLS hellos through the real program | `after/` is the submitted build, `before/` the old one; `before/README.md` describes the rig |
| `bench/` | what a connection costs with virtax alone, a relaying service and sentry | named in its README |
| `film/` | the recordings behind the video | named in its README |
