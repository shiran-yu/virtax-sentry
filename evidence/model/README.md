# The search over the rules of the hello check

`search.txt`: every part of the search that `sentry-model` runs without arguments, each as a call of its own, on 24 December 2026.
First line: the commit, `52bbadb`, and the hash of the program. The rules (`src/sentry-common/src/hello.rs`) and the model
(`src/sentry-model/src`) are the same in the submitted build. Second: how many parts ended. Third: states, violations and searches that
stopped at their limit, added up. The two known gaps (LIMITS.md) are printed as `KNOWN GAP` and are not in these numbers.
40 of the 120 parts `find 1` say `exit 1`, without a violation: the program also wants that some set of streams gets as far as a second hello,
and a part with one set may have none that does.

`one-call.txt`: the whole program in one call, as `docs/design.md` gives it, on a Kaggle machine with 4 processors: 29 minutes, `PASS`, exit 0.
It holds the runs without one of the rules, too, each with its counterexample.
