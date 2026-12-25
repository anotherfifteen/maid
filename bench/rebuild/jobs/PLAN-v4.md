# Does the computed description make a report good enough to rebuild from? (written 2026-12-25, before any run)

**Why.** The v3 reports held no more for a rewriter than the v2 ones (.19 against .24 on the twelve own programs; the floor without
any material is .05, the source gives 1.00). They named options without their effect, and most functions had no statement of
what they return. Since then a report holds each function's contract, each option's effect, the messages and exit statuses
(`maid spec`), and optionally a model's short version of that (`maid explain`).

**Arms.** The same v3 runs, claims unchanged; nothing is analysed again. Same rewriter, settings, room for the material (26,000 characters)
and cases as job-rebuild-v3-sonnet.sh, so its results are the first arm:
- `v3/report`: done, not paid for again.
- `computed`: the same runs with `maid spec` added.
- `explained`: the same with `maid explain` added too (the local 9B writes it).

**Steps.** job-rebuild-v4.sh is free and local: it copies the runs, adds the two parts and writes the reports. job-rebuild-v4-sonnet.sh is paid:
about $5 for 34 rewrites (v3 cost $7.37 for 51), stopped by CAP=6.

**Primary.** Share of inputs the rewrite gets exactly right (output and exit status), `computed` minus `v3/report`, paired over the twelve own
programs, interval with programs resampled. **Pass:** at least +.10 with the interval above 0. **Fail:** 0 or less. Between: reported as
not shown.

**Second.** `explained` minus `computed`, the same way. No bar: the truth test (bench/explain/PLAN.md) decides whether explanations become
the default; this says whether they help.

**Also reported.** The five real tools apart (cmark, xxhsum, jo, astyle, xq), per program, rewrites that did not compile, cost.

**Known weak points.** bracket is Go, which has no contracts: its material stays the v3 one, so its arms differ by chance only. The `v3/report` arm was run three
days earlier; the model name is the same. Twelve programs give wide intervals.
