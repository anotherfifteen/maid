# Does the computed description make a report good enough to rebuild from? (written 2026-12-25, before any run)

**Why.** The v3 reports held no more for a rewriter than the v2 ones (.19 against .24 on the twelve own programs; the floor without
any material is .05, the source gives 1.00). They named options without their effect, and most functions had no statement of
what they return. Since then a report holds each function's contract, each option's effect, the messages and exit statuses
(`maid spec`), and optionally a model's short version of that (`maid explain`).

**Arms.** The same v3 runs, claims unchanged; nothing is analysed again. Same rewriter, settings, room for the material (26,000 characters)
and cases as job-rebuild-v3-sonnet.sh, so its results are the first arm:
- `v3/report`: done, not paid for again. Only shown: see `whole`.
- `whole`: the v3 reports with their summary (added 2026-12-25, see below). What `computed` is compared with.
- `computed`: the same runs with `maid spec` added.
- `explained`: the same with `maid explain` added too (the local 9B writes it).

**Steps.** job-rebuild-v4.sh is free and local: it copies the runs, adds the two parts and writes the reports. job-rebuild-v4-sonnet.sh is paid:
about $6 for 40 rewrites (v3 cost $7.37 for 51), stopped by CAP=7.

**Primary.** Share of inputs the rewrite gets exactly right (output and exit status), `computed` minus `whole`, paired over the twelve own
programs, interval with programs resampled. **Pass:** at least +.10 with the interval above 0. **Fail:** 0 or less. Between: reported as
not shown.

**Second.** `explained` minus `computed`, the same way. No bar: the truth test (bench/explain/PLAN.md) decides whether explanations become
the default; this says whether they help.

**Also reported.** The five real tools apart (cmark, xxhsum, jo, astyle, xq), with and without xxhsum, per program, rewrites that did not compile, cost.

**Added 2026-12-25, before any run: xxhsum apart.** The option and loop lines of the computed description were later tuned on xxhsum. The commits these
jobs are pinned to (0dc9e47 and 9da8657) are older than that, so their xxhsum is still unseen; in a round on a later commit it is not. To compare
rounds, the real tools are given with and without it in both. The primary score does not use it.

**Changed 2026-12-25, before any run: `whole` takes the place of `v3/report`.** Job v3 shortened a report to 26,000 characters and took the
summary as one line, so a summary over 2,580 characters was left out whole. That was mended later, and `computed` would have been shown its summary where
`v3/report` was not: a gain could have come from that alone. Counted on the reports, it hit six of the twelve own programs (bigfact, dates,
huffman, ledger, maze, roman) and all five real tools. `whole` rewrites those six again from the unchanged v3 reports, with the summary cut at a line.
For the other six the prompt is the same as before, so their old rewrites are taken over. For the five real tools they are too, to save money: there `whole` is `v3/report`
and still lacks the summary. The bar stays as it was.

**Known weak points.** `whole` mixes rewrites made three days apart. bracket is Go, which has no contracts: its material stays the v3 one, so its arms differ by chance only. The `v3/report` arm was run three
days earlier; the model name is the same. Twelve programs give wide intervals.
