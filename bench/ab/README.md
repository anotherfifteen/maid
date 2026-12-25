# A/B runs that need a model

`ab.sh` runs maid once per arm and program and leaves a sheet of claims to grade for each. The arms
are the changes that alter what the writer writes, which no replay on graded claims can measure (docs/ACCURACY.md):

| arm | flags | question |
|---|---|---|
| `base` | `--no-reason-first --values off` | the default until 2026-12-24. Every arm but `reason` and `values` keeps these two off, so old and new runs compare |
| `reason` | `--reason-first` | reason-first wrote truer claims (87% against 70%) and the judge then struck them at random: repeat it |
| `values` | `--values on` | do computed call arguments, buffers and return values stop the misreadings they describe? |
| `large` | `--limits large` | with a model served at 64K tokens of context or more: does reading a function whole (parts of 768 instructions, 96,000 characters a prompt, 8 claims a task) write truer claims than the small-model sizes? Not in the default arms; compare with `base` on the same model |

Every run is recorded (`--record-dir`), so a later gate change can be replayed on it with
`maid run FILE --replay-dir DIR` and no model.

Grade with the arm hidden, by the convention in docs/ACCURACY.md. `maid accuracy plan` says what a
set can show: the four held-out programs give about 100 claims a run, enough to see a 15-point
difference, not a 5-point one. Use `SEEDS="1 2"` before believing a difference between two arms: the
reason-first result was one run per arm. `SETS="obf"` runs the obfuscated held-out builds
(docs/OBFUSCATION.md owes these numbers).
