# Subsystem ablation (what each part of maid adds)

An outside critique (2026-12-12) asked how much each subsystem contributes, so maid does not grow
a verification apparatus without matching gains. This file holds the measurements. Nothing has been
removed on the strength of it; cuts need the maintainer's decision.

## Part 1: gate subsystems, by replay (no GPU)

Method: `accuracy.replay` on 15 graded runs (901 hand-graded claims: six combo 4B runs, one combo 9B,
held-out 4B and 9B on kvstore/rle/beacon/tok). The validator always runs; the symbolic and blind
checks run again at today's main (e6d62f4); the recorded judge and critic verdicts stand. Each arm
leaves one subsystem out. Intervals are 95%, resampling functions (paired against "full").
Script: bench/ablation/ablate_gate.py.

| Arm (all 901) | kept | kept true | kept-true rate | true struck | false struck | diff vs full |
|---|---|---|---|---|---|---|
| full | 442 | 394 | 89.1% (85.6-92.3) | 218 | 241 | |
| without symbolic/computed checks | 463 | 394 | 85.1% | 218 | 220 | -4.0 pts (-5.8 to -2.4) |
| without blind role questions | 443 | 394 | 88.9% | 218 | 240 | -0.2 (-0.6 to 0) |
| without critic | 447 | 398 | 89.0% | 214 | 240 | -0.1 (-0.6 to +0.2) |
| without judge | 734 | 567 | 77.2% | 45 | 122 | -11.9 (-14.8 to -8.9) |
| validator only | 782 | 572 | 73.1% | 40 | 79 | -16.0 (-19.1 to -12.8) |

Held-out only (unseen programs, 205 claims): symbolic -5.3 pts on the 9B (-11.1 to -1.2), 0 on
the 4B; judge -11.9 (9B) and -29.4 (4B); blind and critic 0. Calibrated keep (off by default,
fitted on combo 4B) on held-out: struck 7 more false and 7 more true claims than full: no gain.

Reading: the judge is the one big lever and the most costly: it raises kept truth 12 points but
strikes 177 true claims for every 120 false (it removes 31% of all true claims), and review is
about half of run time (task time on 18 9B runs: review 55%, of which module review 15%). The
symbolic checks never struck a true claim and carry 4 points. Blind questions and the critic
change one or two claims in 901.

Other counts from the recorded runs: the hypothesis ledger opened 932 hypotheses over 22 runs
and resolved 20 (2%); its refuted-claim memory replays judge strikes, which are about 40% true.
Claims by task kind (raw true / kept true): func 73% / 83%, module 75% / 88%, special 65% / 84%,
rollup 65% / 69%, flow 61% / 81%.

## Part 2: author-side subsystems (GPU job)

bench/ablation/job-ablation-9b.sh: six arms on six fresh self-play programs (seeds 9001-9006, 18
templates, 28-31 functions each, so modules and specialists fire): full, full with seed 2 (noise
floor), single agent, and MAID_ABLATE=bottomup / ledger / specialists (src/maid/ablate.py). The KB is
off in every arm. Graded by the self-play grader against each program's answer key, with a
hand-checked slice; coverage from the run's status, tokens and time from its usage record.

### Part 2 results (job 95x, nerv, finished 2026-12-16)

All 36 runs completed (every function reached). Graded by the self-play grader against each
program's source and spec (it decides about 40% of model claims, mostly the checkable ones), plus
an arm-blind hand check of 40 kept claims it could not decide (20 from full, 20 from single).
Diffs are kept claims summed over the six programs; full vs full2 (same setup, other seed) is the
noise floor. Script: bench/ablation/summarize.py; banks and hand grades in project files
ablation/results/.

| Arm | kept (decided) | kept true | kept-true rate (95%) | true struck | functions explained | tokens | hours |
|---|---|---|---|---|---|---|---|
| full | 104 | 98 | 94.2% (88-98) | 30 | 85/179 | 1.61 M | 1.33 |
| full2 (seed 2: noise) | 117 | 106 | 90.6% (85-96) | 29 | 93/179 | 1.56 M | 1.31 |
| single agent (no judge, no critic) | 147 | 139 | 94.6% (91-98) | 0 | 112/179 | 1.44 M | 0.92 |
| no bottom-up | 96 | 93 | 96.9% (93-100) | 21 | 97/179 | 1.39 M | 1.23 |
| no ledger | 101 | 94 | 93.1% (88-97) | 19 | 91/179 | 1.47 M | 1.22 |
| no specialists | 105 | 98 | 93.3% (88-98) | 21 | 91/179 | 1.61 M | 1.29 |

Against full, summed over programs (kept true / kept false): full2 +8 / +5 (noise), single +41 / +2
(more true in 5 of 6 programs), no bottom-up -5 / -3, no ledger -4 / +1, no specialists 0 / +1.
Hand check of undecided kept claims: full 15/20 true, single 15/20 true, so the extra claims the
single agent keeps are as often true as the team's. Gate replay on the full arm: symbolic, blind and
critic changed no claim on these programs; without the judge, 30 more true and 3 more false kept.

Reading: on these programs the team of roles plus judge keeps fewer true claims, explains fewer
functions, and costs 31% more time and 12% more tokens than one agent, at the same truth rate.
Bottom-up summaries, the hypothesis ledger and specialists are all inside the noise floor; turning
bottom-up off saves 14% of tokens, the ledger 9%. Self-play programs are easier than real code
(raw truth 88-94% here vs 61% on the held-out bench), which is where the judge earned its +12 points
in part 1, so the judge question is a precision-versus-volume choice rather than a clear cut.

## Cut list (approved by the maintainer 2026-12-16, with the judge as a label; applied)

| Subsystem | Evidence | Proposal |
|---|---|---|
| Validator (quote and citation check) | the citation rule itself | Keep |
| Symbolic / computed checks | +4.0 pts kept truth, +5.3 on unseen 9B, never struck a true claim; 3,800 lines | Keep; trim claim shapes that never fire |
| Judge | +11.9 pts on graded runs, ~+1 on self-play; strikes 177 true per 120 false; ~half of run time | Keep as a label, not a delete: mark disputed claims in the report instead of removing them (decision for the maintainer) |
| Critic | 5 claims changed in 901, none here | Remove |
| Blind role questions | 1 claim in 901, none here | Remove |
| Calibrated keep (already off) | no gain on unseen programs | Remove |
| Team of worker roles | single agent: +41 true / +2 false kept, 31% faster, 12% fewer tokens, more functions explained | Simplify: one worker loop on the board (keep the board for resume, leases, recovery) |
| Bottom-up (callee notes, leaves-first, modules) | inside noise; off saves 14% tokens | Simplify: keep module grouping only where the rollup needs it to fit a large program |
| Hypothesis ledger | inside noise; 2% of hypotheses ever resolved; off saves 9% tokens | Remove |
| Specialists | inside noise | Remove |
| Knowledge base | not exercised by these benches (rules-only library naming) | Keep; it affects coverage on library-heavy binaries. A name it gives was wrong 7% of the time until 2026-12-25 (ACCURACY.md, "Knowledge-base matches") |
| Trace checks | decided 0 of 1,570 claims before job 94 | Keep off the default path until job 94 shows decided claims |

What remains is a straight pipeline: rules facts, one writer per task, validator, computed checks,
optional judge label. Each check is a function of (claim, the cited evidence records, checker
version), and evidence IDs are already content hashes, so incremental re-checking can key every
claim's verdict on those hashes plus the checker version and re-run only what changed.

## Applied (branch refactor/cut-list, 2026-12-16)

- Removed: critic.py, blindcheck.py, ledger.py, specialists.py, ablate.py and their flags
  (`--critic`, `--blind`, `--calibration` and `--keep-*` on runs, `--ledger-disputes`,
  `judgebench --critic-bench`), the ledger tables, hypothesis IDs in the model's schema, the
  "ALREADY REFUTED" and "OPEN HYPOTHESES" prompt sections, leaves-first ranking and callee notes.
- `--agents single` is the default; `--agents multi` keeps the role team (and `--workers`,
  `--procs`). Both get the validator, the computed checks and the judge.
- The judge labels instead of deleting: a disputed claim stays in the report as "judge disputes"
  with its reason, is never a note, and a task whose every claim is disputed still passes.
  Computed refutations are still struck.
- Modules only from 48 functions (`bottomup.MIN_FUNCS`, was 24): the six ~30-function programs
  ran as well without them.
- Symbolic shapes that decided none of the 901 graded claims were removed: claimcheck's threshold
  and claimcheck2's loop bound. Claims each shape decided (`ablate_gate.py --shapes`, halved
  because two arms run it): pointer 35, opcode 13, call argument 13, string 7, arg 6, case count 5,
  length 5, returns 4, and 1-3 each for the other 17.
- Calibration stays as a measurement tool (`maid accuracy calibrate`, `replay --calibration`;
  bench/rebuild/calib.py uses it). Trace checks stay off the default path.

**Replay check after the cuts** (`bench/ablation/ablate_gate.py`, same 901 graded claims, recorded
judge verdicts, critic and blind strikes no longer applied):

| Gate | kept | kept true | kept-true rate (95%) | vs today's gate |
|---|---|---|---|---|
| today's gate | 450 | 398 | 88.4% (84.9-91.6) | |
| without symbolic | 471 | 398 | 84.5% (80.7-88.2) | -3.9 (-5.6 to -2.3) |
| without the judge's label | 744 | 572 | 76.9% (73.2-80.4) | -11.6 (-14.5 to -8.6) |
| validator only | 784 | 572 | 73.0% (69.3-76.6) | -15.5 (-18.6 to -12.3) |

Part 1's full gate kept 89.1% (85.6-92.3); today's 88.4% is inside that interval. The 0.7-point
drop is mostly the critic and blind strikes no longer applied (part 1 measured them alone at -0.1
and -0.2). "Kept" here means not struck and not labelled: with the judge as a label, the
judge-disputed claims (the -11.6 row's difference) still appear in the report, marked.

Next: incremental re-checking. Every check is a function of (claim, its cited evidence records,
checker version), and evidence IDs are content hashes, so a verdict can be stored keyed on those
and re-run only when one changes. Done 2026-12-17: `maid recheck` (docs/USAGE.md, DECISIONS.md).
