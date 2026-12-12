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

## Part 2: author-side subsystems (GPU job, pending)

bench/ablation/job-ablation-9b.sh: six arms on six fresh self-play programs (seeds 9001-9006, 18
templates, 28-31 functions each, so modules and specialists fire): full, full with seed 2 (noise
floor), single agent, and MAID_ABLATE=bottomup / ledger / specialists (src/maid/ablate.py). The KB is
off in every arm. Graded by the self-play grader against each program's answer key, with a
hand-checked slice; coverage from the run's status, tokens and time from its usage record.
