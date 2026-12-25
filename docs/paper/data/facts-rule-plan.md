# A stronger judge, and a "facts" section: plan (written 2026-12-25 07:40 UTC)

Written before the decompiled-C run (part-c) has finished and before any of its claims, or the plain-claims
run's, has a verdict. The owner approved on 2026-12-24 that reports keep facts and guesses apart; this fixes how
"fact" is decided and how that is tested, so no later result can pick its own rule.

## Where things stand (all of this is on claims already read: 460 + the repeat test's 360)

- Every model claim counted: 565 of 820 true (69%); on the repeat test's default arm 82 of 120 (68%).
- The judge's score sorts them. At 0.86 and up (and 25 words at most): 244/262 true (93%), holding 43% of the
  true claims. At 0.70 and up: 416/500 (83%), 74% of the true claims.
- With decompiled C in front of the judge (460 claims only): at 0.82 and up 198/214 (93%), 60% of the true
  claims; at 0.76 and up 225/250 (90%), 68%.
- Tried here and dropped: agreement between separate writer runs on the same function adds almost nothing
  to the judge (leave-tool-out AUROC 0.772 to 0.777). The guess-word rule (role-words/RULE.md) moved 17 claims
  of the repeat test, 10 of them true: heading for a fail, final call when part-c is pooled.

## The rule for a fact, fixed now

A model claim goes in the report's facts section when it has at most 25 words and the judge's score is at or
above a cut; every other model claim goes under guesses, still shown, still cited. The cut is the lowest on a
0.02 grid at which the claims already read were at least 92% true (two points kept for the usual shrinkage):

- **0.86** when the judge reads disassembly only (today's judge);
- **0.82** when the user gave a decompiler export and the judge reads its C.

## Fresh test of that rule (no new runs: part-c's sheet, then the plain-claims sheet)

- Baseline, today's maid: part-c's main arm, recorded score, cut 0.86.
- With an export: part-c's c arm, score with C (the judge-c2 replay), cut 0.82. Later the same on the
  plain-claims sheet's two arms, after a replay of that sheet.
- **Pass, each arm on its own and the export arms pooled:** at least 90% of the facts are true. Reported with
  it: the interval, how many facts, what share of all the arm's true claims they hold, and the share true of
  all claims whatever their mark (the number docs/ACCURACY.md's target is written on). A pass with fewer than
  half the true claims among the facts is reported as "90%, on a minority of what maid says".
- The target itself still needs two separate sets of tools; these sheets are one set.

## Can the judge be made better? (judgeq.py, job-judge-q.sh; inference only)

Three more one-word questions (ASKS in judgeq.py: detail, guess, shown), and a pass in which the judge first
writes a check of at most 120 words and then answers its two usual questions. The judge has only ever answered
in one token; an earlier try at letting it think ran into a token cap and was never measured. Each is asked
without and with C, on part-c's 240 sheet claims (scores only, by sheet id) and on the 820 read claims.

- Choice, on the 820 only, leave one tool out: a logistic fit of true/false on the answers. Candidates, in this
  order: (a) the usual two after thinking; (b) the usual two plus the three new questions; (c) all of them.
  Each is compared with the usual two alone on the same evidence. A candidate is taken only if its AUROC is at
  least 0.02 higher and it holds more true claims at 90% true; of those that qualify, the first in the order.
- If one is taken: its weights are fitted on all 820 and written to this folder with its cut (same rule: lowest
  cut with at least 92% true in the leave-one-tool-out predictions) **before** part-c's question answers are
  opened. Then one look at part-c's sheet. Pass: facts at least 90% true and more true claims among them than
  the fixed rule above gives on the same arm.
- If none qualifies, the judge stays as it is and this file says so.

## Limits known now

One grader, who built these changes. The 820 claims come from 23 tools and three writer settings. Answers at
temperature 0 still move by about 0.02 between runs of the server. The thinking pass costs about 200 written
tokens a claim, which roughly doubles the judge's time; that cost is reported with any gain.

## The fixed rule on its first fresh sheet (2026-12-25 18:40 UTC; part-c's 240 claims, verdicts saved 17:29 UTC)

Borderline counts as false. Intervals are 95% with tools resampled.

- Today's maid (arm without pseudo-C, recorded score 0.86 or more, 25 words at most): **45 of 47 facts true (95.7%) [90, 100]**.
  They hold 45 of the arm's 97 true claims (46%), so by the plan this is "90%, on a minority of what maid says". The
  guesses: 52 of 73 true (71%). All claims: 97 of 120 (80.8%).
- With an export (arm with pseudo-C, score of the judge reading C 0.82 or more): **47 of 49 (95.9%) [88, 100]**, holding 47 of
  87 true claims (54%). Guesses 40 of 71 (56%). All claims 87 of 120 (72.5%).
- Both arms pass on their own. There is one export arm so far, so "the export arms pooled" waits for the plain-claims sheet.
- Beside the plan: the judge reading C at 0.82 on the arm without pseudo-C gives 55 of 57 (96.5%), holding 57%.
- This grading session ran about 5 points more lenient than the earlier one on a 40-claim check (part-c/RESULT.md), and the
  cuts were set on the earlier grading. The stronger-judge part (judgeq.py) has not run yet.
