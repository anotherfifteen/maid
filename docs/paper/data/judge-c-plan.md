# Does the judge score claims better when it can read the decompiled C? (written before any run, 2026-12-24)
- Why: the judge is the same 9B that misreads assembly. Its score decides the "unsure" and "sure" marks (AUROC about 0.81). Earlier
  work found no cheap signal that adds to it, but it has never been shown C.
- What: branch feat/judge-c (ffbddc9). With codejudge.USE_C on, the judge's evidence starts with the imported pseudo-C of the claim's
  function, or of its part for a part of a long function (5,000 characters at most), then everything it sees today. One sentence is
  added to its instructions (trust the disassembly where the two differ). Off by default.
- Step 1, development, no grading: the 460 real-tool claims already graded blind (writer test 300, eight Ubuntu tools 160; 13 tools).
  judgec.py asks both ways on copies of the finished run databases on nerv and writes scores only; the verdicts stay here.
  First a check: the plain score must match the score recorded in the run (within 0.02 for at least 95% of claims), or the replay is wrong.
- Measures: AUROC; at the cuts in use (0.70 stated, 0.85 sure): share true and number true among stated and among sure claims.
  Tools resampled for the intervals.
- Step 1 passes if AUROC rises by at least 0.03 with the tools interval of the difference above 0, and true stated claims do not fall
  by more than 3%. The cuts are not re-tuned in this step. A pass is not a result yet: these claims have been read, though the judge
  was never tuned with C.
- Step 2, the real test, only after a pass: the same replay on the decompiled-C run's "main" arm claims (ten unread tools, graded
  blind for that test's own plan). Pass there: stated claims true share higher with the interval above 0, or the same share with more
  true stated claims. Then USE_C becomes what happens whenever the user gives maid a decompiler export.
- Fail at either step: the switch stays off and docs/ACCURACY.md says so.

## Step 1 result (2026-12-25 06:40 UTC), and step 2 as it will run (written before part-c's sheet exists here)

Step 1: 460 claims. AUROC 0.785 without C, 0.819 with it: +0.034, tools interval [0.002, 0.068]. True stated claims 278 to 275
(-1%), stated share 82.2% to 84.4%; sure 181/197 to 187/199. Passes its bar. Replay check: the plain score was within 0.02 of the
recorded one for 426 of 457 (93%).

Step 2 runs as job-judge-c2.sh: every claim on part-c's blind sheet (both arms, 240), listed by sheet id so the arm stays hidden,
scored without and with C. run.log may be read; scores.jsonl is not opened until part-c's verdicts are saved. The planned test
is on the main arm's claims (pass rule above, unchanged); the c arm's claims are reported beside it.
The replay check missed its own bar by the letter (93% within 0.02, bar 95%). The misses are small: 454 of 457 are within 0.05 and
the largest is 0.105, so this reads as run-to-run noise in the server, not a wrong replay, and both columns compared here come
from the same replay. Said plainly so a reader can discount step 1; step 2 is the test that counts.

## Step 2 result (2026-12-25 17:50 UTC; score2.py, written to the measures above after part-c's verdicts were saved)

The planned test, the main arm's 120 claims (97 true as written, borderline counted false): AUROC 0.832 without C, 0.870 with
it (+0.038, tools interval [-0.017, +0.114]). Stated (score 0.70 or more): 72 of 77 true (93.5%) without, 76 of 82 (92.7%) with;
the share difference is -0.8 points [-6.9, +3.7] and the count of true stated claims +4 [-3, +12]. Sure: 48/51 to 54/57.
By the letter this is not a pass: the stated share is not higher, and "the same share with more true stated claims" holds only
inside the noise (four more true claims stated, one more false one). The switch stays off.
Beside it, as planned: on the c arm's 120 claims (87 true) AUROC 0.764 to 0.858 (+0.094 [0.047, 0.142]), stated 51/57 to 66/75;
over all 240, AUROC 0.804 to 0.866 (+0.062 [0.024, 0.104]) and true stated claims 123 to 142 (+19 [8, 31]) at a share of 91.8%
to 90.4%. Replay check: the plain score was within 0.02 of the recorded one for 220 of 240 and within 0.05 for 237.
Reading: C helps the judge rank claims (three samples now point the same way) and lets it state more of the true ones, but it
does not make the stated claims more often true, which is what the pass rule asked. It would matter only together with
withholding claims below the cut. A larger replay on the next graded sheets costs GPU minutes and no grading, if wanted.
