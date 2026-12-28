# Plain claims: plan (written 2026-12-24 08:50 UTC, before any run of this arm and before part-c has run)

**Question.** With decompiled C in the prompt, does asking the 9B for single checked facts (`--claims plain`:
one fact a claim, at most 20 words, no purposes, no guess words) give truer claims than the usual prompt?

**Why.** In 651 graded real-tool claims (all read), claims under 12 words were true 87% of the time, over 25
words about half; claims with a role word 38%, with "likely" 44%. The system prompt itself asks for "its likely
purpose". The target is 90% of all model claims true (docs/ACCURACY.md, "The target").

**Arms.** `c` = the part-c job's arm c runs, reused as they are (default settings + `--decompiled`).
`cplain` = the same plus `--claims plain`, branch feat/plain-claims. Same ten tools as part-c (bchunk, chrpath,
daemonize, mktorrent, mpack, netcat, pngcheck, pv, sipcalc, zopfli), same binaries and exports, same 9B, seed 1,
90 minutes at most a tool.

**Sample.** 12 model claims a tool and arm, drawn at random whatever their mark, seed 20261226. Arm c's draw
leaves out the claims already on part-c's sheet, so no claim is graded twice and this sheet mixes both arms.
240 claims, graded against source and disassembly with the arm and marks hidden; verdicts are saved before the
key is opened. Any wrong part makes a claim false.

**Pass.** cplain is at least 8 points above c in claims true as written, interval above 0 (tools resampled,
paired), and its reports hold at least four fifths of c's estimated true claims (share true x claims in the
reports). **Fail:** difference 0 or below, or the reports lose more than half their true claims. Between: stays
an experimental switch. The share true of cplain is also reported against 90% on its own.

**Also reported, no bar:** by mark, by task kind (part / function), median words a claim, claims a tool, time.

**Limits known now.** Same tools as part-c, so a tool effect is shared; one grader who built the change; plain
wording may be recognisable on the sheet, so the arm is hidden but can be guessed.

---

## Note written while grading, before the key was opened


The sheet holds 244 claims, not 240. extract.py read every folder under runs/cplain, and two folders of a first try
that the PC had set aside were there beside the ten tools: `daemonize.discard-noserver-1712` (no claims) and
`daemonize.discard-reorder-1712` (4 claims, all four drawn). The sheet shows the program name, so these four rows can
be told apart without the key.

Decided now, before any claim is graded: the four rows whose program is `daemonize.discard-reorder-1712` are not
graded and not scored. They are not a run of the plan. The other 240 rows are 12 a tool and arm as planned. The extra
draw moved the random sequence for the tools drawn after it; the draws are still random with the planned seed.

The two stricter rules of the grader check of 25 Dec apply (a callee that takes no arguments; "iterates" for a
straight run of calls is borderline). Borderline counts as false.

Verdicts saved 2026-12-28 15:07:59 UTC, before the key was opened: `verdicts.jsonl`, 240 rows,
sha256 0027a0912507cdddf8929c0b381910765c81948239428154a24ee4ee635daa35. Sheet sha256 starts b80510cd0e4ab96a.
Graded blind in one pass by one grader: 191 true, 23 borderline, 26 false.
