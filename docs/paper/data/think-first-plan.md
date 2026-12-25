# Do computed facts, and thinking first, make the 9B write more true claims? (written before any run, 2026-12-23)
- Arms, same 9B, same seed, stock settings otherwise: base (main); facts (--values on: each function, and now each part of
  a long function, gets a record computed by code: how the part is reached, what registers hold on entry, its branches as
  conditions, what its calls receive); facts-reason (facts, plus --reason-first: up to 200 words of plain text, then JSON).
- 5 open-source tools from Ubuntu 24.04 source packages, built here, stripped (bins BUILD.txt): tree, unifdef, dtach, ncompress,
  detox. None is in maid's benches or tuning, and nobody has read maid's claims about them.
- Knowledge base off, 90 minutes at most per tool and arm. The tools are read, never run.
- extract.py draws up to 20 model claims per tool and arm at random, whatever their mark (seed 20261223), shuffles all of them and
  hides arm and mark. Graded strictly against source and disassembly: any wrong part makes a claim false.
- Primary: share of claims true as written, each arm against base, programs resampled, paired by program.
- Pass: at least 8 points more than base with the interval's low end above 0, and not fewer estimated true stated claims
  (share true among stated times number stated). Otherwise the flag stays off.
- Also reported: true share of stated and of sure claims, number of claims, claims from parts against whole functions, minutes.
- The result goes into docs/ACCURACY.md whichever way it falls.
