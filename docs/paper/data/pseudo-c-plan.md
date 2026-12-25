# Does decompiled C for every function and every part make the 9B write truer claims? (written before any run, 2026-12-24)
- Why: on the 651 graded real-tool claims so far, the false ones are misread conditions, return values, loops and call purposes,
  and claims from parts of long functions are true less often (61%) than the rest. C states those things outright. maid could already
  show Ghidra's C for a short function; it was only ever tried with the 4B on small self-made programs (26/30 against 35/42, no gain).
  New on branch feat/part-c: each part of a long function gets the C lines whose code lies in it, under the conditions they run on;
  the function's own task gets the whole C; the decompiler's names are rewritten to maid's addresses (FUN_00105c40 -> sub_5c40).
- Arms, same 9B, same seed, same checkout (feat/part-c), defaults otherwise (thinking first, computed facts on):
  main (no C: behaves as main e6eac12) and c (--decompiled FILE, the export made here with Ghidra 11.0.3, in bins.tar.gz).
- Ten open-source tools from Ubuntu 24.04 source packages, built here, stripped (bins BUILD.txt): bchunk, chrpath, daemonize, mktorrent,
  mpack, netcat, pngcheck, pv, sipcalc, zopfli. None is in maid's benches or tuning, nobody has read maid's claims about them.
- Knowledge base off, 90 minutes at most a tool and arm. The tools are read, never run.
- extract.py draws up to 12 model claims a tool and arm at random, whatever their mark (seed 20261225), shuffles all and hides arm and
  mark. Graded as before against source and disassembly: any wrong part makes a claim false. A claim that uses the decompiler's names
  (param_2, local_38) is read as what those stand for. Verdicts are saved before the key is opened.
- Primary: share true as written, c against main, paired by tool. Two intervals: tools resampled, and tools and claims resampled.
- Pass (C becomes the recommended setup and gets a one-command path): at least 8 points more with the tools interval above 0, and not
  fewer estimated true stated claims (share true among stated times number stated). Fail: the difference is 0 or less. Between: stays
  opt-in, docs say not confirmed.
- Also reported: parts against whole functions, true share of stated and sure claims, claims downgraded to hypothesis for resting on C
  alone (rule 5d), tasks finished, minutes.
- Known weak points, fixed now: one grader, who built the change; C-arm wording (param_1) can give the arm away; Ghidra is an outside
  tool the user must install, so a pass makes C the best setup, not the default.
- The result goes into docs/ACCURACY.md whichever way it falls.
