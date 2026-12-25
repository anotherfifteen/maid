# Does the gain from thinking first hold on ten new tools? (written before any run, 2026-12-24)
- Question: iteration 12 took claims true as written from 62/100 to 75/100 on five tools, interval [4, 25] over tools, [-3, 30] over tools
  and claims. Does it repeat, and do the computed facts add anything to thinking first?
- Arms, same 9B, same seed, main e6eac12: old (--no-reason-first --values off), think (--reason-first --values off), both (the default).
- Ten open-source tools from Ubuntu 24.04 source packages, built here, stripped (bins BUILD.txt): symlinks, buffer, tofrodos, pmccabe,
  ascii2uni, fatsort, ed, diffstat, pipemeter, rinetd. None is in maid's benches or tuning, nobody has read maid's claims about them.
- Knowledge base off, 90 minutes at most a tool and arm. The tools are read, never run.
- extract.py draws up to 12 model claims a tool and arm at random, whatever their mark (seed 20261224), shuffles all and hides arm and
  mark. Graded as before against source and disassembly: any wrong part makes a claim false. Verdicts are saved before the key is opened.
- Primary: share true as written, both against old, paired by tool. Two intervals: tools resampled, and tools and claims resampled.
  Confirmed: the tools interval is above 0. Reverted (defaults go back off): the difference is 0 or less. Anything between: the default stays
  and the docs say the gain is not confirmed.
- Second: both against think. If think's share is equal or higher, the facts go back to off by default, thinking first stays.
- Also reported: true share of stated and sure claims, estimated true stated claims, minutes, and both tests pooled (15 tools).
- The result goes into docs/ACCURACY.md whichever way it falls. One grader, who built the change.
