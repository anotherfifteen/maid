# Does a model explain a program truly from the computed records? (written 2026-12-25, before any run)

**Why.** Reports were mostly true and still left out what a reader needs: what each option does, what the program reads and
writes, how it ends. The computed description (`maid spec`) states these exactly and at length. `maid explain` has the
9B write the short version from it: one job for each option, followed from where main reads it to what it changes, and
a report on the whole program. Both are off by default until this test.

**What runs.** Nothing is analysed again. The job copies the finished databases of the more-facts test's `main` arm (the
defaults) and runs `maid explain` on each copy with the same 9B: one arm, at most 90 minutes a tool.

**Tools.** The ten of the more-facts test: cpulimit, etherwake, fping, hdparm, mini_httpd, nbtscan, picocom, redir, simpleproxy,
xxd. None was used to write or tune contracts.py, outside.py or explain.py, and nobody had read what these print
about them when this was written. The tools are read, never run.

**Sample.** extract.py draws, for each tool, with seed 20261228: 6 options at random from all the options maid found, and every
sentence shown about them; 12 shown sentences of the program report; 5 sentences that passed the validator and were held back
(about the program or one of the options drawn); 5 claims from the same run's own summary of the whole program (the rollup task), of
those its report keeps, marked sure, unsure or neither. All are shuffled and what each one is stays in the key. The sheet is
written once, when all ten tools are finished; a tool that cannot be is named by hand, and its options count as not explained.

**Grading.** Against the source and the disassembly, blind. A sentence is false when any part of it is wrong, and when it cannot
be settled it counts as false (that reading is also reported the other way). For a sentence about an option the grader also
writes `effect`: does it say what the option does for the person who gives it? Verdicts are saved before the key is opened.

**Pass, for each part on its own** (it becomes the default for local runs):
- option paths: at least 90% of the shown sentences true, and at least 70% of the drawn options with a true sentence that says their
  effect. An option with nothing shown counts as not explained.
- program report: at least 90% of the shown sentences true, and at least as large a share true as the rollup claims of the same
  runs.
- and both together: the 95% interval of the true share, with tools resampled, starts at 85% or higher.

**Fail:** a part under 85% true stays off and its false sentences are read for the next version. **Between:** stays an opt-in
switch, and the docs give the number.

**Also reported, no bar.** The share true among the held-back sentences (what the 0.85 cut costs), sentences and minutes for each tool,
how many jobs the validator emptied, truth by title and by tool.

**Known weak points, fixed now.** One grader, who built it; a second one from another model family on 60 of the sentences, if one is
available, with the agreement reported. The option records are themselves computed: a sentence that repeats a wrong record is
false here, and the grader notes `record` then, so a mistake of the code is told apart from one of the model. Six
options and twelve sentences for each tool cannot separate 88% from 92%.

The result goes into docs/ACCURACY.md whichever way it falls.
