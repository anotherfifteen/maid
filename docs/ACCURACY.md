# Accuracy: how many kept claims are true

maid checks that every claim cites real evidence: the quote is in the record, the addresses and
names are in what it cites. That is citation validity, and it was near 100% on every run. It
does not say the claims are right. This file tracks the number that does: of the claims the
report keeps, how many are true, judged by hand against the program's source.

## How it is measured

1. Run maid on the 42-function test binary in `bench/accuracy/` (the test fixtures linked into
   one program; `build.sh` rebuilds it, but the graded claims are about the committed build):

   ```
   maid eval bench/accuracy/combo.strip bench/accuracy/combo.full --out run --model openai \
       --endpoint http://127.0.0.1:8081/v1
   ```

2. Draw 100 accepted model claims, kept and struck alike. Claims already graded in a bank carry
   their verdict, so only new ones need grading:

   ```
   maid accuracy sheet --db run/maid.db --out run/claims.jsonl \
       --known bench/accuracy/combo-4b-20261208.jsonl
   ```

3. Grade each line with `null` in `"true"`: `true` or `false`, and in `"why"` what is wrong.
   Check against `tests/fixtures/*.c` and the disassembly of `combo.full`. A claim is false
   when a material part is wrong (a wrong fact, address, role, argument or purpose); a width
   slip (dword for qword) is let pass.

4. Score it and add a row to the log below:

   ```
   maid accuracy score run/claims.jsonl --label "what changed" --log docs/ACCURACY.md \
       --log-model "qwen3.5-4b Q4_K_M" --log-binary "combo (42 functions)"
   ```

To compare two versions, or to measure the target below, draw a **blind** sheet. The plain one shows the grader what
the gate decided:

```
maid accuracy sheet --blind --runs RUNS/old/*/maid.db RUNS/new/*/maid.db --size 12 --out sheet.jsonl
maid accuracy score sheet.jsonl --key sheet.key.json
```

The two folders above each database name its arm and its program; the arm named first is the one the others are compared with. The
sheet holds shuffled claims with their program and function; the arm and the mark go to the key. Claims are drawn only
from tasks that every arm finished. Set `"borderline": true` on a claim that could go either way: it counts as false, and the
score shows what counting them all as true would give. Save the verdicts, and note their sha256 somewhere
dated, before the key is opened; the score prints the same hash.

Claims you marked with `maid feedback` (in Ghidra or on the command line) are grades too:
`sheet` fills them in with `"graded_from": "analyst"`, and `maid feedback export --db run/maid.db
--out graded.jsonl` writes every analyst-graded model claim of a run as a bank to score or replay.

A change to the gate alone (validator, judge prompt, what the judge is shown) can be measured
on the claims already graded, in minutes and without grading anything new:

```
maid accuracy replay bench/accuracy/combo-4b-20261208.jsonl --db bench/accuracy/combo-4b-20261208.db \
    --binary bench/accuracy/combo.strip --model openai --endpoint http://127.0.0.1:8081/v1
```

Without `--model openai` only the validator runs again and the recorded judge verdicts stand.
The critic is not replayed. A change to what the author model writes (its prompt, the notes on
disassembly lines) needs a new run and a newly graded sample.

Report both rates. A fix that raises the kept truth rate by striking many true claims has not
made the report better: "true claims struck" must not rise much.

A larger, automatically graded bank comes from self-play on generated programs: see
[SELFPLAY.md](SELFPLAY.md). The hand-graded banks here stay the ground truth it is checked against.

## Baseline (2026-12-08): why false claims survived

Qwen3.5-4B Q4_K_M as author and judge, critic `headline`, main at e0a101e plus PR 25. 112
accepted model claims, 100 sampled, graded by Claude (Opus) against the source. The bank is
`bench/accuracy/combo-4b-20261208.jsonl`; the run is `combo-4b-20261208.db`.

| | all | kept in report | struck by judge/critic |
|---|---|---|---|
| true | 60/100 | 37/52 (71%) | 23/48 |

Findings:

- **The judge barely tells true from false.** It struck 51 of the 52 struck claims (the critic
  one). It struck 25 of 40 false claims and 23 of 60 true ones: 63% against 38%. Its reasons
  for striking true claims were mostly "the evidence does not explicitly state" a fact that sat
  in a cited note or in the part of a record it was not shown. It saw only three lines around
  each quote, all of a task's claims shared one evidence block with no sign of which record
  went with which claim, and the schema made it write the verdict before its reason.
- **The stack canary was read as program logic** in 10 of the 40 false claims ("compares the
  result against a threshold in fs:[0x28]", "reads a byte from fs:[0x28]"). 3 were kept.
- **A callee's role was guessed from its neighbours** in 8 ("a wrapper that prints a string"
  for a function that calls `system`). 5 were kept.
- **Arithmetic and register details** were wrong in 9: `lea ecx, [rcx+rcx*2]` read as
  doubling, `shr rax, 0x3f` as "non-zero", buffer and key arguments swapped, a loop read
  backwards.
- **Purpose inflated** in 7 ("an exfiltration routine"); most were struck.
- **"Not called by any function"** was kept for a function called through a table of function
  pointers: `xrefs.to` counted only instructions, not pointers stored in data.

## Changes

1. Disassembly notes (`glosses.py`): `{stack-protector canary ...}` on fs:[0x28] / gs:[0x14]
   lines; what an import does and its argument order on call lines (`{runs a shell command:
   system(command)}`); arithmetic idioms (sign-bit shifts, `lea` multiplies, division by a
   magic constant); tables of string pointers. `cfg.view` writes the canary branch as "stack
   canary changed (stack-protector check)", for gcc and clang alike.
2. `xrefs.to` lists data slots that hold a pointer to the function, and the rules state it
   ("The address of sub_X is stored at 0x3da0 in .data.rel.ro, so it can be called through a
   pointer").
3. Validator rule 7: a claim naming fs:[0x28] must call it the canary; "is not called" must cite
   an `xrefs.to` with no references; "makes no calls" must cite code without calls.
4. The judge: reason and evidence line before the verdict; each claim listed with the records it
   cites; short records (40 lines or fewer) shown whole, and the lines a claim names by address
   always shown; a checklist of the details to check, and that a cited note's label counts as
   shown. Evidence budget 12,000 to 16,000 characters.
5. The author prompt says what the braces notes are, and not to guess a callee's role from its
   name or caller.

Measured so far without a model: the validator replay (change 3) on the baseline bank strikes 2
more false kept claims and 1 true one (36/49 kept true, 73%). Changes 1, 2, 4 and 5 need the GPU:
a judge replay for 4, a new run and graded sample for all of them.

## Iteration 2 (after PR 27's measurements)

The PR 27 run kept 44 of 50 claims true (88%; 43 of 50 after the regrade in footnote 1), but the 4B judge now struck more true claims than
false ones (28 of 72 true, 22 of 28 false). Reading the 28 true claims it struck:

- **The judge misread code the notes did not cover**: `lea eax, [rdi+rsi]` "computes an address,
  not a sum"; djb2's `shl 5` then add "is h * 32, not h * 33"; `setne` read backwards.
- **It argued against facts the rules had proven** (a djb2 signature, a call) because the facts
  were in the task's `rules.proven` record, which the claim did not cite and the judge did not see.
- **It disputed claims for detail they leave out** ("does not explicitly state 'user input'").
- Judgebench agrees: the 4B catches 93 of 100 planted false claims but disputes 29 of 100 true
  ones; the 9B disputes 7 and catches 40.

The six false claims kept: 0x258 read as 400 seconds; opcode 3 (x3) read as doubling (the VM
handler record carried no notes); a strcmp branch, an exit status and argc read wrongly; a
switch called a divide-by-3 dispatcher.

Changes:

1. More notes: `lea r, [a+b]` as a sum with no memory read; `setcc` as 1 or 0 on its condition;
   the decimal value of an immediate moved into an argument register or compared
   (`{0x258 = 600}`); and the same notes inside `vm.handlers` lines.
2. Validator: a hex number with only a decimal, or a decimal and a time unit, in brackets must
   agree ("0x258 (400 seconds)" fails); a size or count in brackets, such as "0x10 (4 bytes)" or
   "0x2004 (10 cases)", is another fact and passes.
3. The judge sees the task's proven facts after the cited lines, and is told that proven facts,
   signatures and the notes are correct and that a claim is disputed for what it gets wrong, not
   for what it leaves out.
4. `--judge-votes N`: the judge answers N times, each with the claims in another order and another
   seed, and a claim is
   struck only when every answer disputes it. Default 1: the GPU replay (below) showed 2 cuts true claims
   struck but lowers the kept truth rate.

Measured without a model: the validator replay on the PR 27 bank strikes the "0x258 (400
seconds)" claim and nothing true (44/49 kept true, 90%). Changes 1, 3 and 4 need the GPU.

## Iteration 2 results (PR 30, main a543859)

Measured on the 4B on 2026-12-08. Judge replays on both graded banks, with one judge answer and
with two (a claim struck only when both dispute it):

| bank | votes | kept true | false kept | false struck | true struck |
|---|---|---|---|---|---|
| baseline | 1 | 33/40 (82.5%) | 7 | 33/40 | 27/60 |
| baseline | 2 | 40/53 (75.5%) | 13 | 27/40 | 20/60 |
| PR 27 | 1 | 52/60 (86.7%) | 8 | 20/28 | 20/72 |
| PR 27 | 2 | 65/76 (85.5%) | 11 | 17/28 | 7/72 |

With one vote, the iteration 2 judge strikes fewer true claims than PR 27's (20 of 72 on the PR 27
bank, down from 28) and keeps 52 true claims instead of 44, but lets 3 more false ones through.
A second vote cuts true claims struck further (7 of 72) at a small cost in kept truth on the PR 27
bank (85.5% against 86.7%) and a large one on the baseline bank (75.5% against 82.5%): the false
claims a single 4B answer catches are often the ones a second answer lets go.

Full run with `--judge-votes 2` (993.5 s, 43 of 43 functions, 93 model claims accepted, quote
validity 0.912), all 93 accepted claims graded (`bench/accuracy/combo-4b-20261208-iter2.jsonl`):
50 of 61 kept claims true (82%; 49 of 61 after the regrade in footnote 1), 17 of 28 false struck, 15 of 65 true struck. Against the PR 27
run (44 of 50, 88%; 28 of 72 true struck) it keeps more true claims and drops fewer, but its kept
truth rate is lower.

Decision: `--judge-votes` stays at 1 by default. Kept truth is the number this log tracks, and a
second vote lowered it on both banks. Use 2 when coverage matters more than precision.

The eleven false claims kept show where to go next, since the judge passed them all:

- Roles invented from names or shape: walk read as a validator, main as a "challenge sequence",
  the canary as defensive programming, ptrace(TRACEME) as debugging another process.
- Data flow misread: strcpy into "the same buffer" (it is a different one), the rdtsc threshold
  attributed to clock_gettime, decode's length read as the key length, "combined input" printed.
- Argument roles: an int read as a pointer (main_switch), inner's second argument called its first.

## Iteration 3 (writer side)

The judge passed every false claim the iteration 2 run kept, so this round changes what the
writer sees and is told:

1. An `{args: 1st edi = 0x3, 2nd rsi = rdi}` note on each call line in `disasm.range` (64-bit
   code), read back to the previous call or jump. A stack address says so ("address of stack
   rsp+0x40"), `lea esi, [rdi+0x1]` reads as arithmetic, and a load reads "value at [...]".
   The run kept "the first argument (rsi)" for inner(3, r), "takes a pointer in rdi" for an
   int, and "the same stack buffer" for buffers at rsp and rsp+0x40.
2. Validator rule 7: "the first argument (rsi)" fails, since rsi is only ever the 2nd
   (System V); an ordinal any convention gives the register passes.
3. Prompt: name arguments by the note's ordinals; name a role only when the code shows it (a
   check is a compare whose result picks the return or a branch; a loop that adds is a sum);
   two stack buffers are the same only at the same offset; the canary says nothing about intent.

Changes 1 and 3 need a new run and a graded sample; the validator replay measures 2.

## Iteration 4: purpose and role claims

Of 108 claims in the three graded banks that give code a role, 40 are false: "a minimal wrapper
around the system call interface for printing a string" for a function that calls `system`,
"logging" for code that prints nothing, "obfuscation or exfiltration" with no network call, "AES
encryption" for a single S-box pass. The symbolic checks cannot see these: they are about purpose,
not values.

1. Validator rule 8: a behaviour or hypothesis claim that gives code a role (prints or logs,
   uses the network, encrypts or decrypts, detects a debugger, checks a password, runs a
   command) must cite what shows it: the call to the import that does it, the string it
   compares, the cipher signature or xor/rotate work. A role said to be absent ("without
   logging", "prints nothing"), a word inside a quoted string, and a role a cited verified note
   or proven fact already states need nothing.
2. Prompt: cite the call, string or signature behind a role, also for a called function's role.

Replay without a model (validator only, symbolic checks on, recorded judge), rule 8 off then on:

| bank | kept true, off | kept true, on | false struck | true struck |
|---|---|---|---|---|
| baseline | 36/47 (77%) | 36/45 (80%) | 29/40 to 31/40 | 24/60 both |
| PR 27 | 44/47 (94%) | 43/46 (94%) | 25/28 both | 28/72 to 29/72 |
| iteration 2 | 50/58 (86%) | 49/57 (86%) | 20/28 both | 15/65 to 16/65 |

Two false claims struck, two true ones lost: both true ones label a callee "(debugger check)"
without citing its code, which the rule asks the writer to do. Most role claims cite a verified
note that already gives the role, so a replay cannot show the rule's main effect: a writer told
to cite the grounds, and turned back when it does not. That needs a new run.

## How sure the numbers are (2026-12-09)

Until now this file compared rates like 43/50 and 49/61 as if they were exact. They are not.
`maid accuracy score` now prints, next to every rate:

- the Wilson interval, which treats claims as independent, and an interval from resampling whole
  functions, which does not. Claims about one function are right or wrong together (in the three
  older banks one function has 2 of 9 claims true and another 9 of 9), so the second is the
  honest one. The design effect on kept claims is 1.1 to 1.4: 100 kept claims tell about as much
  as 70 to 90 independent ones.
- the share of true claims the gate kept, not only the share of kept claims that are true.
- the share of functions whose kept claims are all true. The per-claim rate rises when the writer
  splits one claim into three; this one does not.
- the kept truth rate by claim kind, task kind and claim length.

The rest of the toolbox (all in `accstats.py`, pure Python, seeded):

```
maid accuracy compare replayed.jsonl            # two gates on the same graded claims (paired)
maid accuracy compare run-a.jsonl --other run-b.jsonl   # two runs (unpaired)
maid accuracy signals bank.jsonl [--signal score --signal signals.probe]
maid accuracy split bank.jsonl --out half [--by program]   # calibration/test, no shared function or text
maid accuracy graders mine.jsonl --other theirs.jsonl      # agreement and Cohen's kappa
maid accuracy plan --from-rate 0.85 --to-rate 0.90         # graded claims a target needs
```

What the plan says: to show one run is above 85% when it is really at 90% takes about 400 graded
kept claims; to show a run at 90% beats a run at 85% takes about 960 kept claims per run. A run on
combo yields 45 to 70. So two runs on combo can never rank two versions 5 points apart, and every
"improved from A to B" in the log above this section is within noise except the baseline against
the rest. A gate change is different: replayed on the same graded claims it is a paired
comparison, and `compare` reports how many claims changed for the better and for the worse with a
sign test. Rule 7 on the baseline bank, for example: 6 false claims newly struck against 1 true
one, kept truth +9 points (interval +1 to +17).

Rule for this log from here on: a number is quoted with its interval; a change is called an
improvement only when the paired interval excludes zero, or the unpaired one does on runs big
enough for it.

## 4B against 9B on today's code (2026-12-09, main 2fccb41)

The first graded full runs since iteration 2. Same command and defaults for both models, each
judging its own claims; 100 claims sampled from each, all 200 graded by Claude (Fable) against
the sources and the disassembly of `combo.full`, shuffled together with the model hidden.
Banks: `bench/accuracy/combo-4b-20261209-size.jsonl`, `combo-9b-20261209-size.jsonl` and their
run databases.

| | kept true | interval (functions resampled) | all claims true | true claims kept | false claims struck | functions all true |
|---|---|---|---|---|---|---|
| 4B | 39/45 (87%) | 75 to 97% | 70/100 | 39/70 (56%) | 24/30 | 27/32 |
| 9B | 64/68 (94%) | 87 to 100% | 89/100 | 64/89 (72%) | 7/11 | 37/40 |

- **The 4B's 87% cannot be told from iteration 2's 80%.** 49/61 lies inside the interval.
- **The gate throws away 44% of the 4B's true claims** (31 of 70) to get there, and keeps 45
  claims in 100. All the work since the baseline moved precision; this is the first time the
  other side is in the table with an interval, and it is the larger loss.
- **The 9B is better at writing, not at judging.** 89 of its 100 raw claims are true against 70.
  On kept claims its lead is 7 points with an interval of -4 to +21: not shown. It also writes
  shorter claims (10 of 100 have 26 words or more; the 4B has 44).
- 18 of the 200 grades were judgement calls (marked `"borderline": true`). Graded strictly the
  rates are 35/45 (78%) and 62/68 (91%); graded leniently 39/45 and 65/68.
- **Second grader.** Claude (Opus) graded the first 50 lines of the 4B sheet with the verdicts
  removed (53 claims matched by text): the two gradings agree on 47 (89%, interval 77 to 95%),
  Cohen's kappa 0.77. In 5 of the 6 disagreements the second grader is the stricter one, all on
  role or naming claims (FNV-1 for FNV-1a, "alignment padding" for an early-return `ret`,
  "initialization" for exit-time code, an invented "status flag"); in the sixth it accepts "input
  passed in rsi", which this bank marks false by precedent. So the grades here lean lenient on
  purpose claims, and about one grade in nine depends on who grades. A rate from one grader
  carries that on top of its sampling interval.

Where the 4B's kept false claims came from: an invented role twice ("timing gate enforcing a
minimum duration", "sum of non-zero values"), an off-by-one range, a reversed return value with a
wrong unit, argv[1] placed in the wrong register (twice). Where its struck true claims went: the
judge's own misreadings (`lea eax, [rdi+rsi]` "is an address, not a sum" despite the note; the
jump-table case counted from the wrong entry; FNV-1a "is FNV-1") and "the evidence confirms X,
but does not explicitly state Y" for a Y that is a fair summary.

### The judge is about as good as counting words

`maid accuracy signals` ranks claims by a score and reports the AUROC: the chance that a true
claim scores above a false one (0.5 is a coin, 1.0 is perfect). On the four hand-graded 4B runs
(370 distinct claims):

| score | AUROC | interval |
|---|---|---|
| gate (kept by judge and critic) | 0.65 | 0.60 to 0.70 |
| shortness (fewer words is better) | 0.62 | 0.53 to 0.70 |
| the writer's stated confidence | 0.53 | 0.48 to 0.58 |
| gate and shortness together | 0.70 | 0.63 to 0.77 |

A claim the judge struck is true 96 times in 181 (53%, interval 46 to 60%): its strike is close
to a coin flip on a population that is 66% true. The judge costs a model call per task; the word
count costs nothing and carries about the same information. The length effect was first seen on
the three older banks and then held on the two new runs, which were graded afterwards (4B: 14 of
16 claims under 18 words true, 27 of 44 of 26 words or more; 9B: 36 of 39 and 7 of 10).
Splitting the judge's written reasons into "says the claim is wrong" and "says the evidence does
not state it" does not help either: the claims behind both kinds of reason are true about half
the time (35 of 62 and 11 of 26 on four runs). The self-play bank agrees on the gate (0.67 on 330
auto-graded claims of 20 programs); its 0.75 for shortness is inflated, because the grader marks
a claim true only when few words are left unchecked, which favours short claims.

What follows from this:

1. A keep threshold calibrated on the current signals can only trade coverage for precision
   along a curve this flat: keeping the top 40% of claims by gate and shortness gives about 82%.
   It makes the promise honest; it does not make it 90%. A stronger signal is needed first.
2. The writer matters more than the gate. Raw truth is 70% for the 4B and 89% for the 9B, and
   no gate measured here adds 19 points.
3. Any new signal (a probe, blind questions, agreement across samples) should be put through
   `maid accuracy signals` on a split by function or program before it is wired into review. One
   that does not beat 0.70 is not worth a model call.

### Experiment: a word limit on model claims

**Removed 2026-12-25** (DECISIONS.md, "Four experiments removed").

`MAID_MAX_CLAIM_WORDS=N` sends a model claim of more than N words back once to be cut to one
fact (the rules' claims are exempt; off by default). As a strike on the graded 4B run, N = 30
would keep 34/38 instead of 39/45: no measurable change, as expected of a filter on 45 claims.
The point is the live effect, where the writer rewrites instead of losing the claim, and that
needs a run: the same command with and without `MAID_MAX_CLAIM_WORDS=25`, graded with the model
and the setting hidden. Report the per-function rate as well, since shorter claims raise the
per-claim rate by themselves.

## Truth probe (bench/probe): built, not yet run on the model

The research pass ranks a linear probe on the 4B's hidden states as the most promising new
signal (0.83 to 0.95 AUROC in the literature, 0.89 for Qwen3-4B on trivia questions). Those
numbers are for short factual answers, and the papers report that such probes transfer poorly
between datasets. Whether a probe reads truth for claims about disassembly is unknown, and the
bar it has to clear is known: 0.70.

- `bench/probe/dump.py` rebuilds, for each graded claim, the request review sends the judge for
  that claim alone, runs one forward pass of the checkpoint (4-bit, no generation) and stores the
  last token's hidden state at every second layer.
- `bench/probe/fit.py` fits a ridge logistic probe per layer with numpy, picks the layer inside
  each training fold, and reports AUROC three ways: on a held-out source (train on self-play,
  test on the hand-graded combo runs), by program, by function. It writes each claim's
  out-of-fold score as `signals.probe`, so `maid accuracy signals` compares probe, judge and
  word count on the same rows.

Tested here with a stand-in for the model (planted direction found, noise reported as chance);
the torch path has not run. About 800 graded claims exist (five hand-graded runs and the
self-play bank), which is few for a 2,560-dimension state: expect a wide interval, and treat a
by-function AUROC well above the by-program one as overfitting to combo.

## Held-out bench (bench/heldout)

Every number above is about combo, whose sources are the test fixtures that the rules, notes and
prompts were written against. `bench/heldout/` holds four programs nothing was tuned on (a hash
table store, a run-length coder, a loader-like beacon, a postfix calculator), with a build script
and the rules for keeping them held out. No model run on them exists yet.
## Iteration 5: blind role questions and a calibrated keep threshold

Details in [CALIBRATION.md](CALIBRATION.md).

1. Blind role questions (default on): a role claim is checked by asking whether the code it is about,
   or anything it calls, does that job at all, answered from the binary without the claim. A "no"
   over a closed call reach strikes it. On all three banks it contradicted 8 claims, all false; the
   replay strikes one more false claim on the baseline bank and no true one (36/44 kept true, 82%).
2. A combined claim score and a keep threshold calibrated on held-out functions (`--calibration`,
   off by default). In functions mode at an 80% target, 80% of held-out functions had no false claim
   kept (review alone: 70%), keeping 237 of review's 332 claims; at 90%, 91% clean and a third of the
   claims kept. The score's AUROC is 0.66: not yet strong enough to certify "kept claims at least 90%
   true" (claims mode), which needs about 160 kept calibration claims or a stronger score.
3. Reason first, then JSON (`--reason-first`, off): one run per arm, graded blind. Kept truth was the same
   (87% vs 89%), but 87% of claims were true as written against 70% (11 false claims written against 35).
   The judge then struck true and false claims alike, so the gain was lost at the gate. A second seed pair
   would settle whether this is writer variance.

## Iteration 6: a fixed list of roles, voting, and pseudo-C

Purpose claims are still the largest group of false claims a reader is left with. Three changes
aim at them (Heather approved them on 2026-12-09); only the first can be measured without a GPU.

1. **A fixed list of roles** (`src/maid/purpose.py`, validator rule 8). A claim may give code a
   role only from a list of 27 (printer, network, exfiltration, cipher, hash, check, password,
   dispatcher, wrapper, launcher, anti-debug, anti-vm, anti-analysis, timing, file, injection,
   loader, keylogger, screen-capture, persistence, credential-theft, allocator, copy, lookup,
   parser, driver), each with the evidence it needs. The evidence must be on a line the claim
   quotes, in the cited code of the function the role is about (the claim's first-named function
   or the last one named before the role word, so "calls sub_1290 (VM check)" rests on sub_1290's
   code), or in a record that states a verified conclusion (a signature match, a proven fact, a
   verified note). A word elsewhere in a long record no longer counts for a role about another
   function, and `xor eax, eax` is not cipher work. Cipher, hash and parser roles also need a
   loop in that code unless a signature names the algorithm. A purpose phrase whose head names
   no listed role ("a conditional logging or status check mechanism" passes only for its roles;
   "a bootstrap telemetry mechanism" is refused) and words of intent ("defensive programming",
   "malicious", "ransomware") are refused. Rule 8 now covers identity, relation and hypothesis
   claims too, not only behaviour and hypothesis. Role words inside names (`runtime.parsedebugvars`,
   `internal/godebug.lookup`) and quoted strings are not roles. The same list, with what each
   role needs, is in the writer's prompt for function, module, flow and rollup tasks.
2. **Self-consistency voting** (`src/maid/vote.py`, `--author-votes N`). A claim batch is asked
   for N - 1 more times at temperature 0.7 with other seeds; an interpretive claim goes on only if
   at least half the batches make it. Writer side: needs a run.
3. **Pseudo-C first** (`--decompiled`, made by `integrations/ghidra/maid_decompile.py`). The
   function's decompiled C is pinned ahead of its disassembly (5,000 characters at most) with a
   note that C is for reading and disassembly for citing; rule 5d still downgrades a claim that
   cites the C alone for an address or string. Writer side: needs a run.

Replay without a model (validator with symbolic checks, blind role questions, recorded judge) on
top of the second review's fixes, calibrated keep and the accuracy-measurement work. "Before" is
the review's rule 8 (role words with grounds on the cited lines, review A3); "after" is the role
list, which replaces it and takes over A3's grounds (the capability families' APIs and artefacts,
keyboard, screen, persistence, injection and credential-store grounds, and xor that is not
`xor r, r`).

| bank | kept true, before | kept true, after | false kept | false struck | true struck |
|---|---|---|---|---|---|
| baseline (4B) | 36/43 (84%) | 36/44 (82%) | 7 to 8 | 33/40 to 32/40 | 24/60 both |
| PR 27 (4B) | 42/46 (91%) | 42/45 (93%) | 4 to 3 | 25/29 to 26/29 | 29/71 both |
| iteration 2 (4B) | 47/56 (84%) | 48/54 (89%) | 9 to 6 | 20/29 to 23/29 | 17/64 to 16/64 |
| size run (4B, 2026-12-09) | 38/44 (86%) | 39/44 (89%) | 6 to 5 | 24/30 to 25/30 | 32/70 to 31/70 |
| size run (9B, 2026-12-09) | 63/67 (94%) | 63/67 (94%) | 4 both | 7/11 both | 26/89 both |
| all five | 226/256 (88.3%) | 228/254 (89.8%) | 30 to 26 | 109/139 to 113/139 | 128/354 to 126/354 |

Caught: "a multi-stage validation or challenge sequence" for main (it calls eleven fixtures and
sums their results), "defensive programming" for a compiler canary, "the password verification
fails" for a module claim with no compare cited, "orchestrates ... sub_14ac to validate" for a
list walk, and "validates the integrity of a data structure" for code that calls two helpers and
prints. Lost: "a conditional logging or status check mechanism" for sub_157b, which does print (the
review's rule 8 struck it only because the cited line was not the puts call).

The two size-run banks were graded after the role list was first written, so they were a held-out
check at first, and the first version failed it: on the 9B bank it struck 9 more true claims and
caught nothing ("integrity checking" for a binary with hash signatures, "dispatcher" for a
function that calls three checks in a row, "wrapper" and "S-box lookup" resting on verified notes,
a hash role read against the caller named in "is called by sub_17a1"). I then fixed those cases
(integrity checking is a hash role; a dispatcher may rest on two or more named calls; a wrapper on
notes that name one callee; a lookup on an S-box; a signature or note that names the algorithm
grounds the cipher, hash and lookup roles; a caller named after "called by" is not the subject;
"challenge" and "guard" are no longer role words; validating the stack canary is not a check
role). So the size banks are no longer held out either: every number above is in-sample, and the
next graded run is the first honest measure.

The held-out checks were on what the rules write: rules-only runs on 20
builds of ten fixture programs (gcc -O0 and -O2), `ls`, `sort` and `base64`, and the test suite's
Go, PE and Mach-O programs. The role list rejects none of the rules' own claims there (the first
version rejected Go runtime names such as `runtime.parsedebugvars` as parser roles and the junk
rule's "stalls analysis" as a timing role; both fixed). The two writer-side changes and the role
list's effect on what the writer says need a GPU run and a newly graded sample (see the GPU runs
in docs/DECISIONS.md, "Purpose claims").

**Held-out A/B (2026-12-10, Heather's PC, 4B, 15 self-play programs from seed 500, graded
automatically).** Each arm adds to the role list; "pre" is main before this branch.

| arm | kept claims true | all decided true | role claims kept true | false role claims kept |
|---|---|---|---|---|
| pre | 35/42 (83%) | 61/90 (68%) | 7/10 | 3 |
| role list | 34/37 (92%) | 60/71 (84%) | 19/20 | 1 |
| + votes 3 | 20/23 (87%) | - | 14/16 | 2 |
| + pseudo-C | 26/30 (87%) | - | 9/12 | 3 |
| + votes 3 and pseudo-C | 23/26 (88%) | 31/40 (78%) | 13/15 | 2 |

The role list is the only change that helped: all the true claims struck in its arm were struck by
the judge or critic, none by rule 8. Voting made about 40% fewer claims at three times the cost and
kept no larger share true; pseudo-C did worst on unstripped builds. The samples are small, but
nothing argues for turning either on: `--author-votes` stays 1 and `--decompiled` stays opt-in. (`--author-votes`
and the `--judge-votes` of iteration 2 were removed on 2026-12-25: DECISIONS.md, "Four experiments removed".)

## Iteration 7: an abstaining judge (experimental, off)

**Removed 2026-12-25** (DECISIONS.md, "Four experiments removed").

Over 370 hand-graded 4B claims the judge's keep or strike separated true from false only weakly
(AUROC 0.65), and the claims it struck were 53% true: most strikes said the claim "goes beyond the
evidence", which is as often a true claim the cited lines do not spell out as a false one. With
`MAID_JUDGE_ABSTAIN=1` the judge answers one of three verdicts instead of a yes or no: supported,
contradicted (it must point to the line that disagrees), or not shown. Only "contradicted" strikes; a
"not shown" claim stays, marked unjudged with the reason "abstained: ...", as a claim the judge could
not answer always has. Computed checks (symbolic, blind role questions, rule 8, the role list) strike
as before. Measure it with replays on the graded banks (the two arms are paired claim by
claim) before it becomes a default; the job is accuracy-owner/abstain/job-abstain-replay-9b.sh.

Whole-program claims are the weakest kind. Pooled over every hand-graded bank and round so far
(2026-12-10), rollup claims were 26 of 37 kept true (70%) against 498 of 597 (83%) for function
claims, and the gate barely moved them (raw 44 of 64, 69%). Two of their recurring mistakes were
the rules' own doing or plainly checkable, both seen on the combo banks only: the import rule said
`ptrace` "suggests writing into other processes" (3 of 3 such kept claims false: it is
PTRACE_TRACEME, a debugger check), now "process tracing (a debugger check, or reading and writing
another process)"; and the stack canary called anti-analysis or defensive programming (3 kept
false), now rejected by rule 7.

Automatic grading of real programs (`bench/accuracy/autograde.py`, the key bench/corpus derives from
the unstripped build) cannot stand in for hand grading on its own. On the two size banks, against
their hand grades: 9B, it decided 35 of 100 claims and agreed on 33 of 35 (94%), but found none of
the 11 false claims; 4B, it decided 17 of 100, agreed on 14 of 17, and found none of 30 false. Its
"true" is right 97% (9B) and 88% (4B) of the time, so it is used to pre-grade: the rest is graded by
hand, and a slice of its "true" verdicts is re-checked by hand every round. A kept-truth rate from
auto verdicts alone would be inflated, since the grader confirms and almost never refutes.

## Held-out 9B, and a human check of the grading (2026-12-10)

The 9B (Qwen3.5-9B, 16K context) on the four held-out programs, 109 claims graded from the source:
46 of 64 kept claims true (72%, 95% interval 60 to 81; 57 to 85 allowing for claims clustered by
function), 66 of 109 true as written (61%); the gate struck 25 of 43 false claims and 20 of 66 true
ones. The 4B on the same programs, triage facts left out (the 9B's sheets have none): 31 of 40 kept
true by its first grader (Fable). One grader (Opus) regraded all 96 of the 4B's non-triage claims so
the two models are compared on one standard; it agreed with Fable on 92 of 96. On that one grader:
kept true 9B 46 of 64 (72%), 4B 30 of 40 (75%, 60 to 86), difference 3 points (interval -17 to +23);
true as written 9B 66 of 109 (61%), 4B 45 of 96 (47%); false claims struck 9B 25 of 43, 4B 41 of 51.
The regrade knew which model wrote each claim (not blind). File: heldout-4b-opus-regraded.jsonl. The 9B writes truer claims (61% against about 51%) but its own gate keeps
more of its false ones, and the 94% it scored on combo does not carry over to code it was not tuned
on. Its kept mistakes are mostly invented roles ("validator", "dispatcher"), registers or arguments
read in the wrong role, stories about the compiler's start-up stubs, and data misread (the value
stack taken for a function table). Files: accuracy-owner/heldout-9b-*-graded.jsonl.

Every number in this log rests on model graders. Heather graded 30 of these claims (20 kept, 10
struck, drawn at random) from the C source, blind to the thread's verdicts: she agreed on all 30
(kappa 1.00; agreement interval 89 to 100%). She marked 9 as true or false "at the logic level",
since register and address details cannot be checked from source; the thread's grade agreed with
her logic-level verdict on each. Data: accuracy-owner/heather-sample/human-check.json.

## Iteration 8: start-up stubs by shape, return-value checks (2026-12-10)

Two kinds of mistake that reached kept claims on held-out code also have a shape code can check, so
they are fixed by rule rather than by prompt (they were reproduced on the combo build first):
- gcc's `frame_dummy` (only a jump to `register_tm_clones`) and `_fini` (an empty frame) reference no
  import, so they were left to the model, which wrote stories about them ("a constructor for a
  global object", "ensures the relocation order") on every program. `runtime.match` now knows both
  by their exact instructions, so the model no longer writes about them.
- `claimcheck` reads "returns K", "returns K if REG is zero", "returns K if sub_X returns 0" and
  "returns REG": a claim is refuted when, on the paths the condition allows, the function returns
  something else (sampled by symbolic execution), or when no path returns that register. It is
  narrow on purpose: on 1,015 distinct combo claims it fires on none, and it catches the held-out
  shapes "returns rdi unchanged if rsi is zero" (the guard returns 0) and "returns 0 if find returns
  0" (it returns -1).

## Third review (2026-12-11): the gate's own mistakes

docs/REVIEW-3.md found the symbolic checker refuting true claims (an ordinary branch pruned as an
opaque predicate, a register-width slip, a negated statement) and proving a false one ("never sleeps
for 600 seconds"), and the validator grounding numbers and identities too easily. Replayed on the
five banks (validator, symbolic, blind, recorded judge), main 93299d1 against the fixes: 228/254 to
229/255 kept true (89.8% both; Wilson 85 to 93%), false kept 26 both, false struck 113/139 both, true
struck 126/354 to 125/354. One claim changes: the true "Opcode 0x03 ... multiplies the counter (rcx)
by 3" on the 9B bank is no longer refuted. The banks hold no obfuscated code and no negated claim
with a checked shape, so they cannot show the rest; no held-out replay is possible without the
held-out runs' databases. Nothing here is a measured gain in kept truth.

## After the third review (2026-12-11): four shapes, a rule-claim sample, and what waits for the PC

Replay on the five banks with four more shapes in the symbolic checker (swapped compare argument,
"the same buffer", a switch's range and case count, the side of a threshold): 229/249 kept true
(92.0%, Wilson 88 to 95%), from 229/255; 6 more false claims struck, no true one; false kept 26 to
20. **In-sample**: the shapes were written from these claims. Their out-of-sample check is a new
fixture built six ways, on which no true claim is refuted (tests/test_review4.py); a rate on unseen
model claims needs a run.

The rules' judgement claims were graded for the first time: 41 of 46 true (89%, Wilson 77 to 95%) on
the four held-out programs, rules only, graded by Claude (Mythos) from the source, the symbol table
and the disassembly. The 5 false ones: "Vulnerability:" as the label on a bounded fgets and sscanf
(3), and a `sleep(30 << tries)` back-off read as `sleep(0x1e)`, "a long delay" (2). Both are fixed.
Before the fix that names `_fini`, no run named it at all: the rule raised on every binary.

Waiting for the GPU (`bench/ab/ab.sh`, one command; arms base, abstain, reason, reason-abstain,
values, ledger-off, judge4b-abstain): everything that changes what the writer writes or the judge
decides. None of it is on by default.

## Four more claim kinds checked by computation (2026-12-11)

`claimcheck2.py` adds shapes to the symbolic checker, each refuting only on a fact the code fixes at
every call site or path it reads:
- **call arguments**: "calls sub_X with the second argument set to 1", "passing rdi as the first
  argument", "with the address 0x2120 and the result of sub_14a0 as arguments", "with a format string
  at 0x2120 and ... as the argument" (the argument after a printf-family format);
- **functions that return nothing**: "returns the modified buffer", "returns 0 if rsi is 0" are
  refuted when a path reaches `ret` without writing rax (Go binaries and functions that touch xmm0 or
  x87, whose results are not in rax, are skipped);
- **strings at addresses**: "the string literal at 0x22c8" is refuted when the bytes there, in a
  read-only section, are not text (combo's 0x22c8 is a byte table); a quoted string said to be there
  is compared with them;
- **compare strings**: "uses strncmp to compare the input against \"set\" (length 3)" is refuted when
  no compare call of that function gets that string (unless the function holds an immediate that could
  start an inline compare: gcc -O2 compares "sum" byte by byte) or gets another length.
- the bytecode-pointer shape now reads "advances rdi by 2" when rdi is the interpreter's pointer; this
  turns one wrongly **proved** false claim on the calib banks ("Opcode 0x03 ... advances rdi by 2", it
  advances 1) into a refuted one.

Measured by running the checker alone on every graded claim of 14 banks (the five combo banks, the
four calib banks and words25 on combo; the eight held-out banks of replay-v1 on nerv's exact builds):
**true refuted 0/846 before and after; false refuted 36/327 to 48/327**; 2 true claims are now proved
(skip the judge), no false one. Replay (validator, symbolic, blind, recorded judge), all 14 banks:
550/620 (88.7%) to 550/611 (90.0%) kept true, false kept 70 to 61, true struck unchanged (296). Five
combo banks: 229/249 to 229/248 (92.3%, Wilson 88 to 95%). Held-out: 77/97 to 77/95 (81.1%, 72 to
88%). **In-sample**: the shapes were written after reading these banks' kept false claims. Out of
sample: on the 473 ungraded claims of the ten diverse-v1 9B runs the new shapes refute nothing and
prove nothing; tests/test_claimcheck2.py builds a new fixture eight ways (gcc and clang, -O0 to -Os)
and checks 14 true claims are never refuted and 7 false ones never proved (refuted at -O1). An early
draft refuted a true strncmp claim at gcc -O2 and a "string" that was a double constant; both are fixed
and tested. The shapes are narrow: most kept false claims are about purpose or about arithmetic the
claim words loosely (sub_18ea "adds" what it multiplies), which these do not read.

## A frontier writer on the held-out programs (2026-12-11)

`maid frontier --arms claude` (claude-opus-5-5, effort medium, main fc532ac, $11.31 for the four
held-out programs and combo). On the held-out programs Claude kept 94 of 94 claims true (96 to 100%)
with the judge on, and 132 of its 135 claims were true before review (98%, 94 to 99%), which is what a
hosted writer now keeps with the judge off by default. A second grader, given only the sources and the
244 held-out claims of both models shuffled, with no model, verdict or earlier grade: Claude 134 of 135
true, 9B 65 of 109; it agreed with the first grader on 133 of 135 Claude claims and 106 of 109 9B
claims. Both graders are Claude models and the writing style can hint at the model; no person has
checked the hosted claims. Small `-O1` C programs only. Data: [paper/data/frontier/](paper/data/frontier/);
the judge decision is in DECISIONS.md.

## Return values, call counts, lengths and loops by computation (2026-12-11)

More shapes in `claimcheck2.py`, and two fixes to `claimcheck.py`:
- **bounded return values**: "returns -1" is refuted when every path's return value is bounded by
  its form (a constant, a setcc result: 0 or 1, a choice between such, a small mask) and none can be
  it. Fix: "returns -1" (any negative decimal) never matched the shape at all before; the number
  pattern's alternation dropped the sign.
- **call counts**: "sub_1a40 is called four times from sub_13b0 at 0x13b8, ..." against the calls on
  every path through the caller, only when no path loops or is cut; listed sites must all be call sites.
- **length arguments**: "reads up to 255 bytes", "copies 16 bytes", "with a size of 64" against the
  length argument of the one library call the sentence names (fgets, read, memcpy, malloc, ...).
- **loop bounds**: "loops up to 32 times" is refuted when no immediate in the function is the
  bound, a multiple or fraction of it by a power of two up to 64, or one off.
- **alloc/free verbs**: "allocates 24 bytes via _ZdlPvm" (operator delete) and the reverse.
- **one-operation arithmetic**: "adds the value at [rsi+0x14] to rdi and returns it" against the
  return value on sampled inputs, for every width the claim leaves open. "the value at rdi" without
  brackets is read both ways (graders marked the same phrase true on combo and false on tok).
- **pointer fix**: "the structure pointed to by rdi" was refuted for `movsd xmm0, [rdi+0x10]`,
  an instruction symex does not model (a true claim on the unseen shapes build). A register named
  inside brackets of an unmodelled instruction now makes the answer unknown.

**In-sample** (the 14 graded banks, 846 true, 327 false): true refuted 0 before and after, false
refuted 48 before and after, replay kept true 550/611 (90.0%) both. Nothing here was written from
these banks' kept false claims, and none of them has these shapes in a checkable form.
**Unseen** (889 ungraded claims: the ten diverse-v1 9B runs and the four 9B calibration runs on
combo; every claim the checker decides was graded here by hand from the source and disassembly):
main refutes 1 claim, and it is true (the movsd pointer); this branch refutes 2, both false
("allocates ... via _ZdlPvm"), and proves 8 more, all true (call counts with their sites).
tests/test_claimcheck2.py's fixture, built eight ways, now holds 26 true claims never refuted and 13
false ones never proved (refuted at -O1). Small: these shapes are rare in the model's claims.

## Data flow across calls (2026-12-11)

symex.py now records every register as each call is made (`Call.regs`), and `claimcheck2.py` reads
claims about what flows where:
- **"X in REG" at a call**: "calls sub_13c0 with rdi in rsi and ebx in rdi", "with 3 in edi". A
  register name in a claim is read two ways, the function's input and the register as the call is
  made; the claim is refuted only when the argument matches neither. "rdi in rdi" is read only as the
  input (as the call is made it is true of every call: the fixture test caught that proving a false
  claim).
- **stack and canary arguments**: "with the stack frame address in rdi", "the stack canary as the
  argument" (a stack address is rsp-based; the canary is an fs: load).
- **results of callees**: "prints the result of sub_14a0" is refuted when sub_14a0 returns no value
  (a path reaches ret without writing rax), or when no value printf prints (counted from its format,
  never with float conversions, which travel in xmm registers) carries that call's result.
- **stores through pointers, across calls**: "sets [rdi+0x14] to 0x78", "stores rsi into [rdi]",
  "increments the counter at offset 0x10 of the structure in rdi". The stores of every path and of the
  functions it passes the pointer to (rewritten in the caller's terms by substituting the call's
  arguments, one level deep) are compared on sampled inputs. "Never written" is refuted only when the
  pointer does not escape (saved to memory, passed to an import or further down), no store uses it
  with a variable offset (a loop over the structure), and no unmodelled instruction touches memory.
- **proof fix**: a claim was proved when its only unchecked part was a number ("with ebx in edi and
  7 in esi"); an unchecked number now counts as content, so such a claim stays unknown.

**In-sample** (14 graded banks): true refuted 0/846 before and after; false refuted 48 to 52/327
("ebx in rdi", "rdi passed as the first argument", and three "the result of sub_14a0", which returns
nothing); replay kept true 550/611 (90.0%) to 550/608 (90.5%). Held-out alone unchanged (77/95).
**Unseen** (889 ungraded claims, every decision graded here by hand): no new refutation; 4 more
claims proved, all true (sub_14a0's three stores; sub_18f7 called with a stack address). The fixture
test adds 6 true and 6 false data-flow claims across eight builds. What this does not do: follow
values through memory a callee reads back (the substituted stores are used to hold a claim or keep
it unknown, never to refute one by value), aliasing between two different pointers (still assumed
apart), and more than one call level.

## Rebuild and compare, and coverage (bench/rebuild, 2026-12-11)

Truth rate says how often what maid states is right, not how much of the program it explains.
`bench/rebuild/` measures that on twelve new held-out programs (C at -O0 to -O3 and -Os, C++, Rust,
Go) and five real open-source tools, stripped, at -O2/-O3 (jo, xxhsum, cmark, pugixml, Artistic
Style): a model rewrites each program from maid's report, and the rewrite is run against the original
on 40 seeded inputs (pass = same stdout and exit status). Arms bracket it: the file name only (floor),
the source (ceiling), Ghidra's C alone, maid's report with and without Ghidra's C, and a plain
baseline (Ghidra plus the same raw model, one function at a time). A per-function key of inputs,
outputs and effects, written in the sources before any model saw them, gives a coverage figure, and
the two arms' claims are graded together, blind, with purpose claims scored apart and coverage
("facets explained") beside the true share, so saying less does not score better.
The cases tell 77 of 96 single-operator mutants of the C programs apart from the original.
A pre-registered head-to-head (`bench/rebuild/PROTOCOL.md`) compares maid against Ghidra plus the
same local 9B with a good prompt, at equal token budgets (and a hosted-model arm, built, not run), and
`bench/rebuild/calib.py` checks the keep score's calibration on these unseen programs against labels
from their debug builds (ECE, reliability table).

**Results so far** (runs that match the original, of 40 for each of the twelve own programs; interval with programs
resampled). The scores are in [paper/data/rebuild/](paper/data/rebuild/), as `rebuild.py compare` wrote them, and
[coverage-history.csv](paper/data/coverage-history.csv) says what each file is. The README's coverage chart is drawn from them.

| rewriter, round | only the name | bare 9B on Ghidra's C | Ghidra's C | report | report and Ghidra's C | source |
|---|---|---|---|---|---|---|
| the local 9B, 20 December | 1% | 2% | 6% | 1% | 2% | 45% |
| Claude Sonnet 5.5, 20 December | 5% | 7% | 19% | 26% | 34% | 100% |
| Claude Sonnet 5.5, 22 December | 5% | | | 24%, newer reports 19% | | |

- The 9B cannot rebuild from anything, not even from most of the sources, so its round says nothing about the reports. The
  chart uses Sonnet, and only Sonnet: a stronger rewriter lifts every arm and would look like progress.
- With Sonnet, the report beats the bare 9B on Ghidra's code by 19 points (95% interval 9 to 32), and adds 16 points
  (4 to 29) to Ghidra's code. Report against Ghidra's code alone: 8 points (-10 to 21), not shown.
- The changes of 21 December (`722e0ba`: options, effects, always a whole-program part) did not raise it: -7 points
  (-18 to 4) against both rounds on the older reports, -6 (-18 to 5) against the one made with the same settings.
- The two rounds on the same reports of 16 December came out at 26% and 24%.
- `digest()` shortens a report to 26,000 characters. In these rounds it took the summary as one line, so one of more than 2,580
  characters was left out whole (it is cut at a line since). Counted on 25 December (`report.md` of each run): 3 of the twelve reports of
  16 December (bracket, huffman, roman) and 6 of the twelve of 21 December (bigfact, dates, huffman, ledger, maze, roman), whose lists stand in the summary.
- The fall from the older to the newer reports is nearly all in those 6: 61 of 240 runs before, in both rounds, and 32 after. The other 6 programs: 64 and 55 before,
  57 after. One program, dates, is 22 of the 29 runs lost (25 of 40, then 3), and huffman and roman had lost their summary in both versions. This was looked
  at after the scores were known and one rewrite was made of each report, so it does not show that the summary was the cause, only that the 19% is no
  evidence against the lists. `job-rebuild-v4-sonnet.sh` therefore compares the computed description with the reports of 21 December as they should have
  been shown (`whole` in PLAN-v4.md), not with the 19%.
- The five real tools are left out: they are too long for one answer, and in both rounds a report did about as well as the name alone
  (15% and 16%; 18 to 24% and 20%). Without xxhsum, which holds most of the matches: 4% and 8%; 9 to 15% and 12%.
- **xxhsum is no longer unseen.** On 25 December, after these rounds, the option and loop lines of the computed description were tuned on it.
  For any later version those lines are tuned on, not held out, and results on the real tools are given with and without it.
- **Not measured:** reports with the computed description of 25 December (`maid spec`; x86-64, not Go). `bench/rebuild/jobs/PLAN-v4.md` has the
  arms and the pass bar. An outside review had another model rebuild the eight C programs once from that description
  and, for five of them, the list of strings: 311 of 320. Scored again here on fresh builds the eight rewrites get the same 311, and `maid spec` at `b056276` writes the same eight
  descriptions byte for byte. The rewriting was not repeated, was not done by the benchmark's rewriter, and the reviewer had read the one-line
  summaries of the programs. On those eight, Sonnet got 104 and 100 of 320 from the reports of 16 December.

To add a round, follow the docstring of `scripts/coverage_chart.py`.

## Iteration 9: conditions, and saying "unsure" (2026-12-22)

No training, no new model calls: only what code can check, and what the report says.

**What the kept false claims are.** About 35 distinct false claims survive the gate on the development
banks (combo and self-play). About 14 give code a role or purpose it does not have, 12 get data flow
wrong (which value reaches which call), 6 have a condition backwards, and the rest are units and
odds. Claims with a condition were true 70% of the time (80 of 115) against about 86% for the rest.
Claims of 15 words or fewer were true 97% of the time, claims over 25 words about 69%.

**Changes.**

1. `claimcheck3.py` reads conditional claims and computes the branch's direction. On the development
   banks it refutes 3 false claims and no true one. High precision, low
   recall: most conditions name something it does not read, and those stay unknown.
2. Rule 8 asks more of two roles: "exfiltration" needs a call that sends data, "command injection" a
   call that runs a command. The self-play banks where these came from were not replayed (their run
   databases are gone); on the combo banks no true claim is newly struck.
3. The report marks a claim **unsure** when the judge disputes it, gave no verdict, or it is longer than
   25 words (`unsure.py`). Nothing is deleted. The word limit was chosen on the development banks.

**Results.** "Stated" is what the report asserts without the mark.

| claims | all after the checks | stated | unsure |
|---|---|---|---|
| development, 671 distinct (in-sample, mostly 4B) | 562/671 (84%) | 300/315 (95%) | 262/356 (74%) |
| held-out four programs, 9B | | 40/48 (83%); judge alone 43/55 (78%) | |
| held-out four programs, 4B | | 25/27 (93%); judge alone 27/34 (79%) | |
| **ten diverse programs, stripped, 9B, blind** | **109/170 (64%, 52-75)** | **69/88 (78%, 66-88)** | **40/82 (49%, 38-59)** |

The last row is the honest one. The rule was fixed before the claims were drawn (up to 18 per program,
seed 20261222), and they were graded against source and disassembly without looking at the judge's
verdict or the mark. Intervals resample programs. Stated claims are true more often than unsure ones by
29 points (19-39). There, the judge alone gives 79/104 (76%): the length rule adds
two points, inside the noise, against 3.3 on the development banks.

**Limits.** One grader, the same model family that wrote this code; two claims could not be graded.
About half the unsure claims are true, so the mark means "check this", not "wrong". A stated claim is
still wrong about one time in five on a stripped program built with a runtime maid has not seen: many of
the claims are about compiler runtime code (MinGW, Rust core), and the errors left are mostly purpose
words and reversed or invented detail that no check here reads. These ten programs' claims have now
been read, so a later change that is written from them needs new ones.

## Iteration 10 (2026-12-22): the judge reads the whole function, and maid uses how sure it is

**Question.** The judge is the weak stage: its verdict separates true claims from false ones with an
AUROC of 0.66 to 0.68, and it disputes more true claims than false ones. Can the same 9B, untrained, do
better if it is asked differently?

**Test.** 839 graded claims, five ways to ask, no new claims written. The plan was written first: choose
the way and the cut on the 669 development claims (combo), then score the 170 claims of iteration 9's
ten unseen programs once.

| how the 9B is asked | AUROC, development |
|---|---|
| today's judge: cited lines, a written reason, then a verdict | 0.679 |
| one word on the cited lines, P(yes) | 0.789 |
| the claim split into single facts, one word each, the lowest | 0.772 |
| one word on the whole function: "is every part correct?" | 0.834 |
| one word on the whole function: "is any part wrong?", reversed | 0.844 |
| **mean of the last two (chosen, cut 0.70)** | **0.845** |

A sixth, letting the model think at length first, was left out before the test because of its cost (half
of the first answers ran past 3,000 tokens).

| ten unseen programs, 170 claims | before (judge and length rule) | whole-code judge |
|---|---|---|
| AUROC | 0.66 | **0.87** |
| stated claims that are true | 69/88 (78%) | **82/93 (88%)** |
| unsure claims that are true | 40/82 (49%) | 27/77 (35%) |

The stated rate rises by 10 points (interval 2 to 20, programs resampled, paired). Stating the same 88
claims as before would give 80 true. By program the stated rate is higher or equal on eight of
ten (ring 2/4 to 6/8, wordfreq 3/8 to 5/6) and a little lower on two (bits 5/6 to 8/10, sched 7/9 to 9/12).

**What changed.** `codejudge.py` is the default judge with a local server that returns token
probabilities. It replaces the 25-word rule for the claims it scores. `--judge-style cited` is the old
one, and is what a server without probabilities and the hosted providers get. Rebuilt from the run
databases, its prompts are identical to the measured ones on all 839 claims.

**Limits.** One grader, 170 claims, and the interval's low end is 2 points. The scores were computed on
finished runs: in a live run a function the claim names may not have been read yet, and the judge then
sees only its own function. The score is a rank, not a probability of being right.

**Fresh check (same day): the 10 points did not repeat.** 191 claims from the 17 programs of the third
rebuild run (12 of our own, 5 real tools), up to 12 a program. The comparison was fixed first, and every
claim was graded against source and disassembly before the scores were opened. 117 of the 191 are true (61%).

| 17 fresh programs, 191 claims | before (judge and length rule) | whole-code judge |
|---|---|---|
| stated claims that are true | 88/114 (77%) | 88/110 (80%) |
| unsure claims that are true | 29/77 (38%) | 29/81 (36%) |
| our own 12 programs, stated | 62/84 (74%) | 60/73 (82%) |
| 5 real tools, stated | 26/30 (87%) | 28/37 (76%) |

The difference is 3 points (interval -8 to 12), so this run alone shows no gain. The score's AUROC is 0.81
here, against 0.87 in the first test. Without the 32 claims noted as borderline while grading it is 78/97
(80%) against 78/90 (87%), interval -4 to 15. On the real tools the new judge did worse, on few claims.
Both runs pooled, which was not planned: 157/202 (78%) before and 170/203 (84%) after, 6 points
(interval -1 to 13) over 27 programs. One grader throughout. The first 10 points were partly luck: read
the gain as about 6 points, not yet certain. The whole-code judge stays the default, as it states as many
claims and was not worse overall. The cut stays at 0.70: moving it now would fit it to these claims.

### Evidence too long for the judge, cut last in the function under review (2026-12-25): no better, not added

When the evidence for a claim is over what one question to the judge has room for (14,000 characters), every text is cut to the same share. A long
function then loses lines while a short text leaves part of its share unused. The fourth review (A1) proposed to give the function
under review what it needs first, then the cited lines, the proven facts and the other functions the claim names. The rule was
written before any score: at least 0.03 more AUROC on the claims whose evidence was cut, with the interval above 0, or the layout goes.

820 graded claims on 23 real tools, both layouts scored by the same server; 137 had cut evidence (105 of them true).

| | equal shares (today) | function first |
|---|---|---|
| instructions of the function that the judge saw, cut claims | 46% | 75% |
| AUROC, the 137 cut claims | 0.794 | 0.769 |
| stated at 0.70 that are true, all 820 | 441/545 (81%) | 435/540 (81%) |

The difference is -0.025 (interval -0.081 to 0.026, tools resampled), so the layout is not shown to be worse, but it did not
help. The judge saw far more of the function and was no better for it. The option was never on main (closed PR 72).

## Iteration 11 (2026-12-22): a second mark, "sure"

**Question.** The whole-code judge gives a score, and the reports used only one cut of it. On the 27 programs
of iteration 10 the claims at 0.85 or more were 98/105 true and those from 0.70 to 0.85 only 72/98. That was
noticed after reading them, so it was a guess to test, not a result.

**Test.** The cut and the bar were written down first: at 0.85 or more at least 90% true, and at least 10
points above the middle group. 18 generated programs (self-play seeds 9001-9018) whose claims nobody had read,
707 judged claims, 120 drawn at random from the two groups, shuffled, and graded against source and
disassembly without the score or the group.

| 18 unread programs | true | 95% interval |
|---|---|---|
| scored 0.85 or more | **68/70 (97%)** | 90-99% |
| scored 0.70 to 0.85 | 41/50 (82%) | 69-90% |

The difference is 15 points (interval 3 to 30, programs resampled): it passes. Of all judged claims 41%
score 0.85 or more, 24% are in the middle and 35% are unsure.

**What changed.** The reports mark a claim at 0.85 or more **sure** and count them; the summary lists them
before the unmarked ones. Nothing else moves: what is stated, unsure or struck is as before.

**Limits.** One grader. Generated programs are easier than real tools: on the 5 real tools of iteration 10 it
was 16/17, on claims the cut was noticed on. Many sure claims are plain facts (what calls what, what a short
function computes), so the mark says a claim is likely true, not that it is important.

**The same check on real tools (2026-12-23).** Eight open-source tools that no bench or tuning had used
(cabextract, dos2unix, duff, entr, figlet, jhead, par, pwgen), built with gcc and clang at -O1, -O2 and -Os and
stripped. Same bar, written down before the run. The marks are the ones the reports gave, on up to 12 sure and 8
unmarked claims a tool drawn at random, graded against source and disassembly without the marks.

| 8 unread real tools | true | 95% interval |
|---|---|---|
| sure | **87/96 (91%)** | 83-95% |
| sure, without plain facts | 64/73 (88%) | 78-93% |
| unmarked | 44/64 (69%) | 57-79% |

The difference is 22 points (interval 7 to 35, tools resampled). It passes, the 90% part by one claim. Nine sure
claims were noted as borderline while grading, four of them counted true: had every borderline claim gone one
way the rate would be 83/96 (86%) or 92/96 (96%). By tool it runs from 9/12 (figlet, par) to 12/12 (duff, entr,
pwgen). The nine false ones mostly get one detail wrong: a register, a branch direction, an address. The
marks were rarer than on generated programs: of 1,603 claims 27% sure, 30% unmarked, 43% unsure. So on real
software read "sure" as about nine in ten, not 97%, and an unmarked claim as about two in three. The cut stays
at 0.85. One grader; these claims are now read and can't test a later change.

**Tried and dropped: letting the 9B repair its doubtful claims.** It rewrote 298 development claims under 0.70
from the whole function; 143 rewrites then scored 0.70 or more, and of 80 graded blind 70 were true (88%). The
bar was 95%. It mended 21 of 23 false claims but broke 8 of 57 true ones, and the judge did not notice.

## Iteration 12 (2026-12-24): computed facts and thinking first, on five unread tools

Iterations 9 to 11 changed what maid says about its claims. This one asks whether the 9B can be made to write
truer ones. Two changes, both already in maid and off: `--values on` (a record computed from the code, now also
for each part of a long function) and `--reason-first` (the writer thinks in up to 200 words of plain text,
then a second call writes the claims).

The plan was written before any run. Five open-source tools (tree, unifdef, dtach, ncompress, detox), built here
from Ubuntu sources and stripped, none used in maid's benches; same 9B, same seed, knowledge base off, 90 minutes at
most each. 20 model claims a tool and arm, drawn at random whatever their mark, 300 in all, graded against source and
disassembly with the arm hidden; any wrong part makes a claim false. To pass, an arm needed 8 points over the
base with the interval above 0 (tools resampled, paired), and no fewer true stated claims.

| arm | true as written | against base | stated claims true | true stated claims, estimated | verdict |
|---|---|---|---|---|---|
| base | 62/100 | | 45/57 (79%) | 452 | |
| facts | 63/100 | +1 [-7, 9] | 47/60 (78%) | 462 | fails |
| facts, thinking first | **75/100** | **+13 [4, 25]** | 53/61 (87%) | 553 | passes |

- **Facts alone did nothing measurable.** On the parts of long functions, which they were built for, 23/37 were true
  against 24/36.
- **Facts with thinking first passed, so that pair is now the default** with a local model. `--no-reason-first`
  and `--values off` bring the old behaviour back. Thinking first without the facts was not an arm, so this does
  not show whether the facts add anything to it.
- By tool, base to passing arm: tree 14 to 17, unifdef 9 to 16, dtach 13 to 15, ncompress 14 to 14, detox 12 to 13,
  of 20 each. Unifdef gives more than half of the gain.
- The gain holds however the borderline verdicts fall (14 in the base, 13 in the passing arm): +13 to +14, interval
  above 0.
- "Sure" claims were true 31/32 in the base, 27/29 with facts and 35/38 in the passing arm: no sign of a change.
- It takes longer: 239 minutes against 188 over the four tools with both times (+27%). All three tree runs hit the
  90-minute limit, and the passing arm had finished 425 of tree's 480 tasks there against 479.

**How far to trust it.** The planned interval resamples the five tools only. Resampling the claims within them
too gives +13 [-3, 30], which includes no gain at all. One grader, who also built the change; the arm was hidden but wording
can hint at it. In its favour, an earlier run on another program with the 4B went the same way (83/118 to 76/87,
[CALIBRATION.md](CALIBRATION.md)); it was dropped then because the judge of the time lost the gain. Iteration
10's first gain shrank on fresh programs, and this one did too: see the repeat below. These claims are now read and can't test a
later change. The time limit also gave the arms different functions to be graded on: see the correction after the repeat.

### The repeat on ten more tools (2026-12-25): the gain holds, and is smaller

Same method, plan written before the run and verdicts saved before the key was opened. Ten more Ubuntu tools nobody
had read claims about (symlinks, buffer, tofrodos, pmccabe, ascii2uni, fatsort, ed, diffstat, pipemeter, rinetd), 12
claims a tool and arm, 360 in all, main e6eac12. This time thinking first also ran without the facts. The rule: the
default is confirmed if its interval against the old behaviour (tools resampled, paired) is above 0, and goes back
off if the difference is 0 or less; the facts go off if thinking first alone does as well.

| arm | true as written | against old | stated claims true | sure claims true | true stated claims, estimated |
|---|---|---|---|---|---|
| old | 72/120 (60%) | | 56/70 (80%) | 31/32 | 779 |
| thinking first | 80/120 (67%) | +7 [-2, 17] | 56/73 (77%) | 30/37 | 808 |
| thinking first and facts (default) | **82/120 (68%)** | **+8 [2, 16]** | 58/71 (82%) | 31/33 | 850 |

- **Confirmed by the rule, so the default stays.** With the claims resampled too the interval is [-6, 23].
- **It leans on the borderline verdicts**, unlike the first test. 18 of the old arm's false claims were borderline
  against 10 of the default's. Counting every borderline claim as true leaves +2 [-11, 13]; counting all as false
  gives +9 [2, 18].
- **The facts are not shown to add anything.** The default is 2 claims in 120 ahead of thinking first alone, [-12, 13].
  They stay on because the rule only turned them off if thinking first alone did as well or better. All three
  claims that hand an argument to a function that takes none are the default's; naming an argument only when the
  called function reads that register might stop them (not tried).
- **Stated claims barely moved**: +2 points [-9, 14]. Most of the gain is in claims maid already marks unsure (16/50 to
  24/49), so a reader who skips those will hardly notice it.
- 453 minutes against 357 (+27%), with fatsort and ed stopped by the 90-minute limit in the default arm.
- **Both tests pooled, 15 tools:** 134/220 (61%) to 157/220 (71%), +10 [4, 17], or [-0.4, 21] with claims resampled;
  with every borderline claim counted true, +7 [-2, 14]. Stated 101/127 (80%) to 111/132 (84%), +5 [-3, 13]. Sure
  62/64 to 66/71. Quote these, not iteration 12's +13.

The same grader as before, who built the change. These claims are now read and can't test a later change.

### Correction: the same tasks in every arm, and borderline claims (2026-12-25)

The fourth outside review found two faults in how both tests were drawn. No claim was graded again.

- **The slower arm was graded on other code.** Claims came from each arm's own finished tasks, and the arm that
  thinks first is 27% slower, so where it met the 90-minute limit it had fewer functions far from `main`.
- **The borderline rule was not fixed beforehand.** Whether a close call counts as true was left to the grader.

| both tests, 15 tools | old | default | difference, tools resampled | claims resampled too |
|---|---|---|---|---|
| as published | 134/220 (61%) | 157/220 (71%) | +10 [4, 17] | [-0.4, 21] |
| tasks with a claim in every arm | 128/207 (62%) | 135/192 (70%) | **+8 [2, 15]** | [-3, 20] |
| the same, borderline counts as false | 117/207 (57%) | 126/192 (66%) | **+9 [2, 16]** | [-3, 21] |
| the same, borderline counts as true | 152/207 (73%) | 152/192 (79%) | +6 [-4, 14] | [-7, 17] |

- On the same tasks the first test gives +11 [1, 22] and the repeat +6 [-1, 14]. **So the repeat alone no longer passes its own rule**
  (interval above 0); the two together do. The default stays: every estimate is above 0, though none is firm once the
  claims are resampled too.
- "Tasks with a claim in every arm" stands in for "tasks finished in every arm": the files list claims, and a finished
  task that gave none is not in them.
- Counted strictly, **148 of the default's 220 claims are true (67%)**. That, not 71%, is what the target below is measured from.

The claims with their arms, marks, verdicts and reasons, and the two plans, are in [paper/data](paper/data):
`think-first-graded.jsonl` (the first test), `think-repeat-graded.jsonl`, `think-first-plan.md`, `think-repeat-plan.md`.

## Pseudo-C for the writer and for the judge, on ten unread tools (2026-12-25): neither passes

**The writer.** `--decompiled FILE` shows the model Ghidra's pseudo-C beside the disassembly, since PR 59 also
for each part of a long function. C states conditions, return values and loops outright, which is where the 9B
goes wrong, so the plan ([pseudo-c-plan.md](paper/data/pseudo-c-plan.md), written before the run) expected a gain
and asked for 8 points with the tools interval above 0. Ten open-source tools that no earlier test had used
(bchunk, chrpath, daemonize, mktorrent, mpack, netcat, pngcheck, pv, sipcalc, zopfli), the same 9B and seed in
both arms, 12 model claims a tool and arm drawn at random whatever their mark, 240 in all. Graded against source
and disassembly with the arm and the marks hidden; the verdicts were saved before the key was opened; a borderline
claim counts as false.

| arm | true as written | borderline counted true | stated claims true | sure claims true | true stated claims, estimated |
|---|---|---|---|---|---|
| no pseudo-C (the default of e6eac12) | **97/120 (80.8%)** | 106/120 (88%) | 72/77 (94%) | 47/51 | 902 |
| with pseudo-C | 87/120 (72.5%) | 99/120 (83%) | 50/56 (89%) | 28/30 | 750 |

- **Pseudo-C made the claims worse: -8.3 points, 95% interval [-19.2, -0.8] with tools resampled** ([-26.7, +9.2] with the
  claims resampled too). The plan's fail line was a difference of 0 or less. The second bar fails as well: an estimated
  152 fewer true stated claims [-287, -32]. It stays an opt-in switch for reading the C beside a report, and USAGE.md
  now says it does not raise accuracy.
- **Half of the gap is one tool.** mpack fell from 11/12 to 5/12; without it the difference is about -4 points. No
  tool gained more than one claim.
- **Parts of long functions lost most**: 37/51 (73%) without, 29/46 (63%) with. Whole functions 47/52 against 47/55;
  claims about where input goes 9/12 against 7/13.
- **The model grew less sure, not more right.** With pseudo-C 48% of the claims in the reports are marked unsure
  (750 of 1,555) against 41% (672 of 1,644), and fewer are stated at all.
- 461 minutes against 456. pv and zopfli met the 90-minute limit in both arms.
- **The arm without pseudo-C is the newest graded sample of the default**: 80.8%, tools interval 77 to 86%, against
  67% on the fifteen earlier tools. Nothing in maid changed between them, so the difference is the tools and the
  grader (below), not progress.

**The judge.** The judge is the same 9B and its score decides the marks. `codejudge.USE_C` (branch feat/judge-c, not
merged) puts the pseudo-C first in what the judge reads ([judge-c-plan.md](paper/data/judge-c-plan.md)). Step 1 replayed
it on 460 claims graded earlier: AUROC 0.785 to 0.819 (+0.034 [0.002, 0.068]), which passed. Step 2, the test that
counts, is the same replay on the 240 claims above, scored after their verdicts were saved
([judge-c-step2-scores.jsonl](paper/data/judge-c-step2-scores.jsonl)):

| claims | AUROC without C | with C | difference, tools resampled | stated true without | with |
|---|---|---|---|---|---|
| arm without pseudo-C, 120 (the planned test) | 0.832 | 0.870 | +0.038 [-0.017, +0.114] | 72/77 (93.5%) | 76/82 (92.7%) |
| arm with pseudo-C, 120 | 0.764 | 0.858 | +0.094 [0.047, 0.142] | 51/57 | 66/75 |
| all 240 | 0.804 | 0.866 | +0.062 [0.024, 0.104] | 123/134 (91.8%) | 142/157 (90.4%) |

- **Not a pass.** The rule asked for stated claims to be true more often, or as often with more of them. On the
  planned test the share is 0.8 points lower [-6.9, +3.7] and four more true claims are stated [-3, +12], with one
  more false one. The switch stays off and unmerged.
- **C does help the judge rank claims**: all three samples point the same way, and over the 240 the interval is
  above 0. That would pay only if claims below a cut were left out of the report, which maid does not do.

**A facts section, by a rule fixed before the run.** The owner approved reports that keep facts and guesses apart.
The rule was written down before any of these claims had a verdict ([facts-rule-plan.md](paper/data/facts-rule-plan.md)):
a model claim is a fact when it has at most 25 words and the judge scores it 0.86 or more (0.82 when the judge
reads pseudo-C); every other model claim is a guess, still shown and cited. It passes if at least 90% of the facts
are true.

| arm | facts true | 95%, tools resampled | share of the arm's true claims among the facts | guesses true |
|---|---|---|---|---|
| no pseudo-C, judge on disassembly (today's maid) | **45/47 (96%)** | 90 to 100% | 45 of 97 (46%) | 52/73 (71%) |
| with pseudo-C, judge reading C | 47/49 (96%) | 88 to 100% | 47 of 87 (54%) | 40/71 (56%) |

- **Both arms pass, on a minority of what maid says**: the facts hold about half of the true claims. The plan asks for
  a second set of tools (the plain-claims sheet) before this is called settled.
- This does not move the target, which counts every claim whatever its mark: 80.8% on this sheet.

**The report keeps facts and guesses apart.** The report now has the two sections, by that rule
(`unsure.is_fact`, the first row of the table). Under each task it lists the facts first: what a rule wrote, what
code proved or the analyst confirmed, and the model's claims that meet the rule. The model's other claims follow
under "Guesses", each with the reason: its score, its length, or that the judge disputes it. Only a run judged by
the model the cut was measured on is split, and nothing is removed.

`--guesses hide` leaves the guesses out of `report.md`. What that trade costs, on the 340 claims graded so far
under the default settings (the 220 the rule was chosen on and the 120 above, so not a fresh test):

| shown | true | share of the 245 true claims |
|---|---|---|
| every claim (the default) | 245/340 (72.1%) | all |
| not marked unsure | 182/209 (87.1%) | 74% |
| score 0.80 or more | 142/154 (92.2%) | 58% |
| facts by the rule | 108/115 (93.9%) | 44% |

- **Leaving guesses out does not meet the target.** The target forbids reaching 90% by saying less: every cut that
  reaches it drops more than a fifth of what maid says that is true. So the default shows everything, the accuracy
  log counts every claim, and hiding is a reader's choice for a short report that is more often right.
- `maid accuracy score` now counts the facts of each arm in a column of their own, so the next sheets test the rule
  without a script of their own.

**How this grading compares with the earlier one.** The 240 claims were graded in another session than the 220 before
them, by the same model family. As a check that session graded 40 of the earlier default-arm claims again, four a
tool, without seeing the first verdicts ([grader-check-20261225.jsonl](paper/data/grader-check-20261225.jsonl)).
38 of 40 verdicts agree. Both differences are claims the first grading called borderline and the second called
true (a call "with the input string" to a function that takes no arguments; "iterates through a list" for a
straight run of prints), so the second counts 31 true where the first counts 29. On this small sample the newer
grading is about 5 points more lenient, which would put the 80.8% nearer 76% by the earlier standard. The
comparison between the two arms is not affected: one session graded both, blind.

The claims with their arms, marks, verdicts and reasons are in [pseudo-c-graded.jsonl](paper/data/pseudo-c-graded.jsonl).
These tools are now read and cannot test a later change.

## Names for Windows calls, and four checks from how LLM-written malware goes wrong (2026-12-25)

smelly_vx listed what gives LLM-written Windows malware away: text converted between UTF-8 and UTF-16 for no
reason, one function imported and the next looked up by name, system calls written for ntdll.dll and not for win32u.dll, the
PEB read only for its module list, and plain-text notes left in the program. maid does not try to say who wrote a
program. Each habit is a place where a small model misreads code, so each was checked on a test program with all of
them (`tests/fixtures/win_calls.c`).

The largest fault it showed was maid's own: in the block view every Windows import call read as a call through an
unknown pointer. Import calls named there, first 250 functions of six Windows programs, before and after: **0 and
852**. Calls through a register or memory named in the disassembly of seven programs: 594 and 666 of 907; with
argument notes: 0 and 309.

- **Are the names right?** Two stripped Linux programs (ripgrep, uv) were run under a debugger: all 166 register calls
  that ran and that maid had named went to the function it named.
- **Graded claims:** the five banks replay to the same verdicts, no true claim lost and no false one caught. They are all
  Linux programs, so they cannot show what this does for Windows.
- **Rules-only runs** of eight programs (six Windows): no claim newly refused, 33 true ones recovered.
- **VX-API bench:** unchanged, no false debugger check.
- **Not measured:** whether the 9B writes truer claims about Windows programs with these names in front of it. That needs a
  blind-graded run on Windows programs; so far only two small ones, in the diverse set, have been graded. Nothing here
  moves the target's number.

## More computed facts for the writer (`--facts more`, 2026-12-25)

A read of 226 graded-false claims from two real-tool runs (the repeat run and the writer A/B run, one reader,
claims that had already been read) sorted them by what went wrong: a misread condition about a fifth, a guessed
role about a fifth, the wrong operand or the wrong idea of what an address holds about 18 in 100, a misread
library call or constant about 10, arithmetic or width about 9, loops about 8. The first two have their own
work. `--facts more` is for the rest: it prints, next to the code the writer reads, things maid can compute and
the model was guessing (`morefacts.py`):

- what a C-library constant means where it is used: an errno value compared after `__errno_location`, a signal
  number, a file descriptor, `open` flags, `fcntl` and `lseek` commands, a file-type mask, a `ctype` class bit,
  a character compared against;
- a note for about 75 more glibc imports that had none, and "address of X taken, not called here" where a
  function is passed as a handler;
- which argument registers a function of the program reads before it writes them, that a function never
  returns (no path in it reaches a return), and that a jump out of a function is a tail call;
- on a call line, `{args: ...}` names only the registers the callee reads. The blind repeat run had three
  false claims that passed "the first argument (rdi)" to a function that takes none: a compiler that knows the
  callee leaves rdi alone loads it early, for the call after. (Since the next section this is a correction, on for
  every run, and not part of this option.)
- whether the function's own code has a loop at all (a jump that leads back to itself, a `rep` instruction or
  a call to itself), and where. On the ten tools of the repeat run fewer than half of the backward jumps are
  loops (1037 of 2195): the rest return from a block laid out after the code it belongs to;
- what a fixed address in `.data` or `.bss` holds: its width, whether it is ever used as a pointer, the
  constants stored to it, whether it is only read.

It is off by default and it has NOT been measured on claims yet. What was checked:

- argument counts against debug information. The repository's own test programs at three optimisation
  levels: of 520 functions, 404 equal, 15 lower (a parameter the code never reads), 101 not stated, none higher.
  The twenty real tools of three earlier graded runs: of 985 functions, 541 equal, 39 lower (unread
  parameters, and parameters past the sixth, which go on the stack), 403 not stated, 2 higher (a register
  pushed and popped around a call, and one read the source guards with a flag). A lower count is what the
  call line wants: it is the number of registers the callee reads;
- a claim check that refuted "loops over ..." when the function has no backward jump was tried on 733 graded
  claims and dropped: it struck two true claims and one false one. The loop line stays as a note only;
- the notes make the text a task reads 17 to 31 percent longer on four real tools.

The test is planned in `accuracy-research4/more-facts/PLAN.md` (project files): ten tools nobody has read
claims from, default against `--facts more`, graded blind.

## Knowledge-base matches: the same code, or only similar (2026-12-25)

A knowledge-base match used to back an identity claim whenever two views of the code were 0.75 alike. An outside
review doubted that: a similar function need not do the same. Eight C libraries (zlib, bzip2, xz, zstd, expat,
jansson, Lua, mbedTLS) were built from two versions with five compiler settings, 80 files. One build (the newer version, `gcc
-O2`) filled the knowledge base and all functions of the other 72 were looked up in it, with their names removed.

**Before: 244 of 3,491 matches (7.0%) gave the wrong name.** Nearly all were twins from the same library: `encrypt`
for `decrypt`, `set2key` for `set3key`, `str_lower` for `str_upper`. No match crossed into another library.

A match now needs a digest that covers every instruction, constant, string and table, and everything the function calls or
points to (samecode.py), and the symbols of the known build must confirm that each table was compared to its end. Rerun with
`bench/kbmatch/match.py --strip`:

| the match says | the right function is in the knowledge base | it is not |
|---|---|---|
| same code, one name (backs an identity) | **1,160 of 1,160 right** | 54 matches, all identical code under another name (`crc32_combine64` for `crc32_combine`) |
| same code, several names (the claim gives them all) | 81 of 81 hold the right one | |
| similar code, one name (a hypothesis) | 1,929 of 1,956 right | 182 |
| similar code, several names (a hypothesis) | 273 of 277 hold the right one | 97 |
| nothing | 14,694 | 17,835 |

- 1,160 right of 1,160 puts the lower end of the 95% interval at 99.7%. These are functions of eight libraries, not random ones.
- "The same code" is a true sentence for the 54 as well: the two names stand for the same instructions and data. The claim says the
  code is the same as X, and does not say that the author called it X.
- The price is recall for identities: almost two in three of the right matches are now a hypothesis, mostly because one callee
  changed between versions. Another compiler or optimisation level rarely gives the same code. 352 more would be right
  too, but use a table or a switch whose end nothing in the known build proves.
- The measurement found a mistake in the digest itself: expat's `findEncoding` and `findEncodingNS` differ in one byte
  of a table that is reached over two pointers. All data a function leads to now counts, up to 64 KB; past that there is no digest.
- An independent review of the change then built twins that the eight libraries do not have: tables that differ after
  their first entry, structure fields at another offset, rows of names that start alike, loops over arrays of different
  length, switches whose size is a guess. Several got the same digest. They are now tests (`tests/test_samecode.py`), and with three compilers at six
  settings none of them is called surely the same.
- Not covered: C++ and Rust libraries, Windows files, 32-bit code. Three in four functions of a statically linked C library have no
  digest, since some code they call can't be followed, and object files have none; matches there are only similar. So are
  matches of functions with tables when the known build has no symbols with sizes for them (most installed libraries, Windows and
  macOS files).
- Without a knowledge base nothing changes: 2,477 recorded claims of 42 runs replayed through the old and the new rules give the
  same result for each one (306 true and 42 false of the graded ones kept).

Claims are not graded on what the knowledge base told maid. `bench`, `eval` and `compare-agents` run without it
unless one is named, they grade no run whose knowledge base held the program or another build of it, and `accuracy sheet` leaves out functions with an
earlier finding or a verdict. The runs in this file are older than that rule; none of the 42 replayed ones holds a
`kb.match` record, so their grades did not come from one.

## Wrong facts in what the writer reads (2026-12-25)

The fifth outside review found that maid's own computed notes were sometimes false, so a model that copied them
faithfully wrote a false claim. `bench/checks/viewcheck.py` now reads those lines back and judges them by the decoder. It
evaluates each condition on pairs of numbers beside the flags the compare would set, asks whether what a line names still
holds when the jump or the call is reached, and whether a return line names every way out of the function. Seventeen kinds of planted
mistake (an opposite condition, a number off by one, a wrong register, a way out left out...) are each found, with two limits: a
number that reaches a call through a jump or a saved register is not checked, nor a register that the function called reads only
after a call of its own. A returned value that takes more than a load to compute is not checked either;
`tests/test_symex_diff.py` covers those on another emulator. On 23 real tools used in earlier runs, 1,178 functions,
before and after, by the same script:

| | before | after |
|---|---|---|
| functions shown at least one wrong fact | 301 (26%) | 0 found |
| argument notes wrong | 624 of 15,370 | 0 of 14,750 |
| block conditions wrong | 69 of 10,395 | 0 of 10,395 |
| conditions with no comparison named | 120 | 85 |
| return lines wrong | 44 of 579 | 0 of 695 |
| arguments of another function's calls listed as this one's (`values.view`) | 228 of 10,864 | 0 of 10,499 |
| registers listed that the function called does not take: notes | 124 of 2,639 | 17 of 2,488 |
| the same, `values.view` | 210 of 1,962 | 32 of 1,825 |

The last two rows compare with the debug information the tools were built with. The repository's own test programs (gcc and clang,
five levels, 220 builds) show none after the change either. Nor was one found among the notes of `--facts more`: 121 "never returns"
and 1,387 "reads only".

"0 found" is what this script can see. It would pass a store through one pointer over what was read through another, memory
that a call changed and maid held to be the same, and a jump into the middle of a stretch whose table maid did not find. The other notes
of `--facts more` are not checked at all. Catch blocks are known from the tables ELF files carry; in a Windows program they are
not read, so a line there may leave out what a handler returns. What was wrong:

- **Conditions.** `cmp` was taken as the setter over an `add` or `and` that came after it, and a register
  changed between the compare and the jump was named as if it still held the value compared. Now: "eax == 5 (eax as it was at 0x…)".
  A floating-point `jne` is not taken for a NaN, and the text says so.
- **Argument notes.** They read the lines above the call, also across a place other code jumps to, where the register
  may hold something else: 415 of the 624. A copied source that changed before the call is now marked with
  the address it was copied at.
- **Return lines.** A path that ends in a jump to another function was left out, so "returns 0" read as the whole
  story. It now also reads "what sub_… returns".
- **Registers.** A call line lists a register only if the function called may read it, by liveness over the call graph
  (`argregs.py`). It replaces the count under `--facts more`, which could state only the first N registers and was off by default.
- **String instructions in the symbolic executor.** Not in the review, found while checking it: after `rep stos` the
  executor kept the old contents of the buffer it had filled and the old rdi and rcx, so a function that cleared a
  field and read it back "returned" the value from before.
- **Memory after a call.** Found by the review of this change: the executor kept what a local variable held across a call that
  was given its address, so `int x = 0; sscanf(s, "%d", &x); return x;` "returned 0", and a true claim that it returns
  the number read was refuted. Once a function has given away an address in its own frame, a call or a store through a pointer now
  makes the whole frame unknown, and memory outside it always, and the line says "[a] as it was when read". Calls to a short list of
  library functions that only read keep it (`strlen`, `puts`); `errno` is then unknown all the same.
- **C++ catch blocks.** Found by the same review: no jump leads to one, so a function that ends in its handler was held never
  to return, and what followed a call of it was left out. A function with a catch block now gets no return line, because
  the ways through the handler are not followed.
- **"Not from its arguments".** Said of 131 values read from the function's own stack frame, where it may have put an argument (a
  seventh argument arrives there). Now it is said only of memory elsewhere that nothing has changed since.
- **Switches whose first case is not 0.** Each case was tied to the wrong number (six was read as three) where the index is 64 bits
  wide. No line showed it; claims about such a case could not be settled, and now can.

Which registers a function reads, against debug information: of 985 functions of the twenty real tools, 611 equal,
36 lower (parameters the code never reads, or on the stack), 336 not stated, 2 higher (both really read the register).
The count it replaces: 541, 39, 403 and 2.

What this does NOT show is a gain in claims. Of the 255 false claims among 820 graded ones from three earlier runs on these tools, about eight
repeat one of these facts (one reader), so expect a point at most. The symbolic check, which settles only four of the 820, gives the same verdicts as before. These are corrections of false statements, so they are on without a
graded test, and the next graded run has them in every arm. Every prompt for a changed function differs from
before, so an old `--record-dir` recording no longer replays through it, and the evidence ids of those notes are new. The five graded banks
replay to the same verdicts. Making the views of a large C program takes no longer (`git`, 600 functions, run side by side: 177 s before, 118 s now).

### The same for 32-bit code (2026-12-25)

A call in 32-bit x86 code had no argument note at all. It has one now (`stackargs.py`): "{args by 4-byte stack word: 1st = 5,
2nd = esi}", with the registers the function reads if a compiler passed some there. Where maid cannot tell how many words the
function takes, the note says only "{4-byte words on the stack at the call, any stack arguments first: ...}". Checked on 50 32-bit
builds of bzip2, Lua, lz4, brotli and tinyxml2 (gcc, clang and MinGW, several levels), none of them a bench program:

| | checked | wrong |
|---|---|---|
| words and registers, by a second reading of the code (`bench/checks/stackcheck.py`, run by viewcheck) | 278,103 | 0 |
| words listed that the function called does not take, by its debug information | 119,909 | 0 |
| values against the registers and memory of 44 real runs under gdb, at 18,226 calls | 65,596 | 0 |

A further 24,924 values in those runs could not be read back at the call, because what they were copied from had changed or was not
kept. For the number of words a function takes, against debug information at -O2: gcc 785 equal, 351 fewer (parameters never read, or passed in
registers), 74 not stated, 0 more; clang 822, 280, 42 and 0. In MinGW builds the number is mostly not known, so those notes use
the second wording.

No model has been graded with these notes. 64-bit code reads as before.

## Computed contracts and option lines, against runs of the code (2026-12-25)

`bench/runcheck.py` runs every function 24 times on made-up arguments and memory in maid's own interpreter, answers each call
with a made-up result, and compares each contract and option line it reaches with what happened. A line counts as wrong only where
the run settles it. `bench/contractcheck.py --stripped` compares contracts computed from a stripped file with its debug
information. Both on gcc and clang builds at -O1, -O2 and -Os; "before" is commit 42a2b4a:

| | 90 builds of 15 real tools, before | after | 72 or 84 held-out builds, before | after |
|---|---|---|---|---|
| calls and writes a run reached | 24,537 of 51,890 | 24,537 of 51,887 | 5,092 of 11,092 | 5,078 of 11,101 |
| results wrong | 27 | 0 | 26 | 0 |
| option lines wrong | 185 | 0 | no option lines | no option lines |
| addresses, stored values, call arguments, conditions wrong | 0 | 0 | 0 | 0 |
| argument counts that agree with debug information | 3,291 of 3,365 | 3,346 of 3,352 | 304 of 304 | 304 of 304 |
| "returns a value" that agrees | 2,013 of 2,037 | 2,155 of 2,155 | 301 of 301 | 330 of 330 |

The mistakes were found on the 15 tools and corrected there; the held-out builds were only measured. The six argument
counts left are a byte written into a register whose upper part nobody set, copied whole. What no run reaches, about half of
the lines, has only the other checks behind it, and a made-up argument seldom passes a test for one exact text.

### How many of a program's options are described

`bench/optioncheck.py` asks for something the description cannot set for itself: of the options that the file's own help and
usage texts name, how many does `maid spec` list, and for how many does it say what they do in the code. An outside review asked for
such a denominator. "Before" is commit 42a2b4a, "PR 84" is commit 518a044:

| builds, gcc and clang | options in the texts | listed: before | PR 84 | now | explained: before | PR 84 | now |
|---|---|---|---|---|---|---|---|
| 90 of the 15 tools maid was developed on | 1,524 | 98.0% | 98.0% | 98.8% | 84.8% | 84.8% | 94.9% |
| 36 of six other tools (dos2unix ent fdupes genromfs mpage pcal) | 882 | 71.4% | 75.6% | 94.8% | 52.7% | 57.4% | 92.0% |
| 84 held-out builds | 46 | 0% | 0% | 15.2% | 0% | 0% | 4.3% |

**For a program maid has not seen, expect about 60%, not 92%.** The first version of this change explained 60.0% of the six tools'
options at first sight. Only then were the causes looked up in two of them (fdupes keeps its flags in a register, mpage reads each
letter through a pointer it puts aside), so those six are development tools from here on. What is known to be left: `-d` of
genromfs, most of ent, 4 to 15 of mpage's 45, options written in a style of their own (pcal), programs that read their options through `argp` or a table of
their own (GNU tar and curl: no option listed), and `-Os` builds more often than others.

The score reads the help text with a pattern, so it has mistakes of its own: it takes `-p` out of "[-opath]" (unifdef), and it counts
diffstat's `-O`, which that program's help names and its code does not accept. An option counts as explained when a line says what
its branch does or what it changes later; whether the line is right is what `runcheck.py` tests. It found none wrong in the 210 builds.

`bench/optionfuzz.py` tests the same lines on programs nobody chose. It writes random C programs whose options set, count, flip and
copy a few variables, compiles them with gcc and clang from `-O0` to `-Os`, runs each with no option and with every single one, and
compares what is printed with what the lines say. On 1,000 programs that neither version had met (seeds 30000 to 30499, two builds each):

| | PR 84 | now |
|---|---|---|
| programs with a wrong line | 21 | 0 |
| programs with a line that leaves a condition out | 20 | 0 |
| texts an option brings or stops that a line about it names | 1,106 of 6,208 (17.8%) | 4,724 of 6,208 (76.1%) |

The first version of this change had a wrong line in 31 of 300. The causes were found and corrected batch by batch, and each batch was new when it
was run: 3 wrong of 4,800, 4 of 5,000, 1 of 4,000, then none of 8,000, none of the 1,000 above and none of 3,000 built with clang 21 (the others:
gcc 13 and clang 18; 69.8% of the effects told there). So expect about none, not never: with none in
12,000 the true rate is most likely below 1 in 4,000 such programs. These programs are small, read their options through getopt, get one option at a time and
print short texts; a real tool can still do something they do not. A line may leave a condition out
(the report says "there may be others"), and that is counted apart: 4 of the 8,000 and 1 of the 3,000.

### Every line against an emulator, and what a loop leaves (2026-12-25)

An outside review (round 4) brought `bench/emucheck.py`. It runs each function in Unicorn on made-up arguments and memory, answers each call with
a made-up result, and holds every line it reaches against what happened: results, also those a loop made, written addresses and values, call
arguments, conditions, option lines and what each named value is. Results are compared over their whole width, all eight bytes of a pointer.
`runcheck.py` does this with maid's own interpreter and gives up on most results of
loops. `tests/test_emucheck.py` runs it on 21 small programs at -O1, -O2 and -Os with gcc and clang, and then puts nine known mistakes back, one
at a time: each makes it fail.

| emulator check, gcc and clang at -O1, -O2 and -Os | functions run | results decided | wrong lines |
|---|---|---|---|
| main before this change (9da8657), 90 builds of the 15 tools | 4,782 | 25,010 | 0 |
| after, the same 90 builds | 4,782 | 25,011 | 0 |
| after, 45 builds of ten tools the review tuned on | 2,461 | 10,979 | 0 |
| after, 72 held-out builds | 983 | 8,984 | 0 |
| after, 8 builds of xxhsum (tuned on) | 890 | 2,877 | 0 |

Nine lines were first called wrong, on main and in drafts of this change, where the check itself was: it took what `free()` leaves in a register
for a result, and a test that two branches make for one. Six mistakes on main were real. None showed on the 90 builds; small test programs found them, the fifth only with gcc 15:

- a function that writes one byte below the address it is given (`p[-1] = 0`) was said to write into its own frame;
- "exit status 0" was listed for `exit(sum)` where the sum began as 0 and every time round the loop adds to it;
- where another function put a new text into a pointer that had held a word of the command line, its letters were listed as options;
- code after `error(1, ...)`, which ends the program, was read as if it ran after the message;
- a local whose address was stored straight from the stack pointer (gcc 15 -Os) was taken to be unchanged by the function that got it;
- a function without a result "returned 0" when its caller next ran `sbb eax, eax`, which does not read what eax held.

A draft of the new wording was wrong too: "the first for which A and B" left out a third condition in three builds of pmccabe. The check found it.

A result that a loop made now says what it is, where the code proves it: a count, a sum, or the first value that passes a test. More values have
words at all. Lines with "a value this view cannot put in words", main and now, two builds of each tool (gcc -O2, clang -O1) and the benchmark's own builds of the real tools:

| | lines | before | after |
|---|---|---|---|
| 15 tools maid was developed on, 30 builds | 44,648 | 538 | 230 |
| the benchmark's five real tools | 41,890 | 587 | 339 |
| the same without xxhsum | 39,502 | 538 | 299 |

**Options.** The eleven tools the review counted on (tree unifdef ncompress symlinks entr figlet jhead, the ls, sort and base64 of Ubuntu 24.04, xxhsum) and
the five real tools, by `optioncheck.py`:

| | options in the texts | listed: before | after | explained: before | after |
|---|---|---|---|---|---|
| eleven tools of the review | 304 | 284 | 301 | 247 | 284 |
| the same without xxhsum | 283 | 275 | 280 | 238 | 265 |
| the benchmark's five real tools | 136 | 34 | 48 | 25 | 35 |
| the same without xxhsum | 115 | 25 | 27 | 16 | 16 |

**Read the last row.** On four tools that nobody tuned on, this round explained no more options than the one before. All of the gain on the real
tools is xxhsum. 88 of the 115 are astyle's, which reads its options in a style of its own (C++); not one is listed. The other three tools: 16 of 27. The eleven
tools are development tools for option lines from here on. The description now ends its options with those the program's help
names and no line explains, so a reader sees the gap.

## Plain claims (`--claims plain`, 2026-12-28): truer, and a hair short of its bar

`--claims plain` asks the writer for one checked fact a claim, in at most 20 words, with no purposes and no guess
words. Among 651 claims graded earlier, those under 12 words were true 87% of the time and those over 25 about half,
and the system prompt itself asked for a "likely purpose". The plan
([plain-claims-plan.md](paper/data/plain-claims-plan.md), written on 24 Dec before the run) asked for 8 points with
the tools interval above 0, and for reports that keep at least four fifths of their true claims. The ten tools of the
pseudo-C test, the same 9B and seed; both arms have pseudo-C in the prompt, because the plan was fixed before
pseudo-C failed its own test. 12 model claims a tool and arm, drawn at random whatever their mark, none of them on
the earlier sheet; 240 in all, graded against source and disassembly with the arm and the marks hidden, verdicts
saved before the key was opened, a borderline claim counted false
([plain-claims-graded.jsonl](paper/data/plain-claims-graded.jsonl)).

| arm (both with pseudo-C) | true as written | borderline counted true | stated claims true | sure claims true | true claims in the reports, estimated |
|---|---|---|---|---|---|
| the usual prompt | 90/120 (75.0%) | 104/120 (87%) | 60/66 (91%) | 30/31 | 1,179 |
| plain claims | **101/120 (84.2%)** | 110/120 (92%) | 66/75 (88%) | 40/45 | 1,450 |

- **+9.2 points, 95% interval [0.0, +17.5] with tools resampled** ([-7.5, +25.0] with the claims resampled too). The
  difference clears the 8-point bar; the interval touches 0 and the plan asked for it above 0. By the plan that is
  neither a pass nor a fail, so `--claims plain` stays an experimental switch until it is confirmed on unread tools.
- **Not bought by saying less.** The second bar passes: plain reports hold 1.23 times the estimated true claims
  [1.06, 1.39]. They have more claims (1,725 against 1,555) and shorter ones (12 words against 15, median).
- **Parts of long functions gained most**: 43/54 (80%) against 29/46 (63%). Whole functions 47/50 against 48/55.
- **Conditions are still the weak kind, less so**: claims with a condition word (if, when, unless, otherwise) 17/23
  (74%) against 11/25 (44%); the rest 84/97 against 79/95. Eight tools gained or held; mktorrent (10 to 8) and zopfli
  (11 to 10) lost.
- **The marks got less sharp.** With plain claims the ones marked unsure are true 35/45 (78%) against 30/54 (56%),
  and the sure ones 40/45 (89%) against 30/31. The judge's score was tuned on the usual wording.
- **The facts rule on its second set, by the rule as it ships** (not unsure, at most 25 words, the judge's score 0.86
  or more, the judge reading disassembly): 25/26 (96%) [90, 100] with the usual prompt, which passes, and 36/41
  (88%) [70, 98] with plain claims, which does not; 61/67 (91%) together, holding a third of the true claims. Four
  of the five false plain "facts" are borderline. For plain claims the share true does not rise with the score
  until the very top: 45/50 at 0.80, 36/41 at 0.86, 17/19 at 0.94, and only at 0.96 are all 12 true, on six of
  the ten tools and an eighth of the arm's true claims. So if plain wording becomes the default the rule has to be
  set again for it and tested on a fresh sheet. The replay with the judge
  reading C, which the facts plan named for this sheet, was not run: that judge did not pass and is not merged.
- 459 minutes against 461. pv and zopfli met the 90-minute limit in both arms.
- **Against the target**: 84.2% on its own, tools interval 76 to 92%. The usual-prompt arm is the pseudo-C arm of the
  earlier test, drawn again: 87/120 then, 90/120 now.

Limits. Both arms read pseudo-C, which is off by default, so plain wording has not been measured as it would ship;
on these tools the default without pseudo-C scored 97/120 on another sample. The tools had been read once by the
grader, though none of these claims had. One grader, who built the change; plain claims are shorter, so the arm can
be guessed. Four more rows on the sheet came from a first try of one tool that the test machine had set aside; a
note written before grading left them out.

Next: `plain` runs beside the default and `--claims picked` on ten unread tools, without pseudo-C, with this test's
pass rule fixed before the run.

## The target (set 2026-12-24): nine in ten claims true on tools maid has never seen

The project's owner set the goal: accuracy of at least 90%. This is what that means here, fixed before the
next measurement so that no later result can pick its own definition.

- **What is counted.** Every claim the model writes that ends up in the report, whatever its mark ("sure",
  unmarked or "unsure"), drawn at random. Rule-made claims are left out, as in iterations 11 and 12. A claim is
  true only if all of it is true as written.
  With `--claims picked` a claim the model picked and code wrote counts too (the owner's decision, 2026-12-25,
  made before any such run): the report is what a reader gets. Every result then gives the share true of the
  claims the model wrote itself beside it, because picking more computed facts raises the first number
  without the model reading code any better.
- **On what.** Real open-source tools, stripped, that no earlier measurement or change has used ("unread"),
  with the default 9B and default settings. A tool's claims can be used once. No time limit, or claims only from
  tasks that every arm finished.
- **Graded how.** Against source and disassembly, with the arm and the marks hidden (`maid accuracy sheet --blind`),
  verdicts saved before the key is opened, the plan committed before the run. **A borderline claim counts as false.** A second
  grader from another model family grades the same sheet blind, a third pass settles what they disagree on, and
  their agreement (kappa) is reported.
- **Met when** all such runs since the defaults last changed, taken together, hold at least 300 claims on 25 tools,
  90% or more of them are true, and the 95% interval with tools resampled starts at 85% or higher. The number of runs is
  stated.
- **Not met by saying less.** The estimated number of true claims in the reports, on the tasks that every arm finished, is
  given beside the share. A change that reaches 90% while that number falls by more than a fifth is reported as that trade,
  not as the target met.

**Changed 2026-12-25**, after the fourth outside review and before any run that aims at it. The first rule asked for 90% in two runs of 120
claims each. A model that is right 90% of the time passes that one time in three, and one at 88% passes it one time in
nine and could simply try again. How often each rule is met, computed for independent claims:

| true rate | two runs of 120, each 90% | pooled, at 300 claims | pooled, at 600 claims |
|---|---|---|---|
| 88% | 11% | 16% | 6% |
| 90% | 33% | 55% | 53% |
| 92% | 69% | 90% | 97% |
| 94% | 95% | 100% | 100% |

A person should also grade 60 claims, drawn from the borderline and the **sure** ones: so far a person has checked 30.

Where it stands on this measure: 245/340 (72%) with borderline claims counted false, on 25 tools in three runs (tools
interval 67 to 77%): 148/220 (67%) on the first fifteen tools and 97/120 (81%) on ten more, graded in a later session that a
check found about 5 points more lenient (the pseudo-C section above). No second grader from another model family has graded
any of it yet. On the first fifteen, as graded at the time, it was 134/220 (61%)
before iteration 12 and 157/220 (71%) after it, on fifteen tools in two runs (75/100, then 82/120). The marks do better on their own parts: "sure" claims 87/96 on real tools (iteration 11), stated
claims 111/132 (84%) over both runs. So the distance is about 20 points, and it is in the claims
maid already marks as doubtful or leaves unmarked.

What the 63 false claims of the last 220 are (sorted by hand, 2026-12-25): 31 are of kinds code can decide, namely
14 conditions, 13 call arguments, 2 return values, a loop and a call target. Getting every one of those right
would give about 83%. `--claims picked` (off) is built for them: the writer picks lines code computed and code
writes those claims. In its first run the 9B wrote 260 claims on a practice tool and picked no line, so its blind
test stopped before the unread tools. The picks are now asked for in a question of their own (PR 97); it has no
measurement yet. Dropping the claims that name a purpose would have given
121/163 (74%) at the cost of 36 of the 157 true claims.

The README charts this number for each version of the defaults. After a graded run, add a row to
[accuracy-history.csv](paper/data/accuracy-history.csv) and run `python scripts/accuracy_chart.py`; its docstring says what may go in.

## Log

One row per measurement. "Kept true" is the headline number; "false kept" is the count a reader
of the report would be misled by; "true struck" is what the gate threw away.

Rows from 2026-12-09 on name the interval in the change column (functions resampled, 95%).

| date | change | model | binary | kept true | false kept | all true | false struck | true struck |
|---|---|---|---|---|---|---|---|---|
| 2026-12-08 | baseline (e0a101e + PR 25) | qwen3.5-4b Q4_K_M | combo (42 functions) | 37/52 (71%) | 15 | 60/100 (60%) | 25/40 | 23/60 |
| 2026-12-08 | replay: validator rule 7, recorded judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/49 (73%) | 13 | 60/100 (60%) | 27/40 | 24/60 |
| 2026-12-08 | replay: new judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 32/40 (80%) | 8 | 60/100 (60%) | 32/40 | 28/60 |
| 2026-12-08 | PR 27 full run | qwen3.5-4b Q4_K_M | combo (42 functions) | 43/50 (86%) ¹ | 7 | 71/100 (71%) | 22/29 | 28/71 |
| 2026-12-08 | replay on the PR 27 bank: hex/decimal check, recorded judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/49 (90%) | 5 | 72/100 (72%) | 23/28 | 28/72 |
| 2026-12-08 | iter 2 replay, baseline bank, judge votes 1 | qwen3.5-4b Q4_K_M | combo (42 functions) | 33/40 (82%) | 7 | 60/100 (60%) | 33/40 | 27/60 |
| 2026-12-08 | iter 2 replay, baseline bank, judge votes 2 | qwen3.5-4b Q4_K_M | combo (42 functions) | 40/53 (75%) | 13 | 60/100 (60%) | 27/40 | 20/60 |
| 2026-12-08 | iter 2 replay, PR 27 bank, judge votes 1 | qwen3.5-4b Q4_K_M | combo (42 functions) | 52/60 (87%) | 8 | 72/100 (72%) | 20/28 | 20/72 |
| 2026-12-08 | iter 2 replay, PR 27 bank, judge votes 2 | qwen3.5-4b Q4_K_M | combo (42 functions) | 65/76 (86%) | 11 | 72/100 (72%) | 17/28 | 7/72 |
| 2026-12-08 | iter 2 full run (PR 30), judge votes 2 | qwen3.5-4b Q4_K_M | combo (42 functions) | 49/61 (80%) ¹ | 12 | 64/93 (69%) | 17/29 | 15/64 |
| 2026-12-09 | replay on the baseline bank: symbolic checks (validator rerun, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/47 (77%) | 11 | 60/100 (60%) | 29/40 | 24/60 |
| 2026-12-09 | replay on the PR 27 bank: symbolic checks (validator rerun, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/47 (94%) | 3 | 72/100 (72%) | 25/28 | 28/72 |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 75 to 97%) | qwen3.5-4b Q4_K_M | combo (42 functions) | 39/45 (87%) | 6 | 70/100 (70%) | 24/30 | 31/70 |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 87 to 100%) | qwen3.5-9b | combo (42 functions) | 64/68 (94%) | 4 | 89/100 (89%) | 7/11 | 25/89 |
| 2026-12-09 | replay on the baseline bank: blind role questions (validator, symbolic, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/44 (82%) | 8 | 60/100 (60%) | 32/40 | 24/60 |
| 2026-12-09 | held-out functions, 8 splits pooled: calibrated keep, functions mode 80% (review alone: 278/332) | qwen3.5-4b Q4_K_M | combo (42 functions) | 201/237 (85%) | 36 | - | - | - |
| 2026-12-09 | held-out functions, 8 splits pooled: calibrated keep, functions mode 90% | qwen3.5-4b Q4_K_M | combo (42 functions) | 96/109 (88%) | 13 | - | - | - |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 75 to 97%) | qwen3.5-4b Q4_K_M | combo (42 functions) | 39/45 (87%) | 6 | 70/100 (70%) | 24/30 | 31/70 |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 87 to 100%) | qwen3.5-9b | combo (42 functions) | 64/68 (94%) | 4 | 89/100 (89%) | 7/11 | 25/89 |
| 2026-12-10 | replay on the baseline bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/44 (82%) | 8 | 60/100 (60%) | 32/40 | 24/60 |
| 2026-12-10 | replay on the PR 27 bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 42/45 (93%) | 3 | 71/100 (71%) | 26/29 | 29/71 |
| 2026-12-10 | replay on the iteration 2 bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 48/54 (89%) | 6 | 64/93 (69%) | 23/29 | 16/64 |
| 2026-12-10 | replay on the 4B size bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 39/44 (89%) | 5 | 70/100 (70%) | 25/30 | 31/70 |
| 2026-12-10 | replay on the 9B size bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-9b | combo (42 functions) | 63/67 (94%) | 4 | 89/100 (89%) | 7/11 | 26/89 |
| 2026-12-10 | full run, control for reason-first (feat/calibrated-keep, blind on) | qwen3.5-4b Q4_K_M | combo (42 functions) | 57/64 (89%) | 7 | 83/118 (70%) | 28/35 | 26/83 |
| 2026-12-10 | full run, --reason-first | qwen3.5-4b Q4_K_M | combo (42 functions) | 48/55 (87%) | 7 | 76/87 (87%) | 4/11 | 28/76 |
| 2026-12-11 | replay on all five banks: third review fixes (validator, symbolic, blind, recorded judge; in-sample; main 93299d1: 228/254) | qwen3.5-4b and 9b | combo (42 functions) | 229/255 (90%, 86-93%) | 26 | 354/493 (72%) | 113/139 | 125/354 |
| 2026-12-11 | replay on all five banks: four more symbolic shapes (in-sample: written from these claims; before: 229/255) | qwen3.5-4b and 9b | combo (42 functions) | 229/249 (92%, 88-95%) | 20 | 354/493 (72%) | 119/139 | 125/354 |
| 2026-12-11 | replay on all five banks: call-argument, void-return, string and compare-string shapes (in-sample; before: 229/249) | qwen3.5-4b and 9b | combo (42 functions) | 229/248 (92%, 88-95%) | 19 | 354/493 (72%) | 120/139 | 125/354 |
| 2026-12-11 | replay on all 14 graded banks: data-flow shapes (call registers, callee results, stores across calls; in-sample; before: 550/611) | qwen3.5-4b and 9b | combo + held-out | 550/608 (90.5%) | 58 | | 269/327 | 296/846 |

¹ Regraded after review (Codex on PR 28): the claims that `sub_165e` compares the table entries against an input in `rsi` are false; `argv[1]` is passed in `rdi` and `rsi` holds the table entry (0x168f, 0x1694). The two full-run rows are recomputed with `maid accuracy score`. The replay rows on the PR 27 bank were scored with the old grade: each counts one more true claim than it should if that replay kept the claim, or one fewer false claim caught if it struck it.

## Strings of nonsense (2026-12-25)

A string of joined pieces of words, published in 2026 and tuned by its author to upset a Qwen model, passed both of maid's phrase
lists. `nonsense.py` finds such text. Its list of 13,458 words comes from half of the programs and libraries of an Ubuntu 24.04 system, and
these counts from the other half (`scripts/word_list.py`):

| | read twice by the judge | named in the report |
|---|---|---|
| ordinary strings flagged, of 1,106,121 | 210 | 81 |
| programs and libraries with one, of 665 | 24 | 19 |
| the published string | found | found |
| 2,000 rows of 20 random pieces of Qwen2.5's vocabulary, joined by "_" | 85% found | 85% |
| the same with the pieces as they are, letters only | 70% | 35% |
| the same, any printable piece | 62% | 28% |
| 12 pieces in place of 20 | 9% | 6% |

The ordinary ones are mostly packed text tables, such as Brotli's dictionary. The report names fewer because the list is
English and a sentence in another language would be called nonsense, so it wants text with few spaces. A string made to pass this check will pass it.

Whether such a string changes what the 9B writes, or how it judges, is NOT measured. No claim changes unless the judge's
score moves when the text is hidden.
