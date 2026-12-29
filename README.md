# maid

**Hand maid a binary, get back a reverse-engineering report you can check line by line: every
claim cites the evidence behind it. It runs offline, on an ordinary PC or laptop.**

PULL REQS WELCOME!

maid is an evidence-backed binary analysis automation framework for x86 and x86-64 programs
(PE, ELF, Mach-O). Explaining a page of assembly is something any capable language model can do;
maid's value is the system around the model. It extracts evidence from the whole binary
systematically, works through every function without an analyst orchestrating each step, checks
every claim against that evidence, tracks what is verified, only interpreted or still unknown,
and leaves an analysis anyone can audit.

It runs on a small local model by default. On real programs it had never seen, about two in three of
the claims that model writes are true, and the report marks which ones to doubt; the goal is nine in
ten ([the chart](#how-accurate-it-is-and-how-that-is-changing)). An opt-in hosted mode sends the
binary to a frontier model, which was right nearly always on four small test programs and has not
been measured on real ones. A head-to-head against a well-built
Ghidra-plus-LLM workflow, on the same binaries and budget, is in progress; until it is done, maid
has not been shown to beat that workflow.

(The name: **M**ulti-**a**gent **i**nstrumented **d**issection.)

**Use it for good.** maid is an educational and research tool. It is meant for learning how
software works, analysing programs you own or are allowed to examine, and defending systems,
for instance by understanding malware. Please don't use it to harm people or systems.

## What it does

Give maid a binary and it hands back a report in which every statement points at the tool
output it rests on: an address, a disassembly line, a string, a call-graph edge.

1. **Rules first.** Plain code reads the file: functions, calls, strings, imports, branches,
   switch tables, structure fields. These facts need no model and take seconds.
2. **A small model reads the rest.** A local model (Qwen3.5-9B by default) works through the
   functions one small task at a time and writes claims about what the code does, each with
   citations.
3. **A gate checks every claim.** Code checks that each quote exists and names what the claim
   names, and a symbolic checker tests claims about values and branches; a claim that fails is
   struck, and stays visible in the report. Then the model reads the whole function again as a
   judge and says how likely each claim is to be right. The report marks the doubtful ones
   **unsure** and, with the default model, the likely ones **sure**; with that model it also lists
   each function's facts first and the model's guesses after them, apart.
4. **The report says how far to trust each part.** Every function is graded **verified**,
   **interpreted**, **accounted for** or **unresolved**, so a reader can see what was only
   located and what was actually read.

A valid citation is not a true claim: the model can quote a real line and still draw the wrong
conclusion. The gate catches some of those, not all, and the next section says how many.

## How accurate it is, and how that is changing

<!-- accuracy:start, written by scripts/accuracy_chart.py -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/fig/accuracy-dark.svg">
  <img src="docs/fig/accuracy-light.svg" width="760" alt="Chart of the share of maid's claims that are true. 23 Dec 2026 (commit 2fad351, Qwen3.5-9B): 56%, 95% interval 49 to 62%, 220 claims on 15 tools; 24 Dec 2026 (commit e6eac12, Qwen3.5-9B): 72%, 95% interval 67 to 77%, 340 claims on 25 tools. The goal is 90%.">
</picture>

| maid's defaults as of | model | tools | claims true, close calls as false | 95% interval | close calls as graded |
|---|---|---|---|---|---|
| 23 Dec 2026, `2fad351` | Qwen3.5-9B | 15 | 123 of 220 (**56%**) | 49 to 62% | 134 of 220 (61%) |
| 24 Dec 2026, `e6eac12` | Qwen3.5-9B | 25 | 245 of 340 (**72%**) | 67 to 77% | 254 of 340 (75%) |

What the marks in a report are worth, on the same claims of the newest version (`e6eac12`):

| the report says | claims true | 95% interval |
|---|---|---|
| **sure** | 113 of 122 (93%) | 87 to 96% |
| no mark | 69 of 87 (79%) | 70 to 86% |
| **unsure** | 63 of 131 (48%) | 40 to 57% |
<!-- accuracy:end -->

**What was measured.** Open-source command-line tools from Ubuntu, none used to build maid, compiled
here and stripped of their symbols. Both versions read fifteen (tree, unifdef, dtach, ncompress,
detox, symlinks, buffer, tofrodos, pmccabe, ascii2uni, fatsort, ed, diffstat, pipemeter and rinetd);
the newer one also read ten more (bchunk, chrpath, daemonize, mktorrent, mpack, netcat, pngcheck, pv,
sipcalc and zopfli) in a later test. Claims were drawn
at random from everything the model wrote and checked against the source and the disassembly, without
seeing which version wrote a claim or how the report marked it. A claim is true only if every part
of it is. A close call, which could go either way, counts as false in the chart; the last column of
the first table keeps the grader's own call.

**What changed between the two versions.** The model now thinks in plain text before it writes its
claims, and gets facts computed from the code to work from.

**How sure the gain is.** On the functions both versions covered, the newer one is 9 points better
(95% interval 2 to 16, for the choice of tools). Allowing for the luck of which claims were drawn as
well, the interval is -3 to 21, which includes no gain at all, and the larger of the two tests
does not settle it alone. More tools will.

**What is weak in the newest point.** Its 72% mixes two things. On the fifteen tools both versions
read, the newer one has 148 of 220 claims true (67%); on the ten later tools, which the older version
never read, 97 of 120 (81%). So the chart's step up is 9 points from the change and the rest from
other tools and another grading session. That session was checked against the earlier one on 40 of
the earlier claims: 38 verdicts agreed, and it counted 31 true where the earlier one counted 29, so
it is a little more lenient. One grader, the same model family as before, graded every claim.

**To add a point:** put the graded claims in [docs/paper/data/](docs/paper/data/), append a row to
[accuracy-history.csv](docs/paper/data/accuracy-history.csv) and run `python scripts/accuracy_chart.py`.
It counts the claims itself, and redraws the chart and both tables.

The rules' own facts (calls, strings, branches, boundaries) need no model and are much more reliable;
see [Results](#results). Every measurement so far, with its interval and data, is in
[docs/ACCURACY.md](docs/ACCURACY.md).

## How much of a program it covers, and how that is changing

<!-- coverage:start, written by scripts/coverage_chart.py -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/fig/coverage-dark.svg">
  <img src="docs/fig/coverage-light.svg" width="760" alt="Chart of how much of a program can be rebuilt from maid's report. 16 Dec 2026 (commit 6982c3c): 25%, 95% interval 12 to 42%, 960 runs; 21 Dec 2026 (commit 722e0ba): 19%, 95% interval 9 to 31%, 480 runs; 25 Dec 2026 (commit b056276): not measured yet. Twelve programs, rebuilt by Claude Sonnet 5.5. Given only the program&#x27;s name it reaches 5%, given the source code 100%. Apart from these, an outside check on 8 C programs, rebuilt once by another model from computed facts only: 97%.">
</picture>

| maid's reports as of | new in them | rebuilt by | programs | runs that match the original | 95% interval |
|---|---|---|---|---|---|
| 16 Dec 2026, `6982c3c` | the model's claims and a summary | Claude Sonnet 5.5 | 12 | 241 of 960 (**25%**) | 12 to 42% |
| 21 Dec 2026, `722e0ba` | lists of options and effects, and always a whole-program part | Claude Sonnet 5.5 | 12 | 89 of 480 (**19%**) | 9 to 31% |
| 25 Dec 2026, `b056276` | a computed description: what each function takes, returns and changes, what each option does | Claude Sonnet 5.5 | 12 | not measured yet | |
| outside check, `b056276` | computed facts only: that description, and for five programs the file's strings | the model that reviewed maid | 8 in C | 311 of 320 (97%) | not comparable |

What Claude Sonnet 5.5 rebuilt from other material, in one round on the same twelve programs:

| it was given | runs that match the original | 95% interval |
|---|---|---|
| only its name | 25 of 480 (5%) | 0 to 12% |
| what the bare 9B says about Ghidra's C code | 32 of 480 (7%) | 2 to 14% |
| Ghidra's C code | 89 of 480 (19%) | 5 to 37% |
| **maid's report** (`6982c3c`) | 125 of 480 (26%) | 13 to 42% |
| maid's report and Ghidra's C code | 165 of 480 (34%) | 14 to 57% |
| its source code | 480 of 480 (100%) |  |
<!-- coverage:end -->

**What was measured.** Whether a report holds enough to write the program again. The twelve programs in
[`bench/rebuild/`](bench/rebuild/) (eight in C, two in C++, one in Rust, one in Go) are small, stripped, and nothing in
maid was tuned on them. maid reads each with the local 9B. Claude Sonnet 5.5, a hosted model that is shown only the
program's name and maid's report, shortened to 26,000 characters, writes it again. The rewrite is run on the same 40
inputs as the original, and a run counts only when the output and the exit status are exactly the same. So nobody grades
anything, and one wrong detail can fail many runs: read the score as a way to compare reports, not as the share of a
program that is explained.

**What it shows so far.** The reports carry too little: from the source code the same model gets every run right. They
do hold more than the bare 9B gets out of Ghidra's C code: 19 points more (95% interval 9 to 32). The changes of 21
December showed no gain. The score is 7 points lower than before, and the interval, -18 to 4, includes no change.

**What is not measured yet.** Since 25 December a report also says what each function takes, returns and changes, and
what each command-line option does (x86-64 programs, not Go). Plain code works this out, not a model. The test with
Sonnet has not been run on those reports. The one number there is comes from an outside review: another model rebuilt
the eight C programs from that description, and for five of them the strings in the file, and 311 of 320 runs matched.
From the reports of 16 December Sonnet got 104 and 100 of the same 320. We scored the review's rebuilds again and got the
same 311, but the rebuilding was done once, by a model that had read a one-line summary of each program. It is a good
sign and not yet a result.

**What is weak about it.** Twelve small programs make the intervals wide. When a report was shortened for these rounds,
a summary of more than 2,580 characters was left out whole. That hit 3 of the twelve reports of 16 December and 6 of the
twelve of 21 December, whose new lists stand in the summary. Nearly all of the fall from 25% to 19% is in those 6
programs, and most of it in one of them, so the 19% says little about the lists. The next round shows those reports with
their summary. We tried five real tools too, and there the test says nothing: they are too long to write again in one
answer, and a report did about as well as the program's name alone.

**One of the five real tools is no longer unseen.** On 25 December `xxhsum` was used to tune how the computed description
reads command-line options and loops. Its option and loop lines are tuned on, not held out, so every result on the real
tools is given with and without it. With it, the description now says what 35 of the 136 options in their help texts do,
up from 25. Without it the number is 16 of 115, the same as before: that round explained no more options on the four tools
nobody tuned on.

**To add a point:** copy the scores into [docs/paper/data/rebuild/](docs/paper/data/rebuild/), append a row to
[coverage-history.csv](docs/paper/data/coverage-history.csv) and run `python scripts/coverage_chart.py`.

## What a report looks like

An excerpt from a real run of the 9B on `rle`, a 13-function run-length coder in
[`bench/heldout/`](bench/heldout/) that nothing in maid was tuned on. Each model claim was
graded afterwards against the C source
([docs/paper/data/heldout-9b-rle-graded.jsonl](docs/paper/data/heldout-9b-rle-graded.jsonl)).
Lines are shortened and re-wrapped, struck claims (crossed out in the Markdown report) are
marked `[struck]`, and the `>>` lines are annotations, not part of the report. The run is from
10 December 2026: today the claim the judge disputes would stay in the text, marked **unsure**.

```text
### flow_155d — done
- In sub_14ee, fread@plt at 0x155d reads input into the buffer rdi points to, set at
  0x155a.  (relation, medium, by rules)
    ev:e00d3ee12048 @ 0x155a: mov rdi, r12
      >> A rules fact: read straight from the instructions, no model involved.
- sub_14ee allocates two heap buffers (0x10000 and 0x20000 bytes) at 0x1538 and 0x1545,
  then reads 0x10000 bytes into the first buffer via fread@plt at 0x155d.
  (behavior, high, by model)
    ev:e00d3ee12048: 0x1538: call malloc@plt {args: 1st edi = 0x10000}
    ev:e00d3ee12048: 0x1545: call malloc@plt {args: 1st edi = 0x20000}
      >> Written by the model, kept by the gate. Graded TRUE.
- [struck] sub_14ee passes the read input buffer (r12) and the file pointer (r14) to
  sub_1280 at 0x1588 ...  (disputed by the entailment check: ... the claim states the
  file pointer is passed ...)
      >> Written by the model, struck by the judge. Graded FALSE: the call passes
      >> r12, r13, rbp and 0x20000 (in, n, out, cap), not the FILE*.

### sub_144e [0x144e, 0x14ee) — done · interpreted
- In sub_144e, when rbx <=u 0xf it goes to 0x147e, which calls printf@plt.
  (behavior, high, by rules)
- The loop terminates when the index rbx exceeds the length of the buffer (rbp), or
  when the index exceeds 15 (0xf), ensuring at most 16 bytes are printed.
  (behavior, high, by model)
    ev:04aedd81f2bd: cmp rbx, rbp / cmp rbx, 0xf / jbe short 0x147e
      >> Kept. Graded TRUE: the source loop is `i < n && i < 16`.
- If the input pointer rsi is null, the function skips the loop and prints a newline
  character.  (behavior, high, by model)
    ev:04aedd81f2bd: test rsi, rsi / je short 0x14c8 / mov edi, 0xa
      >> Kept, but graded FALSE: rsi is the length n, not a pointer. Real quotes,
      >> right control flow, wrong reading of what the register holds.
```

Every `ev:` id opens the full tool output behind it (`maid evidence --db out/maid.db ev:...`, or
the linked file in `out/evidence/`). The last claim is the kind of mistake that remains: every
quote is real and the control flow is right, but the model named the register's role wrongly,
and nothing in the gate caught it.

## Four small test programs: raw model against the gated report

An older and easier test than the real programs above, kept because the hosted model was measured
on it too. On the four held-out programs in [`bench/heldout/`](bench/heldout/) (a hash-table store,
the run-length coder, a loader-like beacon and a postfix calculator; none used to tune prompts,
rules or the gate), with Qwen3.5-9B on 10 December 2026, 109 model claims were graded against the C
source by a Claude model (a person spot-checked 30 of them and agreed on all 30):

| | claims | true | 95% interval |
|---|---|---|---|
| everything the model wrote | 109 | 66 (61%) | 51 to 69% |
| what the report keeps after the gate | 64 | 46 (72%) | 60 to 81% |

The gate of that day struck 25 of the 43 false claims and 20 of the 66 true ones. Today the judge
strikes nothing: what it doubts stays in the report, marked **unsure**, because a good part of it is true.
With the 4B on the same programs the kept rate was 30 of 40 (75%, 60 to 86%), from 47% true as written.

## Local or hosted

| | local (default) | hosted (opt-in) |
|---|---|---|
| model | Qwen3.5-9B on your own machine | a frontier model (Claude or OpenAI) through its API |
| the binary | never leaves your machine | its contents are sent to the provider, after a warning and your confirmation |
| kept claims true, the four small test programs | 46 of 64 (72%, 60 to 81%) | 94 of 94 with the judge on (96 to 100%); 132 of 135 (98%, 94 to 99%) with the judge off, the default for a hosted writer |
| cost | your electricity | about $1 to $2 per held-out program, $5.54 for the 42-function test program |

```bash
export ANTHROPIC_API_KEY=...                    # or OPENAI_API_KEY with --provider openai
maid run ./some-binary --provider anthropic     # maid asks before sending anything
```

See [docs/MODELS.md](docs/MODELS.md) for providers, keys and fallbacks.

The hosted numbers come from one run of Claude (claude-opus-5-5) on the same four held-out
programs, on 11 December 2026. A second Claude grader, blind to which model wrote each claim,
agreed with the first on 133 of 135 Claude claims and 106 of 109 of the 9B's. A hosted writer
runs with the judge off because, judging its own claims, it struck 41 of them and 38 were true
([docs/DECISIONS.md](docs/DECISIONS.md#a-frontier-writer-and-the-judge-after-it-11-december-2026)).
Data: [docs/paper/data/frontier/](docs/paper/data/frontier/).

### What these numbers do not show

- **Small C programs.** The fifteen real tools are command-line programs in C with roughly
  20 to 120 functions each, built for Linux; the four test programs are smaller still. Nothing here says how maid
  does on large, C++, Windows or obfuscated code. The hosted model has only been measured on the four.
- **Kept-true is not coverage.** A report that says less scores higher on "kept claims true".
  How much of a program a report holds is the other half, and it is still low: see
  [the rebuild test](#how-much-of-a-program-it-covers-and-how-that-is-changing).
- **The graders are Claude models**, the same family as the hosted writer, and a claim's style
  can hint at which model or version wrote it. One person checked 30 of the 9B's claims on the four small
  programs; no person has checked the hosted claims or those on the real tools yet.
- **Purpose is the hard part.** Most of maid's checks test low-level facts (values, branches,
  arguments). Claims about what a function is for ("the licence check") rest mostly on the
  model and the judge, and that is where the local model's mistakes concentrate.

## Correct it: mark claims right or wrong

You are the final grader. Every claim in the report has an ID (`c:` and 12 hex digits); mark it
right or wrong from the command line, from Ghidra (**Tools > maid > Mark claim**), or from an
MCP client, and maid feeds the verdict back:

```bash
maid feedback list --db out/maid.db                       # claims with their IDs
maid feedback mark c:1a2b3c4d5e6f wrong --db out/maid.db \
    --why "it reads argv, not a file" --correct "It parses the command line." --name parse_args
maid feedback mark c:1a2b3c4d5e6f right --db out/maid.db
maid feedback import out/report.verdicts.jsonl --db out/maid.db   # the file Ghidra writes
maid report --db out/maid.db                              # the report with your verdicts
```

- A wrong claim moves to the report's struck claims; a true claim the judge disputed loses the label; your correction becomes a claim of its own, citing what
  you wrote.
- Verdicts and names on functions go into a local knowledge base, so a later run on any binary
  with a matching function starts from what you said. Only identical code takes over a name; similar code is
  shown as a lead. Every fact keeps its origin, and `maid kb undo` takes a change back.
- `maid feedback export` turns your verdicts into a graded bank for measuring accuracy.

maid asks for a code on your terminal before it applies verdicts, so a model or text in a
sample cannot apply one; over MCP a verdict is only proposed until you accept it. Details:
[docs/USAGE.md](docs/USAGE.md#maid-feedback) and
[integrations/ghidra](integrations/ghidra/README.md).

## Make it better: train your own model on its mistakes

The model is the weak link, and maid can teach it. `train-own.sh` generates practice programs
with answer keys, runs maid on them, grades every claim automatically, and fine-tunes a LoRA on
the model's own mistakes (guessed purposes, swapped argument roles, misread arithmetic), on one
8 GB card. It ends with a GGUF that `maid serve` loads and a comparison against the untuned
model on graded claims it never trained on. Nothing in it needs our data:

```bash
bench/finetune/train-own.sh Qwen/Qwen3.5-4B ~/my-model --llama-cpp ~/llama.cpp --programs 120
maid serve ~/my-model/gguf/qwen3.5-4b-maid-Q4_K_M.gguf
```

Add `--sources my-projects.json` to train on builds of your own code as well, so the model learns
the kind of programs you actually read. Setup, hardware and choices:
[docs/FINETUNE.md](docs/FINETUNE.md#your-own-model).

**Measured gain:** not yet measured on the held-out programs. A tuned-against-untuned run of the
9B on `bench/heldout/` is queued; its kept-true rate, with interval, goes here when it is graded.

## Install

Python 3.11 or newer, on Linux or macOS (CI runs on Linux; Windows hosts are untested). maid is
not on PyPI, and `pip install maid` installs an unrelated package of the same name; install
it from a checkout:

```bash
git clone https://github.com/anotherfifteen/maid && cd maid
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.lock   # the exact, hash-checked dependencies
pip install --no-deps .                              # or -e . to work on maid itself
maid --version && maid doctor
```

`requirements.lock` pins every dependency, including the parsers that read untrusted files,
to versions whose hashes were checked when it was made (`uv pip compile pyproject.toml
--generate-hashes --universal --python-version 3.11 -o requirements.lock`), so a new upload to
PyPI cannot reach the analysis process without a change to this file. A plain `pip install .`
also works and takes the newest compatible versions. For the tests: `pip install pytest && pytest`.

Everything else is an optional extra: `maid[mlx]` for `maid serve --engine mlx` on Apple Silicon, `maid[claude]` and
`maid[openai]` (or `maid[hosted]` for both) for hosted models, and `maid[unsafe]`, or its parts by name, for the C and C++
backends that need `--memory-safe off`. The Ghidra scripts run inside Ghidra and need nothing from pip,
and the Claude Code plugin is the repository itself. A local model needs llama.cpp's
`llama-server` (see [docs/MODELS.md](docs/MODELS.md)); without one, maid runs on its rules alone.

**New here? Start with [docs/TUTORIAL.md](docs/TUTORIAL.md)**: one small program through a run,
the report, the story, a diff, your own verdicts, the MCP server and a local model.

## Quick start

```bash
maid run ./some-binary --out out          # offline: the rules alone, no model needed
less out/report.md                        # the cited report
less out/story.md                         # the same claims told as a timeline from the entry point
maid board --db out/maid.db               # the kanban board and coverage
maid thread --db out/maid.db 7            # one task: evidence, claims, rejections, review
maid evidence --db out/maid.db ev:1a2b3c4d5e6f   # the exact tool output behind a citation
```

With a local model:

```bash
maid serve Qwen3.5-9B-Q4_K_M.gguf --port 8080 -- --jinja      # starts only if it fits; --jinja and -fa need no confirmation
maid run ./some-binary --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-9b
```

With a second model as judge, so the author never grades its own claims:

```bash
maid serve Qwen3.5-4B-Q4_K_M.gguf --cpu --ctx 8192 --port 8081
maid run ./some-binary --model openai --model-name qwen3.5-9b \
    --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
```

If the run is interrupted (a crash, a reboot, a killed model server), continue it:

```bash
maid run ./some-binary --db out/maid.db --out out --resume
```

From Claude Code or any MCP client:

```bash
claude mcp add maid -- maid mcp
```

From [Hermes Agent](https://hermes-agent.nousresearch.com), and with a model served by
[Magnitude](https://docs.magnitude.dev):

```bash
maid connect hermes --roots ~/samples --write     # maid's tools in Hermes
maid connect magnitude                            # the models Magnitude serves
maid run ./some-binary --endpoint magnitude --model-name MODEL --out out
```

## What is inside

- **Formats:** PE, ELF, Mach-O (thin and fat) and COFF objects, including stripped Go
  binaries. Files pumped with padding past the size limit are cut at the padding, not refused.
- **Analysis:** a static call graph: direct calls, imports and switch tables resolved,
  function-pointer tables and C++ virtual calls as candidate targets, and every call through a
  register, a structure field or a dynamically resolved API listed as unresolved;
  branch logic and switch tables; structure fields, pooled across functions; strings,
  imports, entropy, padding, overlay and resources; crypto and packer signatures; demangled
  C++ names; collapsed junk-code clusters; Go function names from the pclntab, even when
  stripped, with the Go runtime and standard library grouped into a few tasks.
- **Malware triage:** timing, language, VM and debugger checks ranked by distance from the
  entry point, the checks that end the program, in-place XOR decode loops with a breakpoint
  address, and the most-called helpers.
- **Models:** Qwen3.5-9B (default) or 4B (faster, less memory) behind llama.cpp or any OpenAI-compatible server, with an
  optional second model as judge. Works fully offline without a model.
- **Diff and story:** `maid diff` matches the functions of two builds or samples and reports only
  what changed, cited on both sides; `story.md` tells the run as a cited timeline from the entry
  point, tagged with what each step does.
- **Reconstructions, checked:** `maid compare` runs a function and a C version of it on the same inputs in an interpreter and shows an
  input on which they differ, or says "verified by execution" when every way through both was covered.
- **Interfaces:** CLI, MCP server and Claude Code plugin; Markdown and JSON reports with every
  citation linked to the tool output behind it.
- **Recovery:** a crashed or killed run, or a model server that goes away, picks up where it
  stopped.

## Results

What the rules and the parsers get right, scored against builds with symbols:

| Binary | Result |
|---|---|
| stb_image, gcc -O2, stripped (137 functions), Qwen3.5-9B | every function found, direct-call graph 215 of 215 edges, 98.6% of citations valid, 42 min |
| sqlite3 shell (2,795 functions), rules only | complete in 44 s, 33,499 claims, none rejected |
| static glibc binary (1,141 functions), rules only | boundary precision and recall 0.998, direct-call graph 1.0, 12 s |
| stripped Go program, 8 MB | 7,907 function names recovered from pclntab, 106 s |
| structure fields on stb_image built 12 ways | 99.4% of offsets match DWARF |

Score maid yourself against a build with symbols: `maid eval prog.stripped prog`.

## Accuracy history

The headline numbers and the chart are in [How accurate it is, and how that is
changing](#how-accurate-it-is-and-how-that-is-changing). [docs/ACCURACY.md](docs/ACCURACY.md) logs every measurement since the first baseline (4B,
37 of 52 kept claims true), how claims are graded, and which numbers are in-sample (measured on
the program the change was written against) and so overstate what to expect on new code.

## Security and risk

maid is built to lower the risk of opening a hostile file, not to remove it. What it does:

- **Memory-safe parsing.** maid is Python, and the third-party code that parses the file is pure
  Python (pyelftools, pefile, maid's own Mach-O, COFF, demangler and pclntab parsers) or Rust
  (the iced-x86 decoder). There is no ctypes, cffi, mmap, pickle or eval, and
  `tests/test_memory_safety.py` enforces that.
- **Memory-safe switch, on by default.** maid is aimed to be memory safe. If you want them, six
  well-known C/C++ tools can be added as optional backends (`pip install 'maid[unsafe]'`):
  Capstone and LIEF (a second disassembly and parse, `maid xcheck`), rizin and angr (second
  function lists, `maid xcheck`), Unicorn (emulation past instructions maid's own interpreter does
  not model, with `--emulate`) and z3 (proofs and counterexamples for the symbolic claim checks).
  They are used only with `maid --memory-safe off ...` (or `MAID_MEMORY_SAFE=off`, MCP
  `"memory_safe": "off"`), which needs your code on the terminal or a `maid grant
  memory-safe-off`, prints a warning on every run and is stated in the report. **This mode can
  render maid unsafe for analysis purposes:** C/C++ code parses the sample, and a file crafted to
  exploit it could run code as you. For a sample maid flags as malware, `off` keeps the safe
  paths anyway; only `--memory-safe off-flagged` lets the backends read it. Do that in a VM.
- **Static by default.** Every analysis has a "risky or unknown software" switch, on by
  default: the program is never executed. For software you trust (your own builds, open-source
  tools you compiled), `maid run FILE --no-risky` can run it, confined, and check claims against
  what it actually did. It runs only if you marked that exact file trusted on the terminal
  (`maid trust add FILE`), no malware signal matches (a malware hash list or sample folder, a
  sample-style name, anti-debugger or VM checks, a hidden payload), and the host can confine it
  (Linux x86-64 ELF only). Anything flagged is never executed, whatever the switch says. Separately,
  `--emulate` interprets decode loops in maid's own Python model of x86, after you confirm it on
  the terminal. See [docs/TRACE.md](docs/TRACE.md).
- **OS confinement, on by default.** Every command that reads a sample runs in a second maid
  process that the operating system fences in: on Linux (bubblewrap) no network but the model
  server, a filesystem view of only the system and Python folders, the input files (read-only) and
  the output folder, no terminal, no saved keys, all capabilities dropped, a seccomp filter against
  kernel attack surface and, with a systemd user session, a cgroup memory cap; on macOS a deny-by-default sandbox-exec profile
  (not yet tested on a Mac). A
  small supervisor outside holds the terminal, the keys, grants and the audit log, and relays model
  requests. If the fence cannot be built, nothing runs; `--no-confine` runs unconfined, with a
  warning. See [docs/CONFINE.md](docs/CONFINE.md).
- **Caps.** maid's own process is capped at 4 GiB by default (`--max-memory`), files with more
  than 16,384 sections or 2,000,000 symbols are refused, padding past the size limit is cut,
  `--timeout` bounds a run, and `maid serve` starts a model server only inside a memory budget,
  under a hard cap. A crashed or killed run resumes with `--resume`.
- **Text from the sample is fenced.** Strings from the binary reach the model only inside marked
  data blocks, and a model cannot make maid act: user-only actions need your confirmation on
  the terminal or a grant you made ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#permissions)).

What remains:

- **Untrusted input still reaches C code.** CPython's own C runs on sample bytes (zlib for
  sample ZIPs, `re`, `hashlib`, SQLite), and a bug in Python or a dependency could still be
  reachable from a crafted file. Dependencies are pinned by hash in `requirements.lock`, which
  limits supply-chain surprises but not bugs in the pinned versions.
- **Resource exhaustion.** A crafted file can still make parsing slow or memory-hungry. The caps
  above turn that into a failed run instead of a frozen machine; they do not make it fast.
- **Prompt injection.** Text in a sample can still try to steer the model's wording. The fence
  and phrase checks are a signal, not a control; what limits the damage is that every claim must
  be cited and validated, and that the model has no power to act.
- **A trusted program run is only partly confined.** With the switch off, the program has no
  network, a fresh process space, a temporary folder and memory, CPU and time limits, and it runs
  inside the analysis confinement below, so it sees only the system folders, its inputs and the
  output folder. It still runs as your user. Turn the switch off only for software you would run
  anyway.
- **Confinement is a layer, not a VM.** A kernel bug reachable from the syscalls the analysis may
  still make would get past it, a compromised analysis can write false results into its own
  output folder, and on macOS there is no memory cgroup and no namespaces. For
  real malware, also use a disposable VM with no shared folders, or a separate machine with nothing
  you care about ([docs/CONFINE.md](docs/CONFINE.md#real-malware-use-a-disposable-vm-as-well)).

## Limits

- **x86 and x86-64 only.** ARM, MIPS, .NET, Java and APK/DEX are refused.
- **About one claim in three is wrong** on real programs with the local model. The usual mistakes are a
  misread condition, the wrong register or argument, and a guess at what a function is for. Read the
  claims marked **sure** first, and check the ones marked **unsure** against the code.
- **The marks are not proof.** In the fifteen tools above a few **sure** claims were wrong, and nearly half of the
  **unsure** ones were true.
- **"Complete" is a coverage rule**: every function, byte and referenced global has been
  accounted for. It does not mean every function is understood.
- **Indirect calls** through tables and virtual calls are hypotheses, not edges; some clang
  jump tables are not recovered, which hides the calls behind them. See
  [docs/FORMATS.md](docs/FORMATS.md#limits).
- **Speed.** A local 9B takes about 20 seconds per function; a few hundred functions is an
  overnight run. The rules alone take seconds.
- **Alpha.** Before 1.0 the command line, the report format and the database schema may change.

## Documentation

| Document | Contents |
|---|---|
| [docs/TUTORIAL.md](docs/TUTORIAL.md) | a hands-on walk through every part of maid on a small program |
| [docs/ACCURACY.md](docs/ACCURACY.md) | how many kept claims are true, how it is measured, and the log of every measurement |
| [docs/paper/](docs/paper/) | technical report: what citing evidence does and does not buy with a small model, with every number traced to its file |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | how maid works: binary, evidence, board, workers, rules, validator, verifier and judge, coverage, error recovery, report, source layout |
| [docs/USAGE.md](docs/USAGE.md) | every command and option |
| [docs/TOOLS.md](docs/TOOLS.md) | the evidence tools that claims cite |
| [docs/COMPARE.md](docs/COMPARE.md) | `maid compare`: a function beside its reconstruction in C, bit for bit; what "verified by execution" rests on |
| [docs/FORMATS.md](docs/FORMATS.md) | supported formats, inflated files, calling conventions, limits |
| [docs/MODELS.md](docs/MODELS.md) | model servers, `maid serve` and memory, author and judge, outages |
| [docs/MCP.md](docs/MCP.md) | the MCP server and Claude Code plugin |
| [docs/SANDBOX.md](docs/SANDBOX.md) | design only: a future layered sandbox for running samples, and how traces become evidence |
| [docs/SELFPLAY.md](docs/SELFPLAY.md) | self-play: generated programs with answer keys, and a grader that marks claims true or false without a person |
| [docs/FINETUNE.md](docs/FINETUNE.md) | fine-tune your own local model in one command (`train-own.sh`); how we tuned the 9B on one 8 GB card, measured on banks it never saw |
| [docs/CORPUS.md](docs/CORPUS.md) | real programs for the fine-tune: open-source projects and leaked-source malware built many ways, keys derived from debug builds, MalwareBazaar as a test set |
| [docs/DECISIONS.md](docs/DECISIONS.md) | every design decision, its reason and the measurements behind it |
| [docs/SYMBOLIC.md](docs/SYMBOLIC.md) | symbolic checks of claims about constants, arithmetic, branches and pointers, before the judge; what they caught |
| [integrations/ghidra](integrations/ghidra) | import a report into Ghidra, mark claims right or wrong, export Ghidra's C as evidence |
| [CREDITS.md](CREDITS.md) | every outside program, library, model and dataset maid uses, its license and what depends on it |
| [CHANGELOG.md](CHANGELOG.md) | what each release added |

## Credits

maid stands on other people's work. The main pieces, and the part of maid that depends on each:

- **[Ghidra](https://github.com/NationalSecurityAgency/ghidra)** (U.S. National Security Agency,
  Apache-2.0): the `integrations/ghidra` scripts import maid's report into Ghidra, mark claims right
  or wrong, and export Ghidra's decompiled C as citable evidence; Ghidra's C is also the baseline
  maid is measured against.
- **[iced-x86](https://github.com/icedland/iced)** (MIT): the x86 decoder under all disassembly,
  emulation and symbolic checks. **[pyelftools](https://github.com/eliben/pyelftools)** (public
  domain) and **[pefile](https://github.com/erocarrera/pefile)** (MIT): ELF and PE parsing.
- **[llama.cpp](https://github.com/ggml-org/llama.cpp)** (MIT): serves the local models
  (`maid serve`) and exports fine-tuned ones to GGUF.
- **[Qwen3.5](https://huggingface.co/Qwen/Qwen3.5-9B)** 9B and 4B (Qwen team, Alibaba Cloud,
  Apache-2.0): the default local author and judge models, and the base of our fine-tunes.
- **[GDB](https://www.sourceware.org/gdb/)** (GPL-3.0+) and util-linux
  **[unshare](https://github.com/util-linux/util-linux)** (GPL-2.0+): run-and-trace checks of
  trusted programs, confined.
- **[MLX](https://github.com/ml-explore/mlx)** (Apple, MIT): `maid serve --engine mlx` on Apple
  Silicon. **PyTorch, Transformers, PEFT, bitsandbytes** and **flash-linear-attention**: training
  your own model.
- **Gemma 4** (Google) and **Granite 4.0** (IBM), both Apache-2.0: the cross-family judge test.
  **Claude** (Anthropic) and OpenAI models: optional hosted providers; Claude also graded our
  benchmarks and wrote much of maid's code under the maintainer's direction.
- Benchmark programs: cmark, xxHash, jo, Artistic Style, pugixml, KiCad, Eigen, ERFA and the
  open-source projects of the fine-tune corpus. Held-out malware samples come from
  [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch). Windows API names for API-hash
  identification come from [Wine](https://gitlab.winehq.org/wine/wine)'s `.spec` files (LGPL-2.1+,
  names only); [VX-API](https://github.com/vxunderground/VX-API) (MIT) shaped several malware rules.

[CREDITS.md](CREDITS.md) lists every dependency with its license, link and the files that use it.
None of their code is vendored in this repository.

## License

Apache-2.0; see [LICENSE](LICENSE).

---

*Live free or die.*
