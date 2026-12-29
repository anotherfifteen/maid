# Command-line reference

```
maid run       dissect a binary until the coverage rule is met
maid board     show the kanban board and coverage
maid thread    show one task's thread
maid worker    run one extra worker process against an existing board
maid eval      dissect a stripped build and score it against the unstripped build
maid judgebench  measure the judge: plant false claims with valid citations in a run
maid gatebench   measure the validator and symbolic checks: mutate a run's true rule claims
maid accuracy  truth rate of kept claims: sample to grade, score, replay the gate
maid selfplay  grade claims automatically against a generated program's answer key
maid compare-agents  one agent against the multi-agent default: accuracy and inference cost
maid evidence  print one evidence record (reopen a citation)
maid payload   write the payloads a run decoded to files (for a separate maid run)
maid report    regenerate report.md and report.json
maid spec      compute what each function takes, returns, changes and calls, and what each option does
maid explain   have a model explain each option and the whole program from that (experimental)
maid serve     start a local model server (llama-server, or MLX on a Mac) if it fits in memory, under a cap
maid mcp       serve maid's tools over MCP (stdio)
maid xcheck    compare maid's reading with Capstone, LIEF, rizin and angr (memory safety off only)
```

`maid <command> --help` prints the same options, `maid --version` the version. A new user may
prefer the walk-through in [TUTORIAL.md](TUTORIAL.md).

`maid --max-memory GIB <command>` caps maid's own process (default 4 GiB, or
`$MAID_MAX_MEMORY`; 0 for no limit). A file that would need more stops maid with an error
(exit status 2) instead of exhausting the machine. It is not applied to `maid serve`, whose
server has its own cap. maid also refuses files with more than 16,384 sections or 2,000,000
symbols, and sweeps executable sections that overlap earlier code only once.

Every command that reads a sample or a run's database runs **confined** by default: in a second
maid process that sees only the system and Python folders, its input files (read-only) and its
output folder, with no network but the model server, no terminal and no keys
([CONFINE.md](CONFINE.md)). If this machine cannot confine it (no bubblewrap, user namespaces
off), nothing runs and maid says why. `maid --no-confine <command>` (or `MAID_NO_CONFINE=1`) runs
it unconfined, with a warning: only for files you trust, or inside a disposable VM. `maid doctor`
shows whether confinement works here. With `maid mcp`, binaries are readable only under the
folders in `$MAID_MCP_ROOTS` (default: the folder the server starts in, unless that holds your home
folder). Output folders and links maid refuses are listed in
[CONFINE.md](CONFINE.md#folders-an-analysis-may-write).

`maid --memory-safe on|off|off-flagged <command>` is the memory-safe switch (default `on`, or
`$MAID_MEMORY_SAFE`). maid is aimed to be memory safe; `off` lets the optional C/C++ backends you
installed (`pip install 'maid[unsafe]'`: Capstone, LIEF, rizin, angr, Unicorn, z3) read the sample,
which can render it unsafe for analysis purposes. It asks for your code on the terminal (or uses a
`maid grant memory-safe-off`), prints a warning, and the report says so. With `off`, a sample maid
flags as malware keeps the memory-safe paths; `off-flagged` lifts that too (use a VM). What each
backend does: z3 proves or refutes the symbolic checks' facts, Unicorn carries `--emulate` past
instructions maid's interpreter does not model, and the rest feed `maid xcheck`
(docs/DECISIONS.md, "Memory-safe switch").

## maid xcheck

```
maid --memory-safe off xcheck FILE [--backend lief|capstone|rizin|angr ...] [--json]
```

Compares maid's reading of FILE with the installed C/C++ tools: sections, imports and entry point
against LIEF, every function's decode against Capstone, and maid's function list against rizin's
(`aaa; aflj`, needs the `rizin` program) and angr's CFGFast. It lists disagreements as leads to
check, not verdicts. Refused while memory safety is on.

## maid run

```bash
maid run BINARY [--out DIR] [--db FILE] [model options] [--workers ROLE=N,...] [--timeout S]
                [--procs N] [--resume [--retry-blocked]] [--decompiled FILE] [--emulate] [--quiet]
                [--guesses show|hide]
```

BINARY may be a password-protected sample ZIP (see `maid bench`): the sample is read into
memory, never written out.

Dissects BINARY and writes `DIR/maid.db`, `DIR/report.md`, `DIR/report.json` and
`DIR/evidence/`. It prints how many functions are verified, interpreted, accounted for and
unresolved, and how many call sites have a target decided at run time; `complete` means every
part passed review, not that every behaviour is understood (see "What maid knows" in the report).
The exit status is 0 when the run is `complete`, 1 when it is `stalled` or
`timeout`, and 2 when the file cannot be read.

| Option | Meaning |
|---|---|
| `--out DIR` | output directory (default `maid-out`) |
| `--db FILE` | board database (default `DIR/maid.db`); an existing one is refused unless `--resume` or `--force` |
| `--force` | replace an earlier run in the same database |
| `--workers ROLE=N,...` | workers per role, e.g. `function=4,verify=2`. Roles: triage, disasm, strings, function, verify. Without it, maid matches the model server's slot count |
| `--procs N` | start N extra function workers as separate processes (`maid worker`), so the rules use more than one CPU core. Each process loads and sweeps the file itself and runs under its own `--max-memory`; local model servers only, since a worker process cannot ask for the remote-endpoint grant. Stopped with the run |
| `--timeout S` | stop after S seconds with status `timeout` |
| `--resume` | continue an existing board: checks it belongs to the same binary, takes back every task and review a killed run held, keeps all done work |
| `--retry-blocked` | with `--resume`: give blocked tasks a fresh set of attempts |
| `--emulate` | also interpret each decode loop in maid's confined Python model of x86 (`decode.emulate`, see [TOOLS.md](TOOLS.md)) to see what it writes. A user-only action (`emulate-code`): maid asks for a code on this terminal, or uses a `maid grant emulate-code`. It holds for this invocation only; `--resume` without it runs without emulation |
| `--claims plain` | experimental, off by default: for functions and their parts the writer is asked for one checked fact per claim, in at most 20 words, with no purposes and no guess words. Measured once, with pseudo-C in both arms: 101 of 120 claims true against 90 of 120, +9 points with an interval that touches 0, and more true claims in the reports. Not yet confirmed on unread tools (docs/ACCURACY.md, plain claims) |
| `--claims picked` | experimental, off by default: `--claims plain`, and each function task and each part of a long function also gets a `facts.view` record, one line per call or returned constant with what code computed about it: the values the call receives, the branch outcome every path to it takes, the outcome that leads to the constant. Before it writes, the writer is asked once which of those lines to state, by address, and code writes each claim from its line; for a condition, a call's arguments or a return value it is told to write none of its own. The report marks such a claim "written by code from a computed fact the model picked", and it is not sent to the judge. 64-bit x86 only. Not measured yet (docs/ACCURACY.md, the target) |
| `--facts more` | experimental, off by default: the code a task reads also carries computed notes: what a C-library constant means where it is used (errno, signals, descriptors, `open` flags, file types, character classes), which argument registers a function reads, that a function never returns or that a jump is a tail call, whether there is a loop, and what a fixed address holds. Not measured yet (docs/ACCURACY.md) |
| `--decompiled FILE` | a decompiler export used as extra evidence: function tasks read the function's pseudo-C first, next to its disassembly. A part of a long function reads the C lines that belong to it, and the decompiler's names are rewritten to maid's addresses (`FUN_00105c40` becomes `sub_5c40`). Make one with `python3 integrations/ghidra/maid_decompile.py BINARY --out FILE` (needs Ghidra: set `GHIDRA_INSTALL_DIR`; exit 2 when Ghidra or Java is missing, 3 when Ghidra fails, and no file is written then), or from the Ghidra GUI with `maid_export_decompiled.py`. With the 9B this made claims less often true in the one blind test (72.5% against 80.8% on ten tools, [ACCURACY.md](ACCURACY.md)): use it to read the C beside a report, not to raise accuracy |
| `--guesses show\|hide` | what the report does with the model's claims it does not list as facts (see below). `show`, the default, prints them under each task after the facts. `hide` leaves them out of `report.md` and `report-model.md`; they are always in `report-guesses.md` and `report.json`. The run remembers the choice, and `maid report --guesses` changes it for one rewrite |
| `--lease S` | seconds before a silent worker's task is taken back (default 120) |
| `--quiet` | only the final status lines |
| `--agents single\|multi` | `single` (default): one agent (role `solo`) does every task; the validator, the computed checks and the judge review it. `multi`: role workers in parallel, with the same review; takes `--workers` and `--procs`. One agent kept more true claims in less time than the team ([ABLATION.md](ABLATION.md)). Also on `maid eval` |

### Model options

These apply to `run`, `eval` and `worker`.

| Option | Meaning |
|---|---|
| `--model heuristic` | the default: rules only, no model needed |
| `--model openai` | use an OpenAI-compatible server (llama-server, Magnitude, vLLM, SGLang) |
| `--endpoint URL` | the server (default `$MAID_ENDPOINT` or `http://127.0.0.1:8080/v1`). `magnitude` is short for Magnitude's local API, `http://127.0.0.1:10100/inference/v1`. Naming a server here asks for its model, so `--model openai` need not be added |
| `--model-name NAME` | model name sent to the server (default `$MAID_MODEL` or `qwen3.5-9b`; `qwen3.5-4b` is faster and needs less memory). When you name none and a server that takes only its own ids (Magnitude, LM Studio, Ollama; not llama-server, which answers under any name) lists its models without that one, maid uses the model it serves, or stops with the list if there are several |
| `--judge off\|interpretive\|all` | the entailment check in review. Default: `interpretive` (the model's own interpretive claims) with a real model, `off` without |
| `--strict` | same as `--judge all` |
| `--judge-endpoint URL`, `--judge-model-name NAME` | a second model that judges, so the author never grades itself |
| `--provider local\|anthropic\|openai` | where the model runs (default local, or `$MAID_PROVIDER`). A hosted provider implies `--model openai`, its own endpoint and default model, and sends the binary's contents off the machine after a warning and your confirmation; see docs/MODELS.md |
| `--judge-provider local\|anthropic\|openai` | run the judge on another provider than the author (`$MAID_JUDGE_PROVIDER`) |
| `--synth-provider local\|anthropic\|openai` | provider of the big-model pass (`--synth-endpoint`) |
| `--effort low\|medium\|high\|xhigh\|max` | hosted providers: how much the model thinks (default medium, or `$MAID_EFFORT`) |
| `--max-usd N` | hosted providers: the most a run may cost (default 25, or `$MAID_MAX_USD`), counted outside the confined analysis at list prices; at the limit the rest of the run uses the rules alone. Not applied with `--no-confine` or to a ChatGPT plan |
| `--synth-endpoint URL`, `--synth-model-name NAME` | the big-model pass: a larger model writes the final summary (the rollup) only, still bound by the validator. Off unless given; every run needs your confirmation (`maid grant big-model-pass`) |
| `--symbolic on\|off` | check the model's claims about constants, arithmetic, branches, pointers and loop direction by symbolic execution of the code, before the judge; refuted claims are struck with the counter-evidence, fully checked ones skip the judge (default `on`). See [SYMBOLIC.md](SYMBOLIC.md) |
| `--model-seed N` | the author's sampling seed (default 1), recorded in the model pin; a second seed repeats a measurement against run-to-run variance |
| `--reason-first`, `--no-reason-first` | on by default: the author writes its reasoning in plain text, then a second call turns it into the JSON step (one more call per step; measured in [ACCURACY.md](ACCURACY.md), iteration 12). A hosted provider reasons by itself and skips it. A replay follows its recording |
| `--fallback-endpoint URL`, `--fallback-model-name NAME` | a server used while the main one is unavailable (for example a 4B on the CPU) |
| `--record-dir DIR` | append every model request and reply to `DIR/<pid>.jsonl`; fine-tuning data ([FINETUNE.md](FINETUNE.md)). The files hold the sample's text |
| `--replay-dir DIR` | answer every model request from the recording in `DIR` (made with `--record-dir`) instead of a server: a recorded run goes through today's validator, checks, review and report with no model. A request is matched by its messages, else by the same step of the same task; one the recording lacks counts as a bad reply (`replaymodel.py`) |
| `--judge-style code\|cited` | `code` (default): the judge reads the whole function, answers yes or no, and maid uses how sure it is. Needs a local server that returns token probabilities, as llama-server does; with any other the judge falls back to `cited`: the cited lines, a written reason, a verdict. `$MAID_JUDGE_STYLE` sets the default ([ACCURACY.md](ACCURACY.md), iteration 10) |
| `--values on\|off` | `on`: each function task also gets a `values.view` record computed by symbolic execution: what each call receives and where the value comes from, which stack buffers are written, what the function returns (`values.py`). Each part of a long function gets one too: which branches lead into the part, what registers hold at its first instruction on every path, its branches as conditions, what its calls receive. Default `on` with a local model, `off` with the rules or a hosted provider; a replay follows its recording. Measured together with `--reason-first` ([ACCURACY.md](ACCURACY.md), iteration 12) |
| `--limits small\|large` | The sizes that fit the model (`limits.py`). `small` (default) is what a 9B with 16K tokens of context holds: 16,000 characters of evidence a prompt, 4 model claims a task, long functions read in parts of 128 instructions, 16,000 characters of evidence a judge call. `large` is for a model served with 64K tokens of context or more: 96,000 characters, 8 claims, parts of 768 instructions, 96,000 characters. `large` is sized by arithmetic, not yet by a graded run. Stored on the board, so every worker uses the same values and `--resume` keeps them. `$MAID_LIMITS` sets the default |
| `--prompt-chars N`, `--max-claims N`, `--part-insns N`, `--judge-chars N` | One limit each, over `--limits`. A part must fit the prompt whole: `--part-insns N` needs `--prompt-chars` of about 125 × N, and maid says so instead of showing part of a part. `--part-insns` cannot change on `--resume` (the parts are planned once). With limits other than the defaults, a run stops at the start when the model server states a context too small for them |
| `--judge-self allow\|refuse` | When no second model is named, the model that writes the claims also judges them. `allow` (default) runs, prints one line saying so and writes it in the report. `refuse` does not start such a run: name a judge (`--judge-endpoint`, `--judge-model-name`, `--judge-provider`) or pass `--judge off`. A larger writer does not make this safer: a model shares its blind spots with itself. `$MAID_JUDGE_SELF` sets the default |
| `--model-wait S` | how long tasks wait for an unavailable model before the run goes on with the rules alone (default 600) |
| `--skip-model-check` | start even when the model server does not answer; without it `maid run` checks the endpoint once and stops with an error |

## maid login, maid logout

```bash
maid login anthropic            # paste a key (hidden); saved to ~/.config/maid/credentials.json, mode 0600
maid login openai --key-stdin   # read it from standard input
maid login anthropic --console  # how to sign in to a Claude Console account (you run Anthropic's `ant auth login`)
maid login openai --chatgpt     # Sign in with ChatGPT in the browser (uses your ChatGPT plan)
maid login --status             # which key or sign-in maid would use (keys shown as ...last4)
maid logout openai
```

The environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) always wins over a saved key; if one is set,
`maid login` offers to save it. `--no-check` skips asking the provider whether it accepts the key.
A credentials file other users can read is refused. Claude subscription (Free, Pro, Max) sign-in is
not offered: Anthropic does not allow third-party tools to use it.

**Sign in with ChatGPT** (`--chatgpt`) is OpenAI's flow for open-source apps that run locally (a
preview in December 2026). It opens the browser, you approve maid, and `--provider openai` then
draws on your ChatGPT plan instead of API credit; the report counts those calls apart and gives
them no dollar cost. An API key, if set, wins. Tokens sit in the same 0600 file, are renewed
before they expire, and `maid logout openai` revokes them at OpenAI (`--chatgpt` or `--key` removes
only one). If the flow refuses maid's strict reply format, maid asks for JSON in words instead and
its own schema check still rejects any reply that breaks the format.

## maid frontier

```bash
maid frontier --estimate-only           # what it would run and cost; sends nothing
maid frontier                           # every arm that has a credential; asks before spending
maid frontier --arms claude,local+claude --programs combo --yes-spend-up-to 10   # unattended
```

The frontier baseline (a hosted model writes and judges every claim: arms `claude`, `gpt`) and the
big-model pass (the local 9B writes the claims, a hosted model writes the whole-program summary:
`local+claude`, `local+gpt`), the hybrid (the local model writes the claims, a hosted model judges
them and writes the summary: `hybrid-claude`, `hybrid-gpt`), next to the local model alone (`local`,
on `--local-endpoint`). It
runs only maid's own test programs: the four held-out programs (built from bench/heldout) and
combo. It takes no file argument, so nothing else can be sent. It prints an estimate per arm
(scaled from a measured local run, within about 2x) and asks before anything is sent; hosted runs
stop once the cost passes `--max-usd` (default: the high estimate). Results go to
`maid-frontier/<arm>/<program>/` and `maid-frontier/summary.md`: combo is graded at once against its
answer key, the held-out claims go to `claims.jsonl` for grading by hand with the arm names hidden.
Unattended runs need `maid grant remote-endpoint --for URL` per provider and `maid grant
big-model-pass` first: one of each covers the whole command, and without a terminal the command checks
for them before it starts and prints what to run when one is missing.

With a hosted writer (`--provider anthropic` or `openai`) the judge is off unless `--judge` asks for it:
on the held-out programs Claude's own claims were 98% true before review, and the judge (the same
model) struck 41 of them, 38 true (docs/DECISIONS.md). The validator, citations and symbolic checks
still run. When a provider's fallback model answers a request, the report's cost line names it.


Environment: `MAID_API_KEY`, `MAID_JUDGE_API_KEY` and `MAID_FALLBACK_API_KEY` are sent as
bearer tokens; `MAID_JUDGE_ENDPOINT`, `MAID_JUDGE_MODEL`, `MAID_FALLBACK_ENDPOINT` and
`MAID_FALLBACK_MODEL` set the matching options.

### Examples

```bash
maid run ./sample --out out                                   # offline
maid run ./sample --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-9b
maid run ./sample --model openai --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
maid run ./sample --model openai --fallback-endpoint http://127.0.0.1:8081/v1 --fallback-model-name qwen3.5-4b
maid run ./sample --db out/maid.db --out out --resume         # after a crash or reboot
```

## maid payload

```bash
maid payload --db out/maid.db [--out maid-payloads] [--binary FILE] [--emulate]
```

Writes each payload the run decoded (the `payload.scan` records: an XOR-, base64- or
zlib-encoded file inside a resource, the overlay or a data blob) to `--out/<sha256>.bin`. The
bytes are decoded again from the analysed file and the record's method and key, and checked
against the recorded sha256. The files are not marked executable; analyse one with its own
`maid run`. `--binary` gives the analysed file if it moved since the run.

Files that `decode.emulate` found (an embedded executable a Go loader decodes, say) are written
only with `--emulate`, which runs the confined interpreter again from the recorded start and
asks for your code as `maid run --emulate` does; the result must match the recorded sha256.

## maid board, maid thread, maid evidence, maid report

```bash
maid board --db out/maid.db [--limit N]     # tasks per state, then coverage as JSON
maid thread --db out/maid.db 42             # task 42: evidence, claims, rejections, reviews, errors
maid evidence --db out/maid.db ev:1a2b3c4d5e6f
maid report --db out/maid.db --out out      # rewrite report.md, report.json and story.md
maid report --db out/maid.db --out out --guesses hide   # the same, without the model's guesses
```

A claim marked **unsure** in the reports is one to check against the code first: the judge disputed it or
gave no verdict, or, with `--judge-style cited`, it says many things at once. The reason follows the mark
([ACCURACY.md](ACCURACY.md), iteration 9). One marked **sure** scored 0.85 or more when the judge read the whole
function; on 8 unread real tools 87 of 96 such claims were true, and 68 of 70 on generated test programs
(iteration 11). It is a rate, not a proof. A claim with neither mark is in between: 44 of 64 true on the same tools.
The rate is known for Qwen3.5-9B Q4_K_M, the default, so only a server that says it runs that file gets the mark; a report
by another model counts its high scores in one line instead.

**Facts and guesses.** Where that model judged the run, each task lists its facts first and, under a line that says
so, the model's guesses. A fact is a claim a rule wrote, one that code proved or the analyst confirmed, or a claim by
the model of at most 25 words that the judge scored 0.86 or more. Everything else the model wrote is a guess: it is
still shown and cited, not set in bold, and says why (its score, its length, or that the judge disputes it). The rule
was fixed before the test that measured it: on ten unread tools 45 of 47 such claims by the model were true, and 52
of 73 guesses ([ACCURACY.md](ACCURACY.md), "The report keeps facts and guesses apart"). So a fact of that kind is a
rate too, not a proof. `--guesses hide` gives a shorter report that is more often right and says less: on those tools
the facts held 45 of the 97 true claims. `report-guesses.md` has the guesses alone, whatever the setting.

## maid recheck

Re-checks a finished run's claims with this maid's validator and computed checks, without the
model. Every code verdict is stored in the run (table `checks`) under a key made of the claim, the
content of each evidence record it cites, the binary, the task, and the checking code (maid's
version plus a hash of the source of the validator, the computed checks and every module they
import). Review stores verdicts as it goes, so a recheck re-runs only the claims whose key is new:
after an upgrade that changed the checks, all of them; after one that did not, none; after an
edited or regenerated record, only the claims citing it.

What changed is recorded on the board and the report shows it: a kept claim that now fails is
struck (`struck_by: recheck`), and so is every claim that cites the note of a claim struck here; a
claim that code struck before and that now passes is restored; a kept claim whose check result
changed gets the new marks. The judge's labels are left as they were: recheck asks no model.

```bash
maid recheck --db out/maid.db              # re-check what changed; then `maid report` to rewrite the report
maid recheck --db out/maid.db --dry-run    # say what would change, write nothing
maid recheck --db out/maid.db --force      # check every claim again, ignoring stored verdicts
maid recheck --db out/maid.db --symbolic off --binary path/to/file
```

## maid explain

Experimental, and off in `maid run` until it is measured on programs nobody here has seen. A model reads the computed
description and writes what each command-line option does for the user, followed from where the program reads it to
what it changes, and a report on the whole program: what it is for, what it reads and writes, what can go wrong,
how main works and what its biggest functions do.

```bash
maid explain path/to/file --db out/maid.db --model openai --endpoint http://127.0.0.1:8080/v1   # a finished run
maid run path/to/file --option-paths on --program-report on --model openai ...                  # at the end of a new one
```

Each sentence cites the computed records and goes through the same validator as every claim. A sentence about an
option must name it and cite its path, and may not say that an option causes what happens without it. Then the judge
scores the sentence against the records, with every line it cites in view, and the report shows it from 0.85 up. A
hosted model gives no score, only yes or no, and the report says so beside each sentence. A guess is never shown. What
is held back is counted there, and kept with the reason in report.json, and so are options that have no part of their
own. No claim of the run changes.

`--option-paths off` or `--program-report off` leaves one part out. `--seconds` sets the time limit (default 3600, also
in `maid run`): no model call starts after it. Ctrl-C stops the same way, and what is done is kept. It takes one model
call for each option and part, and two for each sentence to judge.

## maid spec

Computes, without a model, how the program was built, what each function takes, returns, changes and calls (its contract) and what the
program's user meets: what each command-line option does, the messages, the exit statuses, the files, environment
variables and input formats it knows. `maid run` does this at its end (`--contracts off` leaves it out); this
command does it for any file, or adds it to an older run.

```bash
maid spec path/to/file                     # print it all
maid spec path/to/file --function sub_1200 # one function's contract (name or 0x address; repeatable)
maid spec path/to/file --db out/maid.db    # add it to a finished run; then `maid report`
```

How it was built has four parts, each line with what it rests on in brackets:

- the protections: random addresses, a stack that cannot run code, stack checks, a read-only import table, CET or CFG;
- the compiler, the linker or the language's own version, where they signed the file;
- the libraries inside the file with their versions, where the file says so itself (Rust crates, Go modules, zlib, OpenSSL and a few more). A library the
  program only links to isn't one of them;
- the build's own marks: build ID, debug file, source commit, signature.

What the file does not settle is "not known". The lines about what the system does with the file (its address, its stack, its import table) come from the headers the
system itself obeys. Everything else is what the file says about itself, and a file can lie: names, versions, dates and commits, and also whether its
code has stack checks. A signature is reported and not checked. This part works for programs and shared libraries of every format, 32-bit ones
too; of an object file it knows only the compiler.

Reading a contract: `argN` is the Nth argument, `dword[a]` the 4 bytes at address a, `f(x)` the result of that
call, `old x` what x held when it was read, before the function may have changed it. A byte or word is unsigned
unless the line says "signed byte"; for 4 and 8 bytes the operator says it (`<u`, `/u`, `>>u` are unsigned).
"only when" lists conditions every way to that line has passed. They are necessary, not always enough:
others may be missing where maid could not put them in words. A result that a loop made is given as the value it has
when the loop is left, and in brackets what that is where the code proves it: "(1 for each time round the loop at 0x…)",
"(the sum of dword[v1] over the arg2 times round the loop at 0x…)", "(the first for which byte[v1] == 0)". "before the
last" means that the time round in which the loop is left is not in it. The last line says for which of inputs, outputs and
effects nothing was left out. Limits: x86-64 only; not Go, which passes arguments its own way; a function that
returns two registers at once shows the first; at most two minutes (`--seconds`), the biggest functions last.

The options end with those the program's own help names and no line explains, and the summary counts them: "of the 22
options the program's help names: 20". An option whose test was found and nothing else says "a branch tests for it;
what it sets or runs was not found".

Three checks come before a line is shown: the contract must fit single paths walked through the function by
another method (of mistakes planted in real tools' contracts, this finds about half), the record must be stored
whole, and the line must pass the validator claims pass. What fails is left out and counted in the coverage table
as a mistake in maid's rules.

## maid compare

Runs a function of the program and your C version of it on the same inputs, both in maid's Python model of x86, and
compares what they return, write and call, bit for bit. Nothing runs on the processor. Off unless you type it, and it is a
user-only action (`emulate-code`): maid asks for a code on this terminal, once per command. Needs gcc or clang.

```bash
maid compare prog rebuilt.c sub_401a30               # the C function has the original's name
maid compare prog rebuilt.c 0x401a30 --name parse    # the C function is called parse
maid compare prog rebuilt.c sub_401a30 sub_401b00 --db out/maid.db   # keep the results; then `maid report`
maid compare prog rebuilt.c sub_401a30 --seconds 120 --json          # more time a function (default 30); JSON
```

A difference comes with the input that shows it. **Verified by execution** means that every way through both was run or shown
impossible and that the results are equal for all inputs, not only for the ones tried. When some way was not covered the
answer is "no difference found, not verified", with the reasons. **May differ** means that there is a difference, but a compiler or a library result that
never happens could be behind it, and says which. The exit status is 0 when every function is verified, 1 when one
differs or may differ, 2 for a mistake in the command or a function or C that can't be used (the others are still compared), 3 when the action was refused, and
5 otherwise. What the mark rests on, and the C that is accepted:
[COMPARE.md](COMPARE.md). Limits: x86-64 ELF and Mach-O, not Go.

## maid story

Tells a run as a timeline: from the entry point down through the verified calls, each step one
verified claim with links to its evidence, tagged with what it does (anti-analysis, decoding,
network, running programs, ending the program ...). "At a glance" lists those tags in the order
the story first reaches them, which for malware is the attack chain. `maid run` and `maid report`
write `story.md` and `story.json` beside the report; this command writes them on their own.

```bash
maid story --db out/maid.db --out out      # story.md, story.json, evidence/
```

## maid diff

Compares two builds of a program (a patch) or two samples of one family. Each side is a
finished run's `maid.db` or a binary; a binary is dissected first into `OUT/old` or `OUT/new`
with the model options given (the rules alone by default). A complete run of the same file there
is reused, and an unfinished one (timed out, stalled, interrupted) is resumed.

```bash
maid diff ./app-1.0 ./app-1.1 --out diff                       # offline, the rules alone
maid diff old/maid.db new/maid.db --out diff                   # two runs you already have
maid diff ./v1 ./v2 --model openai --model-name qwen3.5-4b     # both sides with a model
```

`diff.md` and `diff.json` list functions as changed, same code with new data, added, removed or
identical, how each pair was matched and how similar it is, the claims only one side supports,
the instructions that differ, and the binary-wide claims (imports, strings, sections) only one
side makes. Every line cites its side (`old` or `new`), and `evidence/old/` and `evidence/new/`
hold the cited records. `--workers`, `--timeout` and the model options are those of `maid run`.

## maid worker

Adds a worker process to a board that a `maid run` is already working on. Workers share the
board through the SQLite file.

```bash
maid worker --db out/maid.db --binary ./sample --role function [--name NAME] [model options]
```

The worker refuses a board made for another file (the sha256 must match), and BINARY may be a
sample ZIP as for `maid run`. `maid run --procs N` starts these for you.

## maid eval

Runs maid on a stripped build and scores it against the same build with symbols:

```bash
gcc -O2 -o prog prog.c && cp prog prog.stripped && strip prog.stripped
maid eval prog.stripped prog [--out DIR] [model options]
maid eval prog.stripped prog --db DIR/maid.db       # score an existing run
```

It prints function-boundary precision and recall, exact ranges, call-graph recall, accepted,
rejected and dropped claims, citation validity, model steps and reworked tasks.

Citation validity means the quotes were found and the names and addresses grounded, not that
the claims are true. The rules build their claims from the lines they cite, so in a rules-only
run it is 1.0 by construction; `model_quote_validity` counts the model's claims alone. To
measure truth, `--sample-claims FILE [--sample-size 100]` writes a random sample of accepted
model claims with their cited lines, as a checklist to mark by hand or with a larger model and
the source.

## maid bench

A static malware benchmark. Put the sample ZIPs, as malware repositories serve them
(password-protected, password `infected`, WinZip AES or ZipCrypto), unopened in a folder:

```bash
maid bench ~/maid-samples --family lumma [--families FILE] [--control PATH] [--out DIR] [--timeout S] [--workers ROLE=N,...] [model options]
```

Each sample is read out of its ZIP into memory and dissected like any binary; it is never
written to disk and never run. `maid run sample.zip` works the same way for one sample. The
report is scored against what public write-ups say the family does (`src/maid/data/families.json`, shipped with the package:
one pattern per trait, each with its source); `--family` names the family when the file names
(usually sha256 hashes) do not. `DIR/bench.md` has one row per sample: status, time,
functions, whether maid found it packed or carrying an encrypted payload (a loader), traits
found, and rejected claims; then each trait, found or missed, with the claim that matched.

Write-ups describe the stealer itself, and samples are often its loader. When the "packed or
loader" column says True, the stealer's own traits (C2 encryption, browser theft) are expected
misses: they are in the payload, which static analysis cannot read without running it.

`--control PATH` (repeatable; a file or a folder) adds clean programs that use the same APIs,
such as curl or a browser helper. They are scored against every family's traits, and
`bench.md` lists each match under "Clean controls": every one is a false positive of the
pattern scoring, so read the trait counts with that number beside them.

Keep samples outside the repository (`.gitignore` refuses `*.zip`, and `maid-bench/`).

## maid judgebench

```
maid judgebench out/maid.db --model openai --endpoint http://127.0.0.1:8081/v1 [--judge-endpoint URL] [--limit 200] [--seed 1] [--json FILE]
```

Measures the judge. From a finished run's accepted claims it makes false copies with one fact
changed (an algorithm named for another, reads for writes, the argument register, "returns" for
"does not return", a count), keeps only those that still pass the validator, and asks the judge
about each, true and false. It prints the catch rate per kind of change and how many true claims
the judge disputed. The validator cannot see these errors, so this is the number that says
whether the model half of verification works. Nothing leaves the machine unless an endpoint is
remote, which needs a grant as usual.

## maid gatebench

```
maid gatebench --db out/maid.db [--binary FILE] [--seed 1] [--show 3] [--json]
```

Measures the code-side gate without a model. It takes the rules' accepted claims of a finished run,
which are read off the code, changes one fact in each (an address, a called function, a string, a
name, which address goes with which callee, a count) and asks the validator again with the same
citations; with `--binary`, a mutant the validator passes also goes to the symbolic checks. A mutant
that survives is a false claim the gate would keep. Prints the catch rate per kind of mutation and
the first `--show` survivors of each. `maid judgebench` is the same question for the judge.

## maid accuracy

```
maid accuracy sheet --db run/maid.db --out claims.jsonl [--size 100] [--seed 1] [--known BANK.jsonl ...]
maid accuracy sheet --blind --runs ARM/PROGRAM/maid.db ... --out sheet.jsonl [--size 12]   # marks and arms go to sheet.key.json
maid accuracy score sheet.jsonl --key sheet.key.json       # each arm's rate, and the target
maid accuracy score claims.jsonl [--label TEXT] [--json] [--log docs/ACCURACY.md --log-model M --log-binary B]
maid accuracy replay BANK.jsonl --db RUN.db [--binary FILE] [--out FILE] [model options]
maid accuracy compare REPLAYED.jsonl [--field kept] [--other-field replay_kept]   # two gates, same claims
maid accuracy compare RUN-A.jsonl --other RUN-B.jsonl [--field kept]              # two graded runs
maid accuracy signals BANK.jsonl [--signal gate --signal shortness --signal score --signal signals.probe]
maid accuracy split BANK.jsonl --out PREFIX [--by function|program] [--test-share 0.5] [--seed 1]
maid accuracy graders MINE.jsonl --other THEIRS.jsonl
maid accuracy plan [--from-rate 0.85] [--to-rate 0.90] [--power 0.8] [--design-effect 1.4]
maid accuracy calibrate REPLAYED.jsonl ... --out calibration.json [--keep-mode claims|functions]
                        [--keep-target 0.9] [--keep-confidence 0.9] [--split 40,30,30]
```

The number that says whether the report can be believed: of the claims it keeps, how many are
true. `sheet` draws accepted model claims (kept and struck) as JSON lines to grade by hand, and
fills in verdicts a `--known` bank already has. `score` prints the truth rate of all sampled
claims, of the kept ones, and how many false and true claims the judge disputed;
`--log` appends a row to the results log. `replay` runs today's validator, and with a model
today's judge, on a graded bank against its run's evidence, so a change to the gate is measured
without a new run; it takes the model options. With `--binary`, the symbolic
checks run too (`--symbolic off` to leave them out), so
their effect is measured the same way; every row the gate scores gets `signals`, and with
`--calibration` (a file from `calibrate`, a measurement tool: runs no longer use it) a `score`
and the calibrated decision. See [ACCURACY.md](ACCURACY.md).

`calibrate` fits the combined claim score on replayed banks and computes its keep threshold:
functions are split into fit, calibration and test shares (`--split`, default 40,30,30), repeated
claim texts are dropped first, and the test share's numbers are printed next to what review alone
keeps. `--split 40,60,0` writes a file to ship once the test numbers are known. See
[CALIBRATION.md](CALIBRATION.md).

`score` and `replay` also print how sure each rate is: a Wilson interval, an interval from
resampling whole functions, the share of true claims kept, the share of functions whose kept
claims are all true, and the rate by kind, task and claim length (`--conf 0.95`). `compare` tells
whether a change is more than noise: on a replay's `--out` file it pairs each claim's two verdicts;
with `--other` it compares two runs (`--other-field` when the second file's kept field has
another name). `signals` gives the AUROC of each per-claim score and the kept truth rate at each
share of claims kept. `split` writes calibration and test halves that share no function and no
claim text. `graders` measures two gradings of the same claims against each other. `plan` says how
many graded claims a target needs.

## maid selfplay

```
maid selfplay gen --seed N --out DIR
maid selfplay grade --db RUN.db --truth FULL --spec SPEC.json [--out FILE] [--known BANK.jsonl ...]
                    [--max-unchecked 4] [--names-visible] [--label TEXT] [--json]
maid selfplay agree BANK.jsonl --db RUN.db --truth FULL --spec SPEC.json [--max-unchecked 4] [--json]
```

Grades claims without a person, for programs whose answer key is known. `gen` writes one
generated program (`prog.c`) and its spec (`spec.json`: each function's roles, algorithm,
arguments, callees and, for an interpreter, its opcodes). `grade` marks every accepted model claim
of a run true, false or open against `--truth` (the unstripped build) and `--spec`, and prints the
rates over the claims it decided. `--names-visible` says maid read a build with symbols, so names
in claims are functions. `agree` measures the grader against a hand-graded bank. The database is
opened read-only. The batch (many programs, many builds, `maid eval` on each) is
`bench/selfplay/selfplay.py`. See [SELFPLAY.md](SELFPLAY.md).

## maid compare-agents

```
maid compare-agents STRIPPED TRUTH [--out maid-agents] [--known BANK.jsonl ...] [--sample-size 100] [--seed 1] [--timeout S] [--force] [model options]
maid compare-agents STRIPPED TRUTH --out maid-agents --table
```

Dissects STRIPPED twice with the same model, as one agent (`--agents single`, the default) and as
the team of roles (`--agents multi`), into `OUT/single` and `OUT/multi`, and writes `OUT/agents.md` and
`OUT/agents.json`: wall time; model calls, tokens and seconds per purpose (author, summary,
judge), as the server reports them in `usage`; claims accepted, kept and struck; the four
statuses; and the structural scores of `maid eval` against TRUTH. Each run also gets a claim sheet
(`claims.jsonl`, as `maid accuracy sheet`, verdicts from `--known` banks filled in). Grade the
sheets, then `--table` rebuilds the table from the existing runs without running again, adding
the kept-claim truth rate, false and true claims struck, and tokens per kept true claim. An
existing run in OUT is reused unless `--force`. See [AGENTS.md](AGENTS.md).

Tokens come from the model server; a server that reports no `usage` leaves them at 0 while calls
and seconds are still counted. Usage is saved when the run ends (and by each `maid worker`
process when it stops): a run killed outright loses its count.

## maid serve

Starts a model server only if it fits in memory, and caps it so a runaway server is the only
process the kernel can kill. See [MODELS.md](MODELS.md).

```bash
maid serve MODEL.gguf [--port 8080] [--gpu | --cpu] [--ctx 16384] [--parallel 1] [--kv-type f16]
                      [--cache-ram 512] [--server PATH] [--allow-second] [--dry-run] [-- extra llama-server args]
maid serve MODEL_DIR --engine mlx [--port 8080] [--ctx 16384] [--allow-second] [--dry-run]
```

| Option | Meaning |
|---|---|
| `--engine llama\|mlx` | `llama` (default): llama.cpp's llama-server with a GGUF file. `mlx`: maid's own MLX server (`python -m maidmlx`) with an MLX model folder, on Apple Silicon only; it enforces the JSON schema like llama-server (`pip install 'maid[mlx]'`) |
| `--gpu` (default) | all layers on the GPU (`-ngl 99`) |
| `--cpu` | weights in system RAM (`-ngl 0`), counted against the budget |
| `--ctx N` | context size per slot (default 16384; maid's prompts are about 8K tokens) |
| `--parallel N` | server slots (default 1). Each keeps `--ctx`, so the server gets ctx × N and the KV cache grows with it. maid's workers send requests together, and generation is bound by memory bandwidth, so slots decoded together give more tokens a second in total (RX 7600, 9B: 46 → 146 with 4) while each request runs a little slower |
| `--kv-type f16\|q8_0` | KV cache type; `q8_0` takes about half the memory (room for more slots) at no measured speed cost |
| `--cache-ram MiB` | llama-server's host prompt cache (default 512; llama-server's own default is 8192) |
| `--server PATH` | the llama-server binary (or `$MAID_LLAMA_SERVER`, or the one on PATH) |
| `--allow-second` | allow a CPU model while another llama-server holds one in RAM |
| `--dry-run` | print the plan and the command, start nothing |

It exits with status 2 and a reason when the server would not fit. `--allow-second`, a
larger `--cache-ram`, another `--server` binary or extra arguments go beyond the default plan:
maid asks you on the terminal first (see `maid grant`), and exits with status 3 if you do not
confirm.

## maid kb

The local knowledge base of functions maid has seen before:

```bash
maid kb add /usr/lib/libz.so.1 --library zlib --lib-version 1.3.1   # every named function
maid kb learn SAMPLE --run maid-out/maid.db                         # a finished run's verified identities
maid kb pack                                                        # library packs: rust, cxx, c (or all)
maid kb stats                                                       # what is in it, the revision, held-out programs
maid kb log | verify | conflicts                                    # its history; is it intact; where it disagrees
maid kb undo r12                                                    # take one change back
maid kb forget SHA256                                               # everything read in one file
maid kb holdout PROGRAM                                             # never learn from a program used to test maid
maid kb add ... --kb FILE                                           # another KB file
```

`maid kb pack [rust|cxx|c|all]` compiles maid's own small driver programs with your `rustc`,
`g++` and `gcc` (static where it can), keeping symbols, and adds every library function of each
build: Rust std, libstdc++, glibc. In a run, functions that match a pack become `library` tasks
(rules only) instead of function tasks, so the model reads the program's own code: a stripped
Rust probe goes from 573 function tasks to 38, a static C++ binary from 4,694 to 103 (and its
rules-only run from 11 minutes to 38 seconds). Library code differs between toolchain versions,
so a pack matches binaries of your toolchain best; for others, `maid kb add` a build with
symbols of the right version (one with its full symbol table: most installed libraries are stripped of
it, and then a function that uses a table is only similar). MSVC's static runtime has no pack (no MSVC here): add an MSVC
build with symbols. Nothing of the sample is compiled or run.

The KB lives at `~/.local/share/maid/kb.sqlite` (or `$MAID_KB`). Every func task looks its
function up. There are two kinds of match, because code that looks alike often does something else
(`encrypt` and `decrypt`):

- **same**: every instruction, constant, string and table is equal, and so is everything the function
  calls, and the symbols of the known build confirm where its tables end. The rules then state "`sub_x` is the same code as `crc32_z` from zlib in the knowledge base" as
  an identity. When several names share the code, the claim gives them all.
- **similar**: the normalised code and what the function touches (imports, constants, strings) are each
  0.75 or more alike. This is a lead: "may be a version of `crc32_z`", a hypothesis that backs nothing.

Anything weaker is not shown. A match backs nothing either when the file contradicts it (its own symbol, or
the constants of another algorithm), when you marked the name wrong on that code, when more than three names
share the code, or when the entry does not say where it came from. What a finished run found
(`kb learn`) is shown to a later run as an earlier finding and never names a function by itself.

Only this command adds entries: not a model, not MCP, not a run on its own, so a sample cannot plant
entries for the next one. Your verdicts on claims reach it through `maid feedback` (below), which asks for
your confirmation.

**Where a fact came from.** Each one records the file it was read in (sha256, address), the command,
maid's version and commit, a hash of the code that checked it, and for `kb learn` the run, its models and a hash of
each piece of evidence. Each change is a numbered revision. A run reads one revision from start to end and the report
names it, so what you teach the KB meanwhile does not change a run under way. `kb verify` finds an accidental or
partial edit of the file; someone who can write the file can also write a new history.

`kb learn` leaves out what the run took from the KB, what you marked wrong, what is not found again in the
file, and what disagrees with a stored fact; it says how many of each.

**Measuring maid.** `maid bench`, `maid eval` and `maid compare-agents` read no KB unless you name one with
`--kb FILE`, and do not grade a run whose KB held the program under test or another build of it. `maid accuracy sheet`
leaves out claims about functions the KB had earlier findings on. `maid run --kb off` runs without it.
`kb holdout` retires what is known of a program and refuses it, and other builds of it, from then on.

An older KB file is read as it is: its entries count as similar until you run the same `maid kb add` or
`maid kb pack` again, which replaces them.

## maid feedback

Your verdicts on a run's claims, fed back into the report, the knowledge base and the
accuracy grades:

```bash
maid feedback list --db maid-out/maid.db [--task 12]          # claims with their IDs (c:...)
maid feedback mark c:1a2b3c4d5e6f wrong --db maid-out/maid.db \
    --why "it reads argv, not a file" --correct "It parses the command line." --name parse_args
maid feedback mark c:1a2b3c4d5e6f right --db maid-out/maid.db [--name crc32_z]
maid feedback import maid-out/report.verdicts.jsonl --db maid-out/maid.db   # written by Ghidra
maid feedback pending --db maid-out/maid.db                   # proposed over MCP, not applied yet
maid feedback accept --db maid-out/maid.db [--ids 3,4]        # apply them
maid feedback drop --db maid-out/maid.db [--ids 5]            # discard them
maid feedback export --db maid-out/maid.db --out graded.jsonl # an accuracy bank of your verdicts
maid report --db maid-out/maid.db                             # the report with your verdicts
```

`mark`, `import` and `accept` show the verdicts and then ask for a six-digit code on this
terminal (the user-only action `analyst-verdict`; `maid grant analyst-verdict` allows one batch
without a terminal). Over MCP, `maid_propose_verdict` only queues a verdict as pending: the
client is a model that may have read the sample. A wrong claim moves to the report's struck
claims; a right one that the judge disputed comes back; `--correct`
becomes a claim of its own, citing an `analyst.verdict` record with what you wrote; `--name`
gives the function its real name. With the analysed file at hand (`--binary`, or the path the
run recorded if the file there is unchanged), verdicts on functions also go to the knowledge
base (`--kb`, default `~/.local/share/maid/kb.sqlite`), unless the program is held out: a later run
of any binary with the same or similar code sees them, and the name you gave. On the same code a claim you
marked wrong is not made again. `maid accuracy sheet` takes your verdicts as
grades. In Ghidra, Tools > maid > Mark claim writes the verdict file
([integrations/ghidra/README.md](../integrations/ghidra/README.md)).

## maid grant, maid audit

```bash
maid grant ACTION      # allow one use of a user-only action, within 15 minutes
maid grant remote-endpoint --for https://host/v1   # an endpoint grant names its URL
maid grant remote-endpoint --for https://host/v1 --uses 200 --minutes 720   # one code, a batch of runs
maid audit             # check the audit log of user-only actions
```

Some actions belong to you alone: `execute-sample`, `emulate-code`, `sandbox-enable`, `live-detonation`, `register-drill`, `memory-limits`,
`big-model-pass`, `delete-data`, `ghidra-script`, `remote-endpoint`, `analyst-verdict` and `trust-target`
(`maid trust add`, confirmed where it is used and never granted ahead). When maid needs one it
shows a six-digit code on the controlling terminal and waits for you to type it; a model, a
script or a pipe on stdin cannot answer. For a run without a terminal (the MCP server, a
scheduled job), run `maid grant ACTION` on a terminal first: it makes one signed grant for one
use. Every request, grant, use and refusal goes to an append-only, hash-chained log
(`~/.local/state/maid/audit.log`, or `$MAID_STATE_DIR`); `maid audit` reports any edited or
removed line. Model endpoints that are not on this machine (`--endpoint`, `--judge-endpoint`,
`--fallback-endpoint`) count as `remote-endpoint`, and its grant is for that one URL (`--for`):
a grant for one server does not allow another. An endpoint is local only when every address its
host resolves to is loopback, so `x.localhost` pointing elsewhere still needs your grant; maid
refuses a model server's redirect. Grants and log appends hold a lock, so two processes cannot
spend one grant or fork the chain, and `audit.head` records the newest entry, so a log cut short
at the end shows too.

## maid trust, maid trace

```bash
maid trust add ./mytool          # you know this program: type the code shown to mark this exact file trusted
maid trust check ./mytool        # would --no-risky run it, and if not, why
maid trust list | maid trust remove ./mytool
maid trust add ./mytool --note "my own build of zlib's minigzip"   # kept with the record
maid trace ./mytool --no-risky --trace-runs runs.json --trace-timeout 20 --out trace.json
maid run ./mytool --no-risky --trace-runs runs.json --trace-evidence on
```

Every analysis has a **risky or unknown software** switch, on by default (`--risky`): the program is
never run. `--no-risky` asks maid to run it, confined (no network, its own user, PID and mount
namespaces, a temporary folder, memory/CPU/file limits, a timeout), and check claims against what it
did. That happens only for a file you marked with `maid trust add` (a code typed on the terminal,
bound to the file's sha256) and that shows no sign of malware: a hash on a malware list, a file in
the malware pool, a sample read from an archive, or debugger or VM checks in maid's triage refuse it
whatever you trusted. `--trace-runs` gives the runs (a JSON list of `{"args", "stdin", "files"}`),
`--trace-timeout` the seconds each may take, and `--trace-evidence on` shows the writer what each
function did and asks for claims a run can test (off by default until measured). Details, limits
and numbers: [TRACE.md](TRACE.md).

## maid doctor

```
maid doctor
```

Lists the Python and dependency versions, which helper programs are on the PATH
(`llama-server`, `gcc`, `clang`, `upx`), whether the state folder and grant key are private to
you, and whether the audit chain is intact. It starts and sends nothing. It exits 1 when
something must be fixed (a missing dependency, a state folder others can open, a broken audit
log); a missing helper program is only a warning. It also lists the optional C/C++ backends
(installed or not; never imported) used only with `--memory-safe off`.

## maid connect

```
maid connect hermes [--roots DIR ...] [--endpoint URL] [--model-name NAME] [--config FILE] [--write]
maid connect magnitude [--endpoint URL] [--model-name NAME] [--probe]
```

`maid connect hermes` makes maid a set of tools in [Hermes Agent](https://hermes-agent.nousresearch.com).
It prints the `mcp_servers` entry for Hermes' config, and with `--write` puts it into
`~/.hermes/config.yaml` (`$HERMES_HOME` and `--config` name another), replacing an earlier `maid`
entry and leaving every other line as it was. The file as it was is kept beside it as
`config.yaml.maid-backup`. `--write` also copies maid's skill, the steps an agent should follow, into
Hermes' skills folder. `--roots` are the folders the server may open programs from (default
`~/maid-samples`, created by `--write`); your home folder is refused. `--endpoint` names a model server
on this machine for `maid_dissect`, with `--model-name` for the model. Without it `maid_dissect` runs
the rules alone. More in [MCP.md](MCP.md#hermes-agent).

`maid connect magnitude` looks for [Magnitude](https://docs.magnitude.dev)'s local API, lists the
models it serves and prints the command line for a run on one. `--probe` asks the model one small
question (which loads it) and reports whether replies are held to a JSON schema by the server or asked
for in words and checked by maid, whether the server gives token probabilities (the whole-code judge and
the sure marks need them), whether it counts tokens, and its context size. More in
[MODELS.md](MODELS.md#magnitude).

## maid mcp

Serves maid over MCP on stdio. See [MCP.md](MCP.md).

## maid sandbox

The dynamic-analysis sandbox (docs/SANDBOX.md). maid never runs a program itself: it checks a
program against every gate, writes a capped job for the detonation host, and later reads the
host's results bundle as hostile input in a confined child process.

```bash
maid sandbox status                    # what is accepted now: drills only, or live samples too
maid sandbox register-drill ./hello    # add a benign drill you built (asks on the terminal)
maid grant execute-sample --for SHA256 # one send of that one program, for a run without a terminal
maid sandbox send ./hello --out /dev/sdX-exchange   # or --udp HOST:PORT on a test bench
maid sandbox ingest bundle.tar --db run.db          # store the results as dyn.* evidence
maid sandbox approve-live              # allow real samples (asks; lapses in 30 days)
maid sandbox revoke-live
maid sandbox enable-single-host        # single-host mode (asks); then send with
                                       # --single-host-i-accept-the-risk BATCH
maid sandbox disable-single-host
```

`send` options: `--env` picks one of the fixed guest environments, `--seconds` the run time
(at most 1800), `--repeats` how many times each frame goes out (a diode has no acknowledgements).
Until you approve live detonation only registered drills pass. A program with escape indicators
(hypervisor instructions, the VMware backdoor port, kernel or firmware reach, packed code maid
cannot see into) needs the bare-metal tier and is otherwise refused; in single-host mode it is
always refused. The host keeps its own switch: it refuses real samples unless its own config says
`live = true`.
