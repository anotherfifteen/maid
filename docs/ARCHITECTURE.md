# Architecture

maid dissects one binary at a time. A coordinator splits the binary into small tasks on a
kanban board, workers with fixed roles do the tasks, a verifier checks every result, and the
run stops only when a coverage rule written in code says everything has been explained. Each
claim in the report cites tool output that code has checked.

Three ideas shape the design:

1. **Tools think, the model interprets.** Disassembly, call graphs, branch conditions,
   strings, structure fields and signatures are computed by code. The rules write every
   mechanical fact first. The model only adds interpretation (what a function is for, what a
   branch means), and is shown the proven facts as evidence it can cite.
2. **Citations are data.** A claim is a JSON object with evidence IDs and exact quotes. Code
   checks every quote against the stored tool output before the claim is accepted.
3. **Small context by construction.** Each task carries about 4K tokens of evidence, so a
   4B or 9B model on a laptop or an 8 GB GPU is enough.

```
                 binary file
                     │
                     ▼
   ┌───────────── Binary (binary.py, macho.py, coff.py, inflate.py) ─────────────┐
   │ load PE/ELF/Mach-O/COFF, cut padding, sections, symbols, imports, decoding  │
   └──────────────────────────────────────────────────────────────────────────────┘
                     │
                     ▼
   Tools (tools.py) ──every call──► EvidenceStore (evidence.py, SQLite, ev:IDs)
                     │                         ▲
                     ▼                         │ quotes checked against
   Coordinator ──► Board (board.py) ◄──► Workers (worker.py) ──► Validator (validator.py)
   (coordinator.py)    kanban states          │  rules (heuristic.py)
                     │                        │  model (llm.py, agent.py)
                     ▼                        ▼
               Coverage (coverage.py)    Verifier (verify.py) + judge model
                     │
                     ▼
               Report (report.py): report.md (+ report-*.md), report.json, evidence/
               Story (story.py): story.md, story.json
```

## The binary

`Binary` (binary.py) loads the file and offers sections, symbols, imports, exports, address
reads and x86 decoding with iced-x86. Loaders: ELF (pyelftools), PE (pefile), Mach-O
(macho.py, thin and fat) and COFF objects (coff.py). Function starts come from symbols, unwind
and function-start tables (`.eh_frame`, `.pdata`, `LC_FUNCTION_STARTS`), call targets, code
and data pointers, relocations and Go's pclntab (gopclntab.py).

Files larger than the 256 MiB limit are read in blocks by inflate.py. Runs of one repeated
byte of 8 MiB or more are padding; the file is loaded up to the padding, and any content after
it (up to 32 MiB) is kept as "islands". The sha256 is always of the whole file. See
[FORMATS.md](FORMATS.md).

## Evidence

Every tool call writes an append-only, content-addressed record: tool name, version,
arguments, the address range it covers, the text shown to the model, and a structured result.
Records are identified as `ev:` followed by 12 hex digits. The same call with the same inputs
gives the same ID. `maid evidence --db DB ev:...` prints a record. The report writes each
cited record to `evidence/` and links every citation to it. The tools are listed in
[TOOLS.md](TOOLS.md).

## The board

All state lives in one SQLite file: tasks, transitions, threads, evidence, inventory and
metadata.

```
 Backlog ──claim──► In progress ──submit──► Review ──approve──► Done
    ▲                   │                     │
    └── release / give back / lease expired ◄─┴── reject (with reasons, rework)
                        └──► Blocked (out of attempts or rework rounds)
```

- Every transition is a compare-and-set inside `BEGIN IMMEDIATE`, on the expected state and
  holder. A stale worker's write fails with `Conflict` instead of overwriting someone else's.
- `UNIQUE(kind, key)`: functions and regions are keyed by start address, so the same code is
  never two tasks.
- Leases: a worker heartbeats while it works. If it dies, the task returns to the Backlog when
  the lease expires.
- Four-eyes rule: a reviewer never reviews its own task.
- Dependencies: a task can be claimed only when its dependencies are Done.
- Bounded retries: 3 attempts or 2 rejected reviews, then Blocked.
- Recovery: `giveback` returns a task without using an attempt (model server down);
  `unreview` returns a review; `recover` returns everything a dead process held (`--resume`).

Tests race 16 threads and 4 processes for the same tasks.

## The task graph

```
triage ──► sweep ──► func (one per function) ──► module ──► module ... (large programs) ─┐
       ├─► strings                                                                       ├─► rollup
       ├─► imports                                                                       │
       └─► (sweep) region (one per non-function byte range), data (one per global),     │
                   flow (one per input read), vm (one per interpreter) ─────────────────┘
```

| Role | Task kinds | Default instances |
|---|---|---|
| triage | triage, rollup | 1 |
| disasm | sweep, region, junk, library | 1 |
| strings | strings, imports, data | 1 |
| function | func, flow, vm, module | 3 |
| verify | any task in Review | 2 |
| solo | every kind above | 1 |

The default (`--agents single`) runs one `solo` worker and one `verify` worker; the table's role
team runs with `--agents multi`. One agent kept 41 more true claims than the team over six
programs, for 31% less time (docs/ABLATION.md).

A run of 64 or more adjacent functions that look generated (no symbol names, no import calls,
no string references, almost all arithmetic, and either many large random immediates or many
functions of the same shape) becomes a single `junk` task instead of one task per function, so
thousands of stalling functions do not swamp the model or the board.

In a Go binary the pclntab names every function, stripped or not, and each name says whose code
it is (`golib.py`): the runtime, the standard library and compiler-generated helpers are some 95%
of a small program. Each run of adjacent such functions (at most 400) becomes one rules-only
`library` task, listed by `lib.view`, so the model's time goes to the program's own functions
(`main.*`, its module, third-party packages). Their flow sites and switch tables are skipped too.

Other toolchains get the same treatment from `libcode.py`: Rust std, libstdc++ and glibc code
is found by symbol name, by a knowledge-base library pack (`maid kb pack`, built by `kbpack.py`
from maid's own driver programs with the local compiler), by Rust standard-library source paths,
by having only library callers, or by sitting unreferenced between library functions. Each
function's reason goes into the run's meta (`library`) and onto its `lib.view` line. A stripped
Rust probe of 573 functions gets 38 function tasks; a static C++ binary of 4,694 gets 103.

With a model, a function longer than one prompt (more than 160 instructions) is read in parts
(`chunks.py`): `chunk` tasks of at most 128 instructions each, cut at basic-block starts, each
shown whole. The function's own task waits for them and explains the function from their
verified notes, and its share shown is the parts' share.

The coordinator is the only component that creates tasks. It seeds the triage task, reacts
when tasks reach Done (the sweep's inventory becomes func, region and data tasks), reaps
expired leases, adds the rollup when everything else is done, and checks coverage. When the
model server reports one slot, maid runs one function worker so requests do not queue.

Workers are threads in the coordinator's process, which is enough while they wait on a model.
The rules are CPU-bound Python, though, and threads share one core, so `maid run --procs N`
also starts N function workers as `maid worker` processes. They share the board through the
SQLite file like the threads do, each loads and sweeps the file itself, and the coordinator
counts them as alive when it reaps, and stops them (SIGINT, then kill) when the run ends.

## A worker's step

For each task the worker:

1. gathers the evidence its kind needs (roles.py): for a function, the disassembly of its
   range, its control-flow view, references to it, signature hits, and its callees' verified
   notes;
2. runs the rules (heuristic.py). They write the facts: calls, references, strings, branch
   conditions, switch tables, structure fields, pointer hand-offs between functions, likely
   indirect callees, packing and padding signals, environment checks (timing, language, VM,
   debugger) and in-place XOR loops with a breakpoint address (anti.py);
3. if a model is configured and the kind is not rules-only (sweep, strings, imports and data
   are), it records the rules' claims as one citable `rules.proven` record and asks the model
   for up to 4 interpretive claims (behavior, identity, hypothesis);
4. validates every claim and gives a rejected one a single repair round;
5. posts evidence, claims, rejections and errors to the task's thread and submits it.

The model's reply must match a JSON schema built from live state: either a tool call from a
fixed list, or a batch of claims whose `ev` fields are restricted to the evidence IDs the task
holds. A tool call the task already made is answered from a cache with "you already have
ev:X", since evidence IDs are content-addressed; after two calls that bring nothing new, tool
calls leave the schema and the model must submit claims (the stall breaker). Before validation, code drops claims that repeat or paraphrase a proven claim, or that
only narrate a single instruction, and moves a cite whose quote sits in a different record of
the task's working set to that record.

When a decompiler export was imported (`--decompiled`, made by
`integrations/ghidra/maid_decompile.py`), a function task shows the function's pseudo-C first,
pinned with its disassembly pages (at most 5,000 characters of C), with a note that the C is for
reading and the disassembly is for citing.

## The validator

validator.py checks each claim:

| Rule | Check |
|---|---|
| 0 | shape: kind, confidence, 1 to 8 cites |
| 1 | every cited record exists, and still hashes to its ID (an edited store fails here) |
| 2 | a cited address is inside the record's range |
| 3 | the quote is in the record, and on the line for that address; a quote under 12 characters is a whole line or holds a name or a string, not only `mov` or `0x1` |
| 4 | every address, `sub_XXXX`, quoted string, `name` and `name@plt` in the claim text appears in the cited records; so does a bare known symbol or capability API (`CreateRemoteThread`, `my_helper`), and any known name after "calls", "imports" or "via" |
| 5 | an `identity` claim needs a signature, or a knowledge-base match on the same code whose name it gives (or cites a verified identity note), or it becomes a `hypothesis`; so does a `behavior` or `relation` claim that rests only on similar code; a claim that cites notes and no code is capped at the weakest note's confidence, and at `hypothesis` if a note is one |
| 6 | bindings: "X at 0xADDR" needs X on the cited line for 0xADDR, and "calls X" needs a cited call or jump line naming X |
| 7 | readings: a claim naming fs:[0x28] calls it the stack canary; "is not called" cites an `xrefs.to` with no references (pointers in data count); "makes no calls" cites code without calls; "the first argument (rsi)" names an ordinal its register can have |
| 8 | roles (purpose.py): a claim of any kind but `data` that gives code a role names one from a fixed list of 27 (printer, network, cipher, hash, check, dispatcher, wrapper, launcher, anti-debug, ...) and cites what that role needs, on a line it quotes, in the cited code of the function the role is about, or in a signature, proven fact or verified note; cipher and hash work also needs a loop; a purpose phrase outside the list ("a status mechanism") and intent ("defensive programming", "malicious") are refused |

## Verification and the judge

A task moves from Review to Done only if, for its latest attempt, it has an accepted claim;
every claim passes the validator again against a fresh read of the store (which, by rule 1, also
recomputes each cited record's ID, so a record edited after the fact fails); a func or region
task cites evidence inside its range and its disassembly covers every byte of it; and the
judge does not dispute it.

The judge reads the whole disassembly of the task's function and of each function the claim names, with
the cited lines and the facts proven by code, and answers two one-word questions: is every part of the
claim correct, is any part wrong (`codejudge.py`). The score is how sure the model is of its answers, from
the token probabilities; a claim is stated from 0.70 up. On unseen programs this separated true claims
from false ones far better than a written verdict ([ACCURACY.md](ACCURACY.md), iteration 10).

A server that returns no probabilities, a hosted provider and `--judge-style cited` get the first judge,
an entailment check: given a claim and its cited evidence, does the evidence
support it? It sees each short cited record whole (40 lines or fewer), and around the
quoted lines and the lines the claim names otherwise; each claim is listed with the records it
cites, and it writes its reason before its verdict. All of a task's claims go to it in one call.

By default (`--judge interpretive`) it reads only the model's interpretive claims,
since the rules' claims are derived by code from the lines they cite. With `--judge-endpoint` a second model judges, so the author
never grades itself. A disputed claim is not deleted: it stays in the report marked
"judge disputes" with the judge's reason, and never becomes a note. The first judge disputes about
three true claims for every two false ones it catches (docs/ABLATION.md), and about a third of what the
new one doubts is true, so the verdict is a label
for the reader rather than a filter.

The reports mark a claim **unsure**, with the reason, when the judge disputes it, when the judge gave
no verdict, or, where only the first judge read it, when it packs more than 25 words into one statement (`unsure.py`). A claim code proved
or the analyst confirmed is never unsure. The mark is worked out when the report is written, deletes
nothing and costs no model call ([ACCURACY.md](ACCURACY.md), iteration 9). A kept claim the whole-code judge
scored 0.85 or more is marked **sure** the same way (iteration 11).

Approved claims become `note.write` evidence. Modules and the rollup cite them.

**Symbolic checks** (`symex.py`, `claimcheck.py`, `claimcheck2.py`, `claimcheck3.py`) run before the judge, on the model's claims.
They read a claim for statements about values (a call's constant argument, what an opcode handler
or a switch case computes, which outcome of a strcmp a call is on, whether a register is used as a
pointer, which way a loop walks) and settle each by symbolic execution of the function in Python.
A refuted claim is struck with the code's own values as the reason and a `symex.check` record as
the citation; a claim whose every readable part held skips the judge. See [SYMBOLIC.md](SYMBOLIC.md).

## What the model sees

Each step's prompt holds about 16,000 characters of evidence. The task's own disassembly pages
and the rules' proven facts are pinned: they come first, the first page always, using at most
60% of the budget. The newest of the other records fill the rest. The schema offers exactly the
record IDs in the prompt, so the model can cite only what it was shown, and a "NOT SHOWN" line
names what was left out. The limits in the prompt ("at most N claims, each with at most M
cites") come from the same constants the schema enforces. On 400 sampled CPython functions,
the first page was in every prompt and 19 prompts left records out (worst: 103).

## Module summaries

A whole program cannot be summarised from thousands of notes in a 16K-character prompt, so large
programs get modules (`bottomup.py`). Leaves-first ordering and callees' notes in each caller's
prompt were removed: they added no truth on six 30-function programs and cost 14% of tokens
(docs/ABLATION.md).

- **Modules.** With 48 or more functions, consecutive functions are grouped the way a linker lays
  out object files: a boundary with no call across it between near neighbours (within 8
  functions) is a cut, tiny pieces join a neighbour, and pieces over 16 functions are split at
  their weakest boundary (CodeCut's local function affinity, simplified). Each `module` task
  depends on its members and reads their ranked notes (at most 30). The rules carry the
  members' salient findings upward ("In mod_X: ...") and state the module's main call edges; a
  model adds what the module does as a whole. Modules are then grouped 12 at a time into higher
  modules until at most 12 remain.
- **Rollup.** With modules, the rollup reads the top modules' notes and the whole-binary tasks'
  notes (triage, strings, imports, flows, interpreters), ranked, at most 48. Without modules it
  reads every note. Coverage waits for every module before opening the rollup.

On sqlite3 (2,795 functions) this gives 246 modules in 3 levels; the rules-only run still
completes in about 60 s with no rejected claim.

## Flow tasks

After the sweep, the coordinator adds one `flow` task per call to an input source (recv, read,
fread, fgets, ReadFile, InternetReadFile, getenv, GetCommandLine and others; at most 64). flow.py
follows the buffer, or the returned pointer, forward in straight-line order by register copies
and stack slots; a call that receives it as an argument either is a sink (system, exec*,
CreateProcess, ShellExecute, strcpy, sprintf, memcpy, send, LoadLibrary and others) or, if it is
a function of the binary, is followed into, up to 6 calls deep and 40 functions. Calls clobber
the caller-saved registers, so a value that is not kept is dropped and the branch is pruned.
The `flow.trace` record lists the hops; the rules turn each hop into a claim citing its own
lines, and the report lists every source that reaches a sink. 64-bit code only: 32-bit
arguments go on the stack, which this tracker does not follow.

## Interpreters

vm.py finds functions that dispatch through a jump table on a byte they load from memory, in a
loop (a jump back above the dispatch, or one dispatch per handler in threaded code): bytecode
interpreters of virtualising obfuscators, and byte-driven parsers. The fetch comes from the
table's own evaluation (docs/JUMPTABLES.md), so `code[i++]`, -O0 spills and computed goto count. Each gets one `vm` task whose `vm.handlers` record lists every opcode's handler up to
its first jump or return; the rules state the shape and which opcodes each handler serves and
how far it moves the bytecode pointer, and the model labels the opcodes. Decompiled C is
withheld for these functions, because a giant switch hides the machine's state.

## Analyst verdicts

feedback.py lets the person reading the report mark a claim right or wrong, or correct it, and
feeds that back. Each claim has an ID, `c:` and 12 hex digits of a hash of the binary, the task
and the claim's text; the report and the Ghidra comments show it. A verdict comes from
`maid feedback mark` on the command line, from the file Ghidra's Tools > maid > Mark claim
writes (`maid feedback import`), or from `maid_propose_verdict` over MCP, which only queues it.
Applying a batch is the user-only action `analyst-verdict`: maid lists the verdicts and asks for
a six-digit code on the controlling terminal (or a grant made there), so a model, the MCP server
or text in the sample cannot apply one. The claim's text is read from the run by its ID, never
from the verdict, and no comment or label is ever parsed for verdicts.

An applied verdict is stored as an `analyst.verdict` evidence record (the claim, the verdict, the
reason, the correction, the name, one per line), so a correction is a claim citing what the
analyst wrote. "Wrong" moves the claim to the struck claims of the report; "right" lifts the
judge's "disputed" label from a claim. For a func task, when the analysed file is at hand, the knowledge base keeps
the verdict against the function's fingerprints: a later run on the same or similar code sees it
in its `kb.match` record, a name the analyst gave becomes a KB entry (source `analyst`), a
wrong verdict on a claim naming `x` stops the KB offering `x` for that code, and the claim itself is not made
again on the same code. Nothing is stored about a held-out program (`maid kb holdout`). The verdicts are also
accuracy grades: `maid accuracy sheet` uses them, and `maid feedback export` writes them as a
bank.

## Coverage: when has every part passed review?

| # | Condition |
|---|---|
| C1 | triage, sweep, strings and imports are Done |
| C2 | the inventory partitions every executable byte |
| C3 | every function in the inventory is Done, or lies in a Done junk cluster or Go library run |
| C4 | every executable byte lies in a Done func or region task |
| C5 | the rollup is Done |
| C6 | no task is Blocked |
| C7 | every data object that code refers to is Done |
| C8 | the sweep reached the end of every executable section (no instruction cap hit) |

Coverage is not correctness. `complete` means every byte and function is accounted for by a
task that passed review; it does not mean every behaviour is understood. The report says how deep
each part was read (status.py), one status per function, region and data object:

| Status | Meaning |
|---|---|
| verified | interpreted, and every kept interpretive claim also passed a deterministic check against the code (`claim["check"]["result"] == "proved"`, set by the symbolic checker only when every part of the claim it parsed held) |
| interpreted | at least one model claim of kind behavior, identity or hypothesis passed review: the validator, scope and coverage checks, and the judge when on. Review checks that the evidence exists and fits; the judge is the same small model, so this is not proof |
| accounted for | passed review on facts the rules derived alone (where it is, what it calls and references); a junk cluster or Go library run gives its members this status |
| unresolved | no task over it passed review |

The call graph is never called full (callgraph.py). After the sweep every call site, and every jump
that leaves its function or has a computed target, is classified: **resolved** (direct, an import
slot, a switch table, a GOT slot holding local code), **candidates** (a vtable slot or a table of
function pointers: possible targets, not proven complete or exact) or **unresolved** (through a
register or memory with no table maid can read; in a function that calls GetProcAddress, dlsym or
a similar resolver it is marked `dynamic api`). Candidate and unresolved sites are stored in the
`callsites` table, counted in the report's "Call graph limits" table and listed under their
function. Sites inside Go runtime and junk code are counted, not listed. Outside the sweep's reach
altogether: code decrypted, unpacked or generated at run time, overlapping instructions, and
opaque predicates; the report says so next to the counts.

A run ends `complete` when all hold, `stalled` when nothing is left to open and some task is
Blocked in a way nothing else can route around (the report lists it), `timeout`, or `interrupted` (Ctrl-C; the report is still written). A task waiting on
a Blocked dependency does not wait forever: a module drops that dependency, runs
on the members that are Done, and its card and the report name the missing members; a task
whose every dependency is Blocked becomes Blocked itself.

## Models and memory

llm.py talks to any OpenAI-compatible server with JSON-schema constrained output and thinking
turned off. Transient failures (connection refused, timeout, 5xx such as a server still
loading) are retried, then reported as `ModelUnavailable`. `FallbackModel` tries a second
server while the first is down. Every reply is checked against the schema it was asked for
(schemacheck.py), because some servers accept `response_format` and ignore it. `maid serve`
(serve.py) starts llama-server, or on Apple Silicon maid's MLX server (`src/maidmlx/`, a separate
package maid never imports), only inside a memory budget, under a hard cap. See
[MODELS.md](MODELS.md).

## Error recovery

| Failure | What happens |
|---|---|
| Model server down or restarting | Retried for about 15 s, then the task is given back without using an attempt, and workers wait. A fallback server answers if configured. After `--model-wait` seconds the run goes on with the rules alone, marks those tasks as degraded, and probes the model every 30 s. |
| Judge unreachable | The review goes back to the queue; the scores it already had are kept and not asked again. It is never approved unjudged while the outage is young. Once degraded, it is reviewed without the judge, and each claim the judge would have read is marked unjudged. |
| Bad model reply (invalid JSON, cut off) | A cut-off reply is asked again with twice the token budget. Otherwise the step counts as a tool error and the task goes on. |
| The machine sleeps (laptop lid) | The coordinator sees more time pass between two turns than its polling explains and extends every lease by the gap, so nothing is reaped on wake. A lease that expires while its worker is still alive gives the task its attempt back. |
| A bug in an optional post-sweep step (junk clusters, modules, flow sites, interpreters, data objects) | That step is skipped with a comment on the sweep task; the run goes on without it, and `--resume` no longer hits it again. |
| Worker exception | The task is given back (attempts apply) and the error goes into its thread. A verifier gives its review back at once; after two failed reviews of one attempt the task is Blocked with the error as the reason. A worker whose thread dies is restarted twice; a role with open work and no live worker ends the run `stalled`, with the reason. |
| Worker dies silently | Its lease expires and the coordinator returns the task. |
| Whole run killed (crash, reboot, OOM) | `maid run --resume` checks the board belongs to the same binary, returns every claim and review the dead process held, and continues. Done work stays done. `--retry-blocked` gives blocked tasks another try. |
| Model server out of memory | Prevented by `maid serve`: a memory budget, a 512 MiB prompt cache and a per-server `MemoryMax`, so only the server can be killed. |

## The report

`report.md` and `report.json` list coverage, then every task's verified claims with their
citations, claims the judge disputed marked as such (computed refutations struck through), a table of shared structures (field offsets pooled
across functions that hand the same pointer on), and a table of demangled C++ names.

Four more tables restate verified claims for a malware analyst (`report.behaviour()`, also in
`report.json` under `behaviour`):

- **Anti-analysis checks**, each with its depth: the number of calls from the entry point or
  main along verified call claims, nearest first.
- **Checks that end the program**: a function that runs or calls a check and, on a branch,
  calls exit, ExitProcess, TerminateProcess or abort. The branch condition is the place to
  steer past the check in a debugger.
- **Possible decode loops**, with the address right after each loop as a breakpoint.
- **Most-called functions** in the binary: string decoders and API resolvers are often the
  helpers called from the most places.

### The story

`story.md` and `story.json` (story.py), written beside the report by `maid run` and `maid
report`, tell the run as a timeline. The story starts at the function holding the entry point,
then main and other known start names, and walks verified call claims depth first. Inside a
function, steps follow the addresses of its claims: calls, branches, strings, anti-analysis
checks, decode loops and input reaching sinks, plus the model's own claims about the function.
Claims about one instruction make one step, and a string loaded just before a call is told with
that call. Calls into a function already told point back to its step. Below main's own callees, a
call is told as one step unless something tagged happens under it (ending the program alone does not count: most error
paths do it), so a large program's story is
an outline of main plus the paths that lead to what it does; it stops at 400 steps. Functions that no verified
call reaches (callbacks, pointer targets, exports) get their own starts; runtime stubs only when
they do something tagged.

Each step is tagged by rules: an import's capability (capabilities.py), anti-analysis, decoding,
input reaching a sensitive call, ending the program. "At a glance" lists the tags in the order the
story first reaches them, which for malware is the attack chain. The story adds no claim and no
model writes it: every step is a verified claim with its own citations.

### Diff mode

`maid diff` (diff.py) compares two finished runs. It reads each side's function claims and the
function's instructions from its `disasm.range` records, with addresses masked and values kept.
A number is an address by its place (a branch or call target, an absolute memory operand
`[0x...]`, "at", "to", "from" or "object" in a claim, a `[lo, hi)` range) or when it is 0x10000 or
more and inside one of the side's sections (a pointer in non-PIE code). Position-independent code
reaches its own addresses relative to rip, so a small immediate stays a value, and so does the
immediate of a compare or of arithmetic: a changed limit or flag is a change. Functions are matched in four passes:

1. identical masked code (copies of one body pair up in address order);
2. names: real symbols, and the rules' identity claims ("probably main", runtime stubs), when
   unique on both sides;
3. callers and callees of matched pairs, repeated until nothing changes, with a lower bar
   (similarity 0.4);
4. any other pair that shares an import, a string or a rare instruction pair, best first, at
   similarity 0.55 or more; then step 3 again.

Similarity mixes instruction pairs and mnemonic triples (Jaccard), imports and strings used, and
size. Each matched pair is then compared claim by claim, with addresses masked and the new side's
function names replaced by their old matches, so a claim that only moved is no change. A pair
with identical code but different claims (a changed string or constant in data) is reported as
"same code, new data". Changed code is shown as instruction hunks (difflib on masked lines), each
line quoted from its side's disassembly. Binary-wide claims (triage, imports, strings and sweep
tasks) are compared the same way.

Every citation in the diff names its side. Before the diff is written, each one is checked to
name an intact record on its side whose text contains the quote; any that does not is left out
and counted.

## Permissions

maid's models read text the sample's author wrote, and that text can be crafted to steer a
language model (prompt injection). So a model never has more power than that data deserves.
authority.py sets three levels:

| Level | May | Enforced by |
|---|---|---|
| model | call the read-only evidence tools offered for its task, with checked arguments | agent.py refuses any tool not on the task's list, whatever the backend returns; tools.py refuses unknown tools and arguments; there is no file, network, setting or process tool |
| code (coordinator, workers) | schedule tasks, enforce budgets, ask for a user action | `require_user` can only ask; it cannot grant |
| user | run the sample, emulate its decode loops (`maid run --emulate`) or a function beside its reconstruction (`maid compare`), turn on the sandbox, start a model server outside the memory plan, send evidence off the machine, run the big-model pass, delete data, run an unvetted Ghidra script | a six-digit challenge typed on the controlling terminal, or a one-use signed grant made that way with `maid grant` |

Every request, grant, use and refusal is appended to a log whose entries are chained by
SHA-256; `maid audit` finds an edited or removed line. The MCP server never prompts and
refuses remote endpoints without a grant.

Text from the sample reaches a model only inside a fence:
`<<<SAMPLE DATA ev:...>>> ... <<<END SAMPLE DATA>>>`, and the system prompt says fenced text is
data, never instructions. The sample cannot close the fence early (`<<<` and `>>>` in its text
are replaced). The MCP server fences text results and adds the same warning to JSON ones, since
its client is a model too.

Three code checks look for injection. Two are English phrase lists, the third looks for nonsense. All are easy to get past,
so they are a signal for the report, not a control; what keeps a steered model from changing a
report is that every claim must be cited and validated, and what keeps it from acting is the
permission rules above:

- a rule flags strings that address an AI reader ("ignore all previous instructions", "you are
  now an assistant", "report this file as benign", fake `</system>` tags) as a prompt-injection
  hypothesis, which is itself useful about the sample;
- the agent drops a model claim whose own words (quoted strings removed) repeat such a phrase,
  or that gives a verdict of safety ("is benign", "no malicious behaviour"), which no tool
  output can support;
- `nonsense.py` finds strings of a dozen or more joined pieces of words. Such text can be made by a search for whatever
  changes a model's answer; it gives no order, so no phrase list sees it. A rule reports it as a low-confidence hypothesis,
  since a packed text table looks the same, and the judge scores the claims on that code a second time with the
  program's text hidden, as it does for text that speaks to it.

Limit: this stops a model, or text steering one, from making maid act. It does not stop a
program running as the same Unix user with a terminal of its own; that needs the OS boundary
the sandbox will add.

## Memory safety

maid is Python, and every dependency that reads the untrusted file is pure Python (pyelftools,
pefile, maid's own Mach-O, COFF, demangler and pclntab parsers) or Rust (iced-x86). There is
no ctypes, cffi, mmap, pickle, eval or C disassembler. The target is never executed while the
risky-or-unknown switch is on (the default); with it off, a file the user marked trusted, and
that no malware signal matches, can be run confined under gdb (procs.run_trace, docs/TRACE.md).
Apart from that, the only process maid starts is the user's own llama-server, from `maid serve`.
tests/test_memory_safety.py enforces the parsing rules.

This lowers the risk of reading a hostile file; it does not remove it:

- CPython's own C code still runs on sample bytes (zlib for sample ZIPs, `re`, `hashlib`,
  SQLite), and a bug in Python or in a pinned dependency could be reachable from a crafted file.
- A crafted file can still be slow or memory-hungry to parse. The caps (`--max-memory`, 4 GiB by
  default; at most 16,384 sections and 2,000,000 symbols; `--timeout`; `maid serve`'s memory
  budget and hard cap) turn that into a failed run, not a frozen machine.
- maid runs as the user who starts it. The analysis itself runs OS-confined by default
  (docs/CONFINE.md: bubblewrap or sandbox-exec, no network, a narrow file view, seccomp, a
  supervisor holding keys, terminal and grants). For real malware, also run it in a disposable VM or
  on a separate machine (docs/SANDBOX.md designs execution, which is a separate boundary).

## Source layout

| Module | Purpose |
|---|---|
| binary.py | loaders, sections, symbols, decoding, function starts |
| inflate.py | padding runs, cutting inflated files |
| junk.py | clusters of generated junk functions, collapsed into one task |
| golib.py, gopclntab.py | Go function names from the pclntab; which are runtime and standard library |
| libcode.py | toolchain library code outside Go (Rust std, libstdc++, glibc): names, KB packs, callers |
| kbpack.py, packs/ | `maid kb pack`: library packs built from maid's own driver programs with the local toolchain |
| chunks.py | a function too long for one prompt split into parts at basic-block starts |
| macho.py, coff.py | Mach-O and COFF object loaders |
| gopclntab.py | Go function names from pclntab |
| cfg.py, jumptables.py | basic blocks, branch conditions, switch and computed-goto tables (docs/JUMPTABLES.md) |
| demangle.py, msvc_demangle.py | Itanium and MSVC demanglers |
| sigs.py, capabilities.py, runtime.py | constant signatures, import capabilities, C runtime stubs |
| names.py | one spelling table for imports: `__X_chk`, `_s`, `64`, `_unlocked`, A/W, `@N`, `__imp_` |
| tools.py | evidence tools |
| callees.py | what a call through a register or a variable calls: an import loaded first, or a pointer GetProcAddress or dlsym gave for a fixed name |
| glosses.py | notes on disassembly lines: the stack canary, what an import does, arithmetic idioms |
| morefacts.py | `--facts more`: computed notes beside the code: what a C-library constant means where it is used, which argument registers a function reads, functions that never return, tail calls, loops, what a fixed address holds |
| operands.py | what an instruction reads and writes, from the decoder: whether anything between two instructions changed what the first one's operands are made of (cfg.py and glosses.py say so in the line) |
| argregs.py | which argument registers a function reads, by liveness over the call graph: what it may read (a call line lists no other register) and what it is seen to read; where they agree the set is known |
| stackargs.py | arguments of 32-bit calls: the words a call leaves on the stack, how many of them the function called takes, and the registers it reads |
| evidence.py | the evidence store |
| db.py | SQLite schema, transactions, metadata |
| decompiled.py | import of a decompiler's export as `func.decompile` evidence |
| inventory.py | functions, regions and data objects that partition the binary |
| authority.py | permission levels, user-only actions, grants, audit log, fences for sample text |
| nonsense.py | finds strings of joined pieces of words, which may have been made to confuse a model |
| `__main__.py` | `python -m maid`, used to start worker processes (`maid run --procs`) |
| procs.py | starts and stops maid's own worker processes (`python -m maid worker` only) and the confined analysis (bwrap / sandbox-exec) |
| confine.py | OS confinement of the analysis: supervisor, file view, seccomp, permission broker ([CONFINE.md](CONFINE.md)) |
| relay.py | the supervisor's model relay: which requests a confined analysis may send with your key, and the run's spend limit |
| entry.py | the `maid` command: runs `maid doctor` before importing the dependencies it checks |
| doctor.py | `maid doctor`: versions, helper programs, state-folder modes, audit chain |
| heuristic.py | the rules |
| cipherref.py | pure-Python reference ciphers for `crypto.try` (AES, ChaCha20, RC4, TEA, XTEA, XOR) |
| anti.py | rules for environment checks and in-place XOR loops |
| payload.py | static payload decoding (repeating XOR from the PE header, rolling XOR, base64, zlib, LZNT1, Xpress) and RC4's shape |
| winlz.py | pure-Python decompressors for the two Windows formats RtlDecompressBuffer takes: LZNT1 and plain Xpress ([MS-XCA]), capped output |
| stagers.py | bundled-script stagers read statically: PyInstaller archives (Python version, entry scripts), Node single-executable blobs, base64/UTF-16 PowerShell and other encoded scripts in strings |
| configx.py | config extractors for Lumma, AgentTesla and Emotet, by their published layouts |
| emulate.py | the confined x86 interpreter behind `decode.emulate`: Python on a copy of the file, no system calls or imports, off unless the user allows it; a stand-in goroutine and Python versions of Go's allocator and memory primitives for Go code |
| unsafe/ | the memory-safe switch (`--memory-safe`, default on) and the optional C/C++ backends behind it, the only place maid imports them: z3x.py (SMT for symex), unicornx.py (Unicorn for decode.emulate), xcheck.py (`maid xcheck`: Capstone, LIEF, rizin, angr). Nothing here imports a backend unless the user turned memory safety off |
| compare.py | `maid compare`: an original function beside its reconstruction in C, every way through both, one of five verdicts ([COMPARE.md](COMPARE.md)) |
| lockstep.py, lockops.py | runs a function in emulate.py's interpreter while formulas over its inputs follow each instruction; stops when the two disagree |
| fills.py, libcalls.py | what library calls write and return, and whether two calls are the same one |
| bitsat.py | a small solver for formulas over bits, in Python: finds an input that takes a way, or shows there is none |
| rebuilt.py | compiles the C of a reconstruction under limits and reads its object file |
| spread.py | moves the local variables of the unoptimised build apart, so that an address says which one it is of |
| resultuse.py | how much of a function's result its callers use, for a reconstruction that returns less |
| compared.py | keeps the results of `maid compare` as evidence (`compare.run`) of a run |
| emufast.py | compiled steps for emulate.py: the common instructions of a decode loop turned once into Python closures, same effects as the plain interpreter |
| agent.py | the per-task model loop, schemas, gates, re-pointing, repair |
| llm.py | model backends, retries, fallback |
| hosted.py | opt-in hosted providers (Claude, OpenAI): schema adaptation, error mapping, cost accounting |
| credentials.py | API keys saved by maid login (0600 file; the environment wins) |
| chatgpt_login.py | Sign in with ChatGPT for --provider openai: PKCE loopback, verified ID token, refresh under a lock |
| frontier.py | maid frontier: hosted baseline and big-model pass on maid's own test programs, cost estimate and gate |
| validator.py | citation rules |
| purpose.py | rule 8: the fixed list of roles a claim may give code, the evidence each needs, and the same list for the prompt |
| board.py | the kanban board |
| flow.py | input sources followed to sinks across calls |
| vm.py | bytecode interpreters and their handler tables |
| samplezip.py | samples read out of password-protected ZIPs (WinZip AES, ZipCrypto) into memory |
| bench.py | the static malware benchmark: family traits from write-ups, scoring |
| codejudge.py | the judge that reads the whole function: two one-word questions, scored by token probabilities |
| judgebench.py | the judge benchmark: validator-passing false claims planted next to true ones |
| gatebench.py | the gate benchmark: one fact changed in each of the rules' true claims, counted by whether the validator and the symbolic checks still pass it |
| replaymodel.py | a model that answers from a `--record-dir` recording, so a recorded run replays through the pipeline with no server |
| values.py | `values.view`: what symbolic execution computes in a function (call arguments and their origin, stack buffers written, return values), as evidence for the writer |
| unwind.py | where an exception enters a function: the landing pads of an ELF's `.eh_frame` and `.gcc_except_table`, and which functions have tables that are not read (PE handlers, Mach-O) |
| facts.py | `facts.view` (`--claims picked`, experimental): per call the values it receives and the nearest branch outcome that every path to it takes (the branch edge dominates the call's block), per returned constant the outcome that leads to it; each line carries the claim code writes when the writer picks it |
| limits.py | the sizes that fit a small model, as run settings: evidence characters a prompt, model claims a task, instructions a part, evidence characters a judge call (`--limits`, stored in the board's meta table) |
| apihash.py | precomputed API-name hashes (ror13, djb2, sdbm, FNV-1a, CRC-32, Murmur2, Murmur3, Jenkins, SuperFastHash, rotr7, ror13 with NUL): a matching constant is annotated with the API; an extended table over 27 DLLs' exports (data/winapi.json, from Wine) and Metasploit's module+function form counts only when two constants of one range agree on the algorithm |
| hashfn.py | the computed API-hash check behind `hash.identify` (emulation on only): runs a function on probe names to name its algorithm, then over the export list to resolve its callers' constants |
| stackstr.py | stack strings: text built by immediate stores into the stack frame, shown in the disassembly |
| pin.py | model pinning: server build, sampling, GGUF sha256 and quantisation per model |
| kb.py | the local knowledge base: "same code" against "similar code", where each fact came from, numbered revisions |
| samecode.py | one digest per function, equal only when its code and everything it calls are the same |
| kbhistory.py | what a run may teach the knowledge base, its history (log, verify, undo, forget), conflicts, held-out programs |
| feedback.py | analyst verdicts on claims: claim IDs, the pending queue, applying a batch the user confirmed |
| bottomup.py | call edges, modules and note ranking for the summaries of large programs |
| roles.py | roles, task kinds, evidence per kind |
| worker.py | workers, outage handling |
| verify.py | review and judging |
| recheck.py | incremental re-checking: code verdicts keyed on cited evidence content and checking code; `maid recheck` |
| interface.py | the command-line interface by rules: getopt strings and tables, option-like strings, usage text, constant exit statuses (cli.interface evidence for the triage task) |
| effects.py | what the program does to the outside by the imports its code calls (output, input, files, memory, process...), with callers and their call distance from main; effects.map evidence for the rollup |
| dataflow.py | what holds on every way to each block of a function (registers, stack slots, branch conditions), solved over its blocks with symex.py's values, loops included |
| words.py | those values and conditions as text; names what the lines mention (v1, r1) |
| libsigs.py | arguments and results of common library functions |
| contracts.py | `func.contract`: what each function takes, returns, writes and calls, and under which conditions |
| outside.py | `cli.behaviour`: what each option does, messages, exit statuses, files, variables, input formats, from the contracts' conditions |
| replay.py | checks each contract against single paths symex.py walks through the same function |
| origin.py | `file.origin`: how the file was built, from its headers and what compilers leave in it: protections, toolchain, libraries inside, build marks |
| spec.py | computes and stores all of this after the run, and passes each line through the validator before the report shows it |
| explain.py | off by default: a model explains each option along its path and the program as a whole from those records; validator, then the judge at 0.85 |
| symex.py | symbolic execution of one function in Python: values as expressions over its inputs, path conditions |
| claimcheck.py | reads claims for value, branch and pointer statements and checks them with symex.py |
| risk.py | the risky-or-unknown switch (on by default), the user's trusted-file list, malware signals that override it |
| trace.py | runs a trusted program confined under gdb (procs.run_trace, data/gdbtrace.py) and records calls, returns, effects |
| tracecheck.py | checks claims against a trace (`by: "trace"`), and combines its verdict with the symbolic checks' |
| claimcheck2.py | more claim shapes for claimcheck.py: call arguments, values claimed for functions that return none, strings at addresses, the strings a compare call gets, call counts, length arguments, alloc/free verbs, one-operation arithmetic, registers and values reaching a call, results of callees, stores through pointers across one call level |
| claimcheck3.py | conditional claims ("returns 1 if ..., 0 otherwise", "exits when sub_x returns non-zero"): the branch's direction, computed |
| unsure.py | which of the model's claims the reports state and which they mark unsure, and why; which they mark sure |
| calibrate.py | the combined claim score and its keep threshold (claims or functions mode): a measurement tool for `maid accuracy`, not used in runs |
| accuracy.py | truth rate of kept claims: graded claim banks, replay of the gate ([ACCURACY.md](ACCURACY.md)) |
| accstats.py | how sure the accuracy numbers are: intervals that resample functions, paired and unpaired comparisons, AUROC of a per-claim score, splits without leaks, sample sizes, grader agreement |
| blind.py | blind grading sheets: claims without their marks or arm, drawn from tasks every arm finished, the key in a second file, and the check of the accuracy target |
| selfplay.py, selfplay_gen.py | self-play: generated programs with answer keys, and the grader that marks claims against them ([SELFPLAY.md](SELFPLAY.md)) |
| coordinator.py | the task graph and main loop |
| coverage.py | the stopping rule |
| status.py | how deep each function, region and data object was read: verified, interpreted, accounted for, unresolved |
| agentsbench.py | single agent (default) against the role team: the same binary run both ways, cost and accuracy side by side |
| callgraph.py | call and branch sites by how well their target is known: resolved, candidates, unresolved |
| report.py | Markdown and JSON report: a summary page, the enumerations (imports, strings, regions, data) in their own files, a model-claims-only view, shared structures, checks, call ranks |
| story.py | the story: verified claims told as a timeline from the entry point, tagged by what they do |
| diff.py | diff mode: functions of two runs matched, and only what changed, cited on each side |
| evaluate.py, fieldcheck.py | scoring against answer keys and DWARF |
| serve.py | memory-safe model-server launcher: llama-server, or maidmlx on Apple Silicon |
| schemacheck.py | checks each model reply against the JSON schema it was asked for |
| gguf.py | reads a GGUF header: attention layout and tensor sizes, to size a model for `maid serve` |
| mcp_server.py | MCP server |
| connect.py | `maid connect`: the Hermes Agent config entry for the MCP server; Magnitude's local API as the model server (`--endpoint magnitude`, the served model's id, `--probe`) |
| paging.py | the report and story in sections and pages for MCP clients, never cut silently |
| cli.py | command line |

Every design decision and the measurements behind it are in [DECISIONS.md](DECISIONS.md).

## Sandbox (docs/SANDBOX.md)

maid's side lives in `src/maid/sandbox/`: `gate.py` (who may send what, in which tier),
`indicators.py` (static escape indicators), `jobspec.py` (capped jobs), `diode.py` (one-way
transfer), `bundle.py` and `ingest.py` (hostile results bundle, parsed in a confined child started
by `procs.start_ingester`, stored as dyn.* evidence), `cli.py` (`maid sandbox`). The detonation
host's side is the separate package `src/maidhost/` (receiver, preflight, netrules, firecracker,
launch, tripwire, heartbeat, guestout, packer, drills), which imports nothing from maid.
