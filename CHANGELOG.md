# Changelog

All notable changes to maid. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/); before 1.0, a minor version may
change the command line, the report format or the database schema. Every design decision and the
measurement behind it is in [docs/DECISIONS.md](docs/DECISIONS.md).

## [Unreleased]

### Security

- The model relay of a confined run forwards only the requests maid makes (relay.py). It used to put your API key
  on any request the confined process sent, to any path of the provider's API.
- maid no longer follows a symbolic link that an earlier confined run could have left in its output folder. One
  there could give the next run write access to a folder such as `~/.config/systemd/user`.
- Output folders that hold settings, keys, start-up files or maid's own records are refused, and Python's code
  and `.git` stay read-only inside a writable folder.
- `--no-risky` keeps the full system call filter unless the file is on your trusted list.
- `maid trust add` and `maid trust check` look for signs of malware in a confined process.
- `maid mcp` no longer offers its whole start folder when that is `/` or your home folder: set `MAID_MCP_ROOTS`.
  `MAID_ROOTS` and `MAID_MCP_ROOTS` now mean the same.
- The relay and the permission broker answer only requests with a token made for the run.
- A run reads the knowledge base and cannot write it; only `maid kb` and `maid feedback` do.
- A confined process can open only Unix, TCP and UDP sockets, and its folders in memory have a size limit. maid
  says so when there is no systemd session to cap the memory of the whole analysis.
- Names from the file cannot hold `{` or `}`, so none reads as one of maid's own notes about the code, and a name
  of several words is no longer evidence for what the code does. "Checks for a debugger" (or a virtual machine)
  now needs the same evidence as "detects a debugger".
- `MAID_MEMORY_SAFE_STATE` left in the environment no longer turns memory safety off without a question.
- `maid mcp` connects to the address it checked when a client names a model server by host name.
- A string of joined pieces of words, as made by attacks that search for text a model stumbles over, is named in the report, and
  the judge scores claims on that code a second time with it hidden (`nonsense.py`). It flags 1 in 5,000 ordinary strings; docs/ACCURACY.md
  has the numbers.

### Removed

- Seven functions nothing called (`tea_encrypt_block`, `claimcheck.check_claims`, `fieldcheck.score_passes` with its
  helpers, `diode.ether_frame`, `ingest.extract_dump`, `symex.entry_reg`, `trace.site_function`) and 15 unused imports.

- `--author-votes`, `--judge-votes`, `--judge-abstain` and `MAID_MAX_CLAIM_WORDS`, with the environment variables that
  set them. All four were experiments, off by default, that lost their test or never had one.

### Changed

- `--endpoint URL` on the command line asks for that server's model; `--model openai` is no longer needed beside it.
- MCP tool results that are JSON come on one line, about a third shorter for the client model to read.

- **sure** is given only when the server says it runs the model file the 0.85 cut was measured on (Qwen3.5-9B Q4_K_M).
  A report by another model counts its high scores in one line.
- A claim whose judge score depends on a string or name in the program that speaks to the judge gets the lower of two
  scores, and no **sure** when they differ by more than 0.15.
- A model that answers the judge's question with neither yes nor no gives no verdict, where a trace of either counted.
- Claims reviewed while the judge was away are marked unjudged, each one.
- The judge is asked after the checks that can send a task back, and its scores are kept for a repeated review.
- A damaged line in a program's trace is skipped and counted; it ended the run before.
- A knowledge-base match backs an identity only when the code is the same: every instruction, constant, string and table, and
  all it calls, and the known build's symbols confirm where its tables end. Similar code is a lead and its claims are hypotheses; 7% of the names such a match gave were wrong. Entries
  of an older knowledge base count as similar until you run the same `maid kb add` or `maid kb pack` again.
- `maid bench`, `maid eval` and `maid compare-agents` read no knowledge base unless `--kb FILE` names one, and grade no
  run whose knowledge base held the program under test. `maid accuracy sheet` leaves out functions an earlier finding or verdict was shown for.
- `maid kb learn` leaves out findings that rest on the knowledge base, that you marked wrong, that are not found again in
  the file or that disagree with a stored fact, and says how many.

### Added

- `maid connect hermes` writes the Hermes Agent config entry that starts maid's MCP server, with the folders it may
  read, and copies maid's skill beside it. `maid connect magnitude` finds Magnitude's local API, lists its models
  and, with `--probe`, shows what the server supports. `--endpoint magnitude` is short for its address.
- A model server that refuses a JSON schema, or ignores it, is asked in words; the reply is checked as before.
- When no model is named and the server lists its models, maid asks for the one it serves instead of `qwen3.5-9b`.

- `maid compare FILE rebuilt.c FUNCTION...` runs a function of the program and a reconstruction of it in C on the same inputs and
  compares results, memory writes and library calls bit for bit. It shows an input on which they differ, or says "verified by execution" when
  every way through both was covered and the results are equal for all inputs, or says why it can't. Both sides are interpreted in Python and
  nothing runs on the processor. It asks for your confirmation (`emulate-code`) each time. `--db` keeps the result as evidence for
  the report. x86-64 only (docs/COMPARE.md).
- The report says how the file was built: which protections are on, the compiler and linker, the libraries inside it with their versions, and the marks of the
  build (build ID, debug file, source commit, signature). It is read from the headers and from what compilers leave in the file (`origin.py`); each
  line says what it rests on, and what the file does not settle is "not known". `maid spec` prints it too.
- The report keeps the model's facts and guesses apart. Where the default model judged the run, each task lists first
  what a rule wrote, what code proved, and the model's claims of at most 25 words that the judge scored 0.86 or more;
  the model's other claims follow under "Guesses", not in bold, each with the reason. Nothing is removed by default.
  `maid run --guesses hide` and `maid report --guesses hide` leave the guesses out of `report.md` and
  `report-model.md`; `report-guesses.md` (new) and `report.json` always have them. Measured on ten unread tools with
  the rule fixed beforehand: 45 of 47 such claims by the model were true, 52 of 73 guesses, and the facts held 45 of
  the 97 true claims (docs/ACCURACY.md). `maid accuracy score` counts the facts of each arm in a column of their own.
- Calls in 32-bit code show their arguments, as those in 64-bit code do: "{args by 4-byte stack word: 1st = 5, 2nd = esi}", with the
  registers the function called reads. Where the number of arguments is not known the note says so (`stackargs.py`). Checked
  against debug information and real runs, with none found wrong (docs/ACCURACY.md); no model graded with it yet. The interface list now
  reads getopt strings and exit codes in 32-bit programs too.
- maid recognizes the constants of SM3 and ZUC (Chinese standards) and of Kuznyechik and Streebog (Russian
  standards). The last two share an S-box, which alone names neither.
- The report says what every function takes, returns, changes and calls, and what each command-line option does, which
  messages the program prints and which exit status follows. All of it is computed from the code after the run
  (`contracts.py`, `outside.py`); no model writes or sees it. Each contract is checked a second way against single paths
  through the function, and one that does not fit is held back. On 90 stripped builds of 15 real tools the contracts agree
  with debug information on 8,002 of 8,008 facts it can settle; on 72 builds of programs kept aside for testing, on 905 of 905.
  `--contracts off` leaves it out. x86-64 only, and not for Go.
- `maid spec FILE` prints the same for any file without a run; `maid spec FILE --db maid.db` adds it to a finished run.
- In the computed description, a result that a loop made says what it is where the code proves it: how often the loop went round, a sum, or
  the first value that passes a test. More values have words: 230 lines with "cannot put in words" on 30 tool builds, 538 before.
- Its options cover more ways of reading them: letters read through a pointer that another function moves along the word, GNU long options with
  values below zero, programs that also export functions. The options that the program's help names and no line explains are listed, and counted
  in the summary. On eleven tools 284 of 304 options are explained, 247 before; on four real tools nobody tuned on, 16 of 115, no change (docs/ACCURACY.md).
- `bench/emucheck.py` holds every computed line against a run of the function in Unicorn, and `tests/test_emucheck.py` does so for 21 small programs in
  CI: 0 wrong lines on 162 builds of tools and held-out programs. maid itself does not use it.
- The report's coverage table counts the functions with a contract, those a model reading describes and the options whose
  effect is shown. `bench/coverscore.py` puts them beside the graded truth of the claims and the rebuild score.
- `maid explain FILE --db maid.db` (experimental, off in `maid run`): the model says in words what each option does along
  its whole path (`--option-paths on`) and writes a cited report of the whole program (`--program-report on`), from the
  computed contracts after the run. Every sentence passes the validator and the judge; none changes a claim of the run.
  Not measured yet: `bench/explain/PLAN.md` has the blind test it must pass first.
- The README charts how many of maid's claims are true on real programs, by version of its defaults:
  `scripts/accuracy_chart.py` counts the graded claims named in `docs/paper/data/accuracy-history.csv`, and a test fails
  when chart and claims disagree. The technical report has a new section on the 25 real tools, the
  decompiled C that made the writer worse, and the goal of 90%.
- The README charts how much of a program can be rebuilt from maid's report, by version: `scripts/coverage_chart.py` counts the
  scores in `docs/paper/data/rebuild/` that `docs/paper/data/coverage-history.csv` names. First results of the rebuild test
  in docs/ACCURACY.md: 25% of runs match the original with the reports of 16 December, 19% with those of 21 December, no
  clear difference; reports with the computed description are not measured yet.
- `--claims picked` (experimental, off): `--claims plain`, and for the kinds of claim code can compute the writer no
  longer writes the sentence. Each function, and each part of a long one, gets a `facts.view` record (`facts.py`): one
  line per call with the values it receives and the branch outcome every path to it takes, and one per constant
  returned on a branch outcome. Before it writes, the writer is asked once which lines to state, by address, and code
  writes those claims from the lines. Half the false claims on unread tools were conditions, call arguments and return
  values the 9B misread although the computed values were in its prompt. In its first form, where a batch could mix
  picks with claims, the 9B wrote 260 claims on a practice tool and picked no line, so the blind test did not start; it
  is not measured yet.
- Every fact in the knowledge base records its file, command, maid version and commit, run and evidence; every change is a numbered
  revision. `maid kb log`, `verify`, `conflicts`, `undo`, `forget` and `holdout`; `--kb FILE|off` on `run` and `worker`. The report says
  which revision a run read and what it took from it.
- `--facts more` (experimental, off): computed notes beside the code the writer reads: the meaning of C-library
  constants where they are used, argument counts, functions that never return, tail calls, whether a function
  loops, and what a fixed address holds (`morefacts.py`). Not measured on claims yet.
- `--max-usd` (default 25): the most a run may spend on a hosted model, counted by the supervisor.

- `maid accuracy sheet --blind`: a grading sheet without the marks or the arm each claim came from, drawn from tasks every arm
  finished, with the key in a second file; `maid accuracy score --key` reads both and checks the accuracy target.
- `--claims plain` (experimental, off): the writer is asked for single checked facts about functions and their
  parts, not purposes. Graded real-tool claims were true less often the longer they were and when they named a
  purpose; this is the switch for measuring whether asking differently helps. Measured blind once, with
  pseudo-C in both arms: 101 of 120 claims true against 90 of 120, an interval that touches 0, and more true claims in
  the reports. It stays a switch until a test on unread tools confirms it (docs/ACCURACY.md, plain claims).
- `--decompiled`: a part of a long function now gets the lines of the pseudo-C whose code lies in it, under the
  conditions they run on, and the long function's own task gets the whole C beside its parts' notes. Before, only
  functions short enough for one prompt saw any C. The Ghidra export script writes each line's address for
  this; an older export still imports. The decompiler's address-bearing names are rewritten to maid's on import
  (`FUN_00105c40` becomes `sub_5c40`). Opt-in as before. Measured blind on ten unread tools with the 9B, it made the
  claims less often true (87 of 120 against 97 of 120), so it is not recommended for that (docs/ACCURACY.md).

- Calls through a pointer have names where the code settles them (`callees.py`): an import loaded into a register
  first, or a pointer `GetProcAddress` or `dlsym` looked up under a fixed name, also when another function stored
  it. Windows imports are named in the block view too, where every one of them used to read as a call through a
  pointer, and get the same argument notes Linux imports have. A pointer that could be something else stays
  unnamed.
- Notes for Windows code: which way a text conversion goes, whether a function takes 8-bit or UTF-16 text, which
  field of the process environment block is read, and whether a system call number belongs to the kernel
  (ntdll.dll) or to win32k (win32u.dll).
- The claim gate refuses four more false readings: a text conversion said to go the wrong way, an `A` function given
  wide text or a `W` function 8-bit text, "calls X" where the cited code only holds X's name as a string, and
  "detects a debugger" from a process-environment read of some other field. A function named inside a printed
  message no longer counts as evidence that the code calls it.

### Fixed

- `maid spec` had six kinds of wrong or missing line, found while checking an outside review:
  - a function that writes one byte below the address it is given (`p[-1] = 0`) was said to write into its own frame;
  - "exit status 0" was listed for `exit(n)` where n is a sum that began as 0, and for ways out whose conditions cannot all hold;
  - letters of a text that another function put into a pointer were listed as options when the pointer had held a word of the command line;
  - code after `error(1, ...)`, which ends the program, was read as if it ran after the message;
  - a local whose address was stored straight from the stack pointer (gcc 15 -Os) was taken to be unchanged by the function that got it;
  - a function without a result "returned 0" when its caller next ran `sbb eax, eax`, which does not read what eax held.
- `maid spec` says what more options do: 95% of those that the help texts of 15 real tools name (85% before), and 92% on six
  other tools (57% before; 60% before their causes were looked at). An option is now followed when its variable stays in a register or on the stack, when several
  options share one write or one variable with a bit for each, when a function of the program compares the name, and when
  all it changes is an argument of a call that runs anyway. `bench/optioncheck.py` keeps this score, and `bench/optionfuzz.py` tests the
  lines on random programs: of 1,000 new ones 21 had a wrong line before and none has now, and 76% of what the options change is told (18% before).
- Two options that getopt tells apart (`-r` and `-R` of fdupes) were merged when the help text's names looked alike.
- The rebuild bench left out a report's summary whole when it was longer than its share. It is cut at a line now. It had hit 6 of the
  twelve newest reports, so the next paid round (`job-rebuild-v4-sonnet.sh`) also rewrites those 6 as they should have been shown and compares with them.
- Computed contracts and option lines that were wrong. `bench/runcheck.py` runs each function on made-up arguments in maid's
  own interpreter and holds its lines against what happens: over 90 builds of 15 real tools 27 results and 185 option
  lines were wrong, over 84 builds of programs kept aside 26 results. Now none is.
  - A result made of a loop's counter was given in terms of the counter as it is after the loop (`return v1 + 1` for
    `last = i + 1`), and a condition could be one an earlier time round had passed.
  - "with -x" stood before something that also runs without the option, where the test was `x || other`.
  - The cases of a switch had the wrong numbers when the compiler counts the table from 1.
  - A register pushed only to align the stack (`push rdx ... pop rax`, gcc -Os) was an argument and a result.
  - What is left over in eax was called a result when it was a constant, or when a caller had `or eax, -1` after the call.
- Contracts took for granted that code given an address changes nothing below it. Code with the address of a structure's
  member may go back to where the structure starts (`container_of`); a value there is now unknown after such a call.
- A contract had lost the stack arguments and other known values of a function that shares an address in its frame (#79).
- Pointers that a linker packed (`-z pack-relative-relocs`, DT_RELR) were not read as pointers, so a table of
  functions in such a file was plain data. They are decoded like the unpacked kind.
- Computed facts shown to the model that were wrong. On 23 real tools, 301 of 1,178 functions had at least one; now none
  that `bench/checks/viewcheck.py` can find. A branch condition could name a `cmp` that a later `add` or `and`
  had overruled, or a register that had changed since. An argument note could hold on only one of the ways
  into the call. "Returns ..." left out the paths that end in a jump to another function.
- A call line lists an argument register only when the function called may read it (`argregs.py`), in the
  disassembly and in `values.view`, for every run. `--facts more` states the registers themselves, no longer a count.
- The symbolic executor kept what a local variable held across a call that was given its address (`sscanf(s, "%d", &x)`), so
  the return line gave the old value and a true claim about the new one was refuted.
- A C++ function that ends in a catch block was held never to return, and what followed a call of it was left out of its
  caller's return line. The handlers in an ELF file's exception tables are now read.
- `values.view` said "not from its arguments" of values in the function's own stack frame, which may be arguments.
- The symbolic executor tied the cases of a switch to the wrong numbers when the first case is not 0 and the index is 64 bits wide.
- The symbolic executor kept the old contents of a buffer after `rep stos` or `rep movs` filled it, and the old value of
  registers such an instruction or a one-operand `mul` changes.
- A run could end as "stalled" (exit code 1) with every function done. The coverage figures were read in
  several queries, each seeing the board as it was at that instant, so a task that finished in between was
  counted as closed but not as done. They are now read at one moment. Seen about once in 40 runs of a resume
  test under load.
- Confined runs with a hosted model: the run was refused its own endpoint, a gateway given as `--endpoint` was
  ignored, and a ChatGPT sign-in used a request form that flow does not take. An endpoint on another machine
  named by `$MAID_ENDPOINT` or as `--endpoint=URL` was not reachable from inside.
- True rule-made claims that name a Microsoft C++ import (`?flush@?$basic_ostream@...`) were refused, because the gate
  read only the end of the name. This cost one small Windows tool 33 facts.
- An argument note no longer says a register still holds the value it was copied from when that register was
  overwritten before the call.
- Five kinds of true claims the rules write were refused by the claim gate (found on rules-only runs of xz,
  openssl, bash, as, git and perl, 2026-12-24). A key word inside a quoted message ("generating random key
  material") was taken for a claim about a key; "unreferenced" or "is not used" inside one for a claim that
  nothing calls the function; a role word inside a long option's name (`--flush-timeout`) was taken for a role, which
  cost xz its whole long-option list; two quoted strings that each hold a backquote were read as one `name`;
  and a usage line with a tab in it was refused as a control character (it is now shown escaped, `\t`). The
  checks read the claim's own words as before. The five graded banks replay to the same verdicts.
- `python -m maid` from the home folder was refused ("this process sees the home folder"). Python puts
  the working folder on its module path and the confinement mounted every entry of that path read-only,
  so the whole home folder was visible inside (from any other folder, that folder was). The working
  folder and anything that holds the home folder are no longer mounted as Python folders; if Python or
  maid itself is installed in such a folder, maid says so and runs nothing.

- Forged evidence, rechecked (docs/REVIEW.md S1, 2026-12-12). The S1 name escaping holds, but four other
  routes let the sample's own text pass for tool output. A string such as
  `call 0x1030 ; <CreateRemoteThread@plt>` (printed on the line that loads it, or as a strings.find
  line) made the validator accept "`main` calls CreateRemoteThread@plt"; rule 6 now matches names only
  in the part of a line maid wrote (string literals, strings.find text and data.read bytes taken out),
  and import forms only as whole names. A defined name such as `x.CreateRemoteThread@pltx` held the
  bare import form inside it and was not marked; it is now `sym:` with `@` escaped. A PE resource name
  with a line break added a line to file.layout; resource names go through `safe_name`. A claim with a
  line break in it became a multi-line note record; claim text must be one line, and knowledge-base
  labels and analyst notes are put on one line in kb.match. On the 708 graded claims of the nine
  replay banks the validator accepts exactly the same claims as before.

- A read of the PEB was always headlined "a debugger check through the PEB". anti.py now follows the
  read to the field it touches: only BeingDebugged and NtGlobalFlag say debugger; the loader's
  module list (hand-made import resolution), the OS version, the process parameters, the heap and the
  image base each get their own headline, and a bare PEB load is neutral and low confidence. On an
  11-function labeled bank the old rule was wrong on 8; the new one is right on all 11.

### Added

- The reports mark the claims maid is **sure** of: those the whole-code judge scores 0.85 or more. On 18
  unread generated programs 68 of 70 such claims were true, against 41 of 50 just below; on 8 unread real tools
  87 of 96, against 44 of 64 (docs/ACCURACY.md, iteration 11).

- The judge reads the whole function and is scored by how sure it is (`codejudge.py`, `--judge-style`).
  On ten unseen programs the claims a report states went from 69/88 true to 82/93, with the same
  untrained 9B. A second check on 17 fresh programs found less: 88/114 to 88/110. Pooled that is 78% to
  84%, and the interval still includes no gain (docs/ACCURACY.md, iteration 10).

- The reports say when maid is **unsure** of a claim, and why: the entailment judge disputes it or gave
  no verdict, or it packs more than 25 words into one statement. Nothing is deleted; unsure claims come
  last in the summary, and the head of the report counts them. On 170 of the 9B's claims about ten
  stripped programs it was not tuned on, graded without sight of the mark, 78% of the stated claims
  were true and 49% of the unsure ones (docs/ACCURACY.md, iteration 9).
- Conditional claims are checked by computation (claimcheck3.py): a claim with the branch backwards
  ("returns 1 if they differ") is struck.
- Rule 8: "exfiltration" needs a call that sends data, not only a connection; "command injection" needs
  a call that runs a command.

- Incremental re-checking (`maid recheck`, src/maid/recheck.py). Review stores each claim's code
  verdict (validator, computed checks) under a key of the claim, the content hashes of the evidence
  it cites, the binary, the task and a hash of the checking code's source. `maid recheck` re-checks a
  finished run with today's code and re-runs only the claims whose key changed; it strikes claims
  that now fail (and claims citing their notes), restores claims code struck before that now pass,
  and updates check marks. The judge is not re-asked. The verdicts are in a new `checks` table of the run database.

- Anti-analysis rules, scored on VX-API (bench/vxapi, 621 functions of VX-API compiled with MinGW,
  static): NtQueryInformationProcess and NtSetInformationThread are called debugger checks only with a
  debugger information class (7, 0x1E, 0x1F; 0x11), also when the API is resolved by name; heap
  Flags through the PEB; KUSER_SHARED_DATA's debugger byte; int1 and the trap flag; direct syscall
  stubs and Hell's Gate's stub scan; AMSI/ETW patching; the Ekko sleep pattern; hardware-breakpoint
  reads; code run through a callback API (40 such techniques: 31 found, 0 false). Anti-debug: 4 of 5
  found (0 before), 0 false. On 2,130 functions of benign PE files no new rule fired.
- Payloads: LZNT1 and Xpress decompression (winlz.py); PyInstaller, Node SEA and encoded-script
  stagers (stagers.py), reported by `payload.scan`.
- Memory-safe switch, on by default (`maid --memory-safe on|off|off-flagged`, `$MAID_MEMORY_SAFE`, MCP
  `"memory_safe"`). Off, with the user's terminal code or `maid grant memory-safe-off`, lets six
  optional C/C++ backends (`pip install 'maid[unsafe]'`) read the sample: z3 for proofs and
  counterexamples in the symbolic checks, Unicorn where `--emulate`'s interpreter stops on an
  instruction it does not model, and Capstone, LIEF, rizin and angr in the new `maid xcheck`. Every
  run with it off prints a warning and the report says so; flagged samples stay memory safe unless
  `off-flagged`. `maid doctor` lists the backends. No default path changed (docs/DECISIONS.md).
- API hashing (ideas from smelly_vx's VX-API): Jenkins one-at-a-time, rotr7, SuperFastHash, Murmur3 and
  ror13-with-NUL; an extended table over every export of 27 common DLLs (names from Wine's .spec
  files) and Metasploit's block_api form, used only when two constants of one disassembly range agree
  on the algorithm (0 hits, core or extended, in 29,622 functions of 11 benign PE and ELF files).
- `hash.identify` (emulation on only): runs a function on four probe API names in the confined
  interpreter, names its algorithm when all four agree, and resolves its callers' constants by running
  it over the export list; a rule claim states the computed algorithm.
- Strings naming system-DLL exports used for proxy execution (url.dll FileProtocolHandler, zipfldr
  RouteTheCall, advpack LaunchINFSection, comsvcs MiniDump and others) give a cited hypothesis.

- OS confinement of the analysis, on by default (docs/CONFINE.md). Commands that read a sample or a
  run's database run in a second maid process under bubblewrap (Linux: namespaces, no network but a
  relay to the model server, a narrow file view, seccomp, cgroup memory cap) or sandbox-exec (macOS),
  while a supervisor outside keeps the terminal, keys, grants and audit log. Fails closed;
  `--no-confine` / `MAID_NO_CONFINE=1` opts out with a warning. `maid doctor` probes it.
- Run-and-trace checks for trusted software (docs/TRACE.md). Every analysis has a risky-or-unknown
  switch, on by default (nothing runs). `--no-risky` (MCP `"risky": false`) runs a program the user
  marked with `maid trust add` (a terminal code, bound to the file's sha256), confined (no network;
  user, PID and mount namespaces; temp folder; limits; timeout), under gdb, unless a malware signal
  matches. Claims are checked against the calls, return values and effects the runs showed
  (`check.by = "trace"`); the report says whether the program ran. New commands `maid trust` and
  `maid trace`; `--trace-runs`, `--trace-timeout`, `--trace-evidence` (off until measured).

### Documentation

- A use-it-for-good statement: maid is an educational and research tool (README, TUTORIAL, and an
  Intended Use section in the technical report, PDF rebuilt).
- README Security and risk: the risky-or-unknown switch (on by default, never executes), run-and-trace
  for files you mark trusted with `--no-risky`, and what that confinement does not stop.
- README positions maid as an evidence-backed binary analysis automation framework, and says
  plainly that a head-to-head against a Ghidra-plus-LLM workflow is in progress and not yet won.
- README: a "Correct it" section near the top on marking claims right or wrong from the CLI,
  Ghidra or MCP, and what maid does with the verdicts.
- README pitches maid as a local assistant that is right most of the time and shows its work,
  with an opt-in hosted mode: a local-against-hosted table on the held-out programs (9B 46/64 kept
  true; Claude 94/94 with the judge on, 132/135 with it off), costs, and what the numbers do not show
  (small `-O1` programs, kept-true is not coverage, Claude graders, purpose claims). Frontier grades
  added under docs/paper/data/frontier/. The held-out grades are now described as Claude-graded with a
  human spot check, not "by hand".
- README rewritten to be read top-down: what maid does in four steps, an annotated excerpt of a
  real report on a held-out program with each model claim's grade, and the raw model against the
  gated report on the four held-out programs (61% against 72% true, with intervals).
  A section near the top points to `train-own.sh` for tuning your own model on its mistakes,
  with a marked place for the measured tuned-against-untuned gain, which is not measured yet.
- "Safe by construction" replaced with a Security and risk section: memory-safe parsing,
  static-only by default and the caps lower the risk; untrusted input reaching CPython's C code,
  resource exhaustion, prompt injection and the missing OS sandbox remain. The same caveats are
  in docs/ARCHITECTURE.md (Memory safety), and docs/FORMATS.md now names the opt-in `--emulate`.

### Fixed

- Windows x64 code was read with the System V argument registers by the symbolic executor (it
  compared the format with "pe", which no loader writes). "Returns the first argument" was refuted for
  every function. `_fini` was never named (the rule raised), and any one-jump function was named
  `frame_dummy`. The interpreter kept a register's upper half after a 32-bit shift by 0. A long-sleep
  finding cited an immediate that is shifted before the call. The specialist label "Vulnerability"
  is "Copy, format and command calls".
- Third review (docs/REVIEW-3.md). The symbolic executor prunes a branch as an opaque predicate only
  with a proof: sampling had pruned ordinary branches such as `(a >> 8) == 2`, and true claims
  about the code behind them were refuted. The symbolic checker no longer refutes a register-width
  slip or reads a negated statement as the statement ("never sleeps for 600 seconds" was proved).
  Expression interning is safe across verifier threads. A number is grounded as a shift product
  only on a cited shift; an identity claim needs its algorithm named in the cited match. A worker
  that lost its lease posts nothing, and an attempt's posts are one transaction. The judge's
  evidence is shared out across the cited records instead of cut at the end. HTTP 408 and 429 are
  retried; `maid accuracy score --log` writes into the table.

### Added

- `--limits small|large` and `--prompt-chars`, `--max-claims`, `--part-insns`, `--judge-chars`: the four
  sizes that were constants for a 16K-token model are run settings, stored on the board. The defaults
  are the old values. `--judge-self refuse` stops a run in which the writer would judge its own claims;
  otherwise the run and the report say when it does.
- Model servers other than llama-server: the context size is read from `/v1/models` (`max_model_len`)
  when there is no `/props`, and a request field a stricter server refuses (`cache_prompt`,
  `chat_template_kwargs`) is left out and the request sent again.
- `--ledger-disputes off` keeps judge disputes out of the refuted ledger. `--values on` gives each
  function task a `values.view` record computed by symbolic execution. Both are off or unchanged by
  default; `bench/ab/ab.sh` runs the A/B arms that measure them.
- `maid gatebench`: mutates a run's true rule claims and counts what the validator and the symbolic
  checks still pass. `--replay-dir DIR`: a recorded run (`--record-dir`) replayed with no model.
- Four more shapes in the symbolic checker: the compare argument that holds the caller's input, "the
  same stack buffer", a switch's range and case count, the side of a threshold a value is returned on.

- `maid login` / `maid logout`: save an API key in a 0600 file (the environment wins), sign in to a
  Claude Console account through `ant auth login`, or Sign in with ChatGPT (`--chatgpt`) so
  `--provider openai` draws on a ChatGPT plan. `maid login --status` shows what maid would use.
- `maid frontier`: the frontier baseline and the big-model pass on maid's own test programs only,
  with a cost estimate and a typed yes (or `--yes-spend-up-to`) before anything is sent.

- Hosted providers, opt-in: `--provider anthropic` (Claude, default claude-opus-5-5) or `--provider
  openai` (default gpt-6.2-astra), `--judge-provider` to judge on another provider than the author,
  `--synth-provider`, `--effort`. Keys from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` only; a warning
  and the `remote-endpoint` confirmation before any evidence leaves the machine; replies still
  checked by schemacheck; outages and rate limits fall back like a local server; the report gives
  calls, tokens and an estimated cost. `pip install 'maid[claude]'`, `'maid[openai]'` or
  `'maid[hosted]'`. Local models stay the default.

- Blind role questions in review (`--blind`, default on): a claim that code prints, uses the
  network, encrypts, checks for a debugger, compares a password or runs a command is checked
  against the binary without the claim in view, and struck when nothing in its call reach does it.
- A calibrated keep threshold (`maid accuracy calibrate`, `--calibration`, `--keep-target`,
  `--keep-mode`, `--keep-confidence`): one score per claim from the gate's signals, and a threshold
  with a stated guarantee on held-out graded claims (docs/CALIBRATION.md).
- `--reason-first`: the author reasons in plain text before writing each JSON step.

- `integrations/ghidra/maid_decompile.py`: runs Ghidra headless and writes the `--decompiled`
  export, with clear exit codes when Ghidra or Java is missing or Ghidra fails.
- `bench/selfplay/selfplay.py --runs NAME` for A/B arms, `run --decompile`, and a "role claims" line
  in `grade`.

- `maid serve --engine mlx`: maid's own MLX server for Apple Silicon (`python -m maidmlx`,
  `pip install 'maid[mlx]'`), with JSON-schema constrained output through llguidance, under the
  same memory budget and cap as llama-server.

- `maid accuracy score` prints a Wilson interval and a function-resampled interval beside the
  kept truth rate, the share of true claims the gate kept, the share of functions whose kept claims
  are all true, and the rate by kind, task and claim length. New actions: `compare` (two gates on
  the same claims, or two runs), `signals` (AUROC and risk against coverage of any per-claim
  score), `split` (calibration and test halves that share no function or text), `graders`
  (agreement of two gradings), `plan` (graded claims a target needs).
- Two graded runs on today's code: the 4B (39 of 45 kept claims true) and the 9B (64 of 68).
- `bench/probe/`: activation dump and linear truth-probe fit for the 4B (needs torch on the GPU
  machine; not yet run). `bench/heldout/`: four programs nothing in maid was tuned on.

### Changed

- Validator rule 8 uses a fixed list of 27 roles, each with the evidence it needs (purpose.py). The
  evidence must be on a quoted line, in the cited code of the function the role is about, or in a
  verified record. The rule now applies to identity and relation claims too, and refuses purpose
  phrases outside the list and words of intent. The writer's prompt lists the same roles.
  It replaces the second review's rule 8 (A3) and keeps its grounds for the capability families.
- A function's decompiled C, when imported, is shown first and pinned with its disassembly.
- Every model reply is checked against the JSON schema it was asked for (schemacheck.py); one
  that breaks it is a bad reply, as one that does not parse already was. Servers that accept
  `response_format` and ignore it (mlx_lm.server, Ollama's MLX engine) no longer slip
  wrong-shaped replies through.
- `maid serve` on macOS counts running MLX servers as models in memory.
- The pin records an MLX model's backend, quantisation and a hash over its folder.

## [0.1.0] - unreleased draft

The first release. Static analysis only: maid never runs the file it analyses.

### Dissection

- A kanban board of tasks (triage, sweep, strings, imports, one task per function, data
  objects, flows, interpreters, specialists, rollup) worked by workers with fixed roles,
  leased so two workers never hold one task, and a coordinator that stops only when a coverage
  rule in code holds: every function, every executable byte and every referenced global has
  been accounted for.
- Formats: PE, ELF, Mach-O (thin and fat) and COFF objects, x86 and x86-64; inflated files are
  cut at their padding; stripped Go binaries get names from the pclntab, with the Go runtime and
  standard library grouped into a few tasks.
- Call graph with function-pointer tables, C++ virtual calls and switch jump tables; branch
  logic from a control-flow view; structure fields pooled across functions; Itanium and MSVC
  C++ demangling in pure Python.
- Malware triage: anti-analysis checks ranked by distance from the entry point, checks that end
  the program, XOR decode loops, API hashing, stack strings, crypto constants and key-material
  candidates, packer signatures, and a static benchmark against family write-ups (`maid bench`).

### Claims and checking

- Every claim cites evidence records by ID with an exact quote; a validator checks each quote,
  address and name against the record, twice (when the claim is made and at review).
- Rules write the mechanical claims; the model only interprets. A second model can judge the
  interpretive claims (`--judge-endpoint`); an adversarial critic and
  specialist reviewers (crypto, network, vulnerability, anti-analysis) can downgrade them.
- A ledger keeps refuted claims refuted unless new evidence reopens them; a local knowledge base
  of known functions can name library code, or abstain.
- Disassembly notes for the small model: stack canaries, import roles and argument order,
  arithmetic idioms, decimal values of immediates.
- `maid accuracy sheet|score|replay` measures how many kept claims are true, against graded
  banks in `bench/accuracy/`; the log is [docs/ACCURACY.md](docs/ACCURACY.md).
- `maid judgebench` plants validator-passing false claims to measure the judge.

### Reports and interfaces

- `report.md` and `report.json`, with every citation linked to the evidence file behind it.
- `maid story`: the run as a timeline from the entry point, each step a verified claim.
- `maid diff`: two builds or two samples, functions matched and only the claims that changed.
- `maid feedback`: an analyst marks claims right or wrong (CLI, Ghidra or proposed over MCP);
  verdicts change the report, the ledger, the knowledge base and the accuracy grades.
- `maid mcp`: an MCP server over stdio; the repository is also a Claude Code plugin.
- Ghidra scripts to import a report and to export Ghidra's decompiled C as evidence.

### Running it

- `maid serve` starts llama-server only if the model fits in memory (Apple Silicon unified
  memory or discrete-GPU VRAM), under a memory cap.
- Graceful recovery: model outages wait and retry or fall back to a second endpoint, crashed
  workers release their leases, and a killed run continues with `--resume`.
- `maid run --procs N` runs function workers as separate processes.
- `maid doctor` checks Python, dependencies, tools, the state folder and the audit log.
- `maid --version`; output piped into `head` no longer ends in a traceback.

### Safety

- Memory-safe parsing: pure-Python ELF and PE parsers and a Rust x86 decoder; no C
  disassembler, no ctypes or cffi (enforced by `tests/test_memory_safety.py`).
- Text from the sample is fenced as data in every prompt and inert in the report; names from the
  sample cannot forge evidence.
- User-only actions (a remote model endpoint, analyst verdicts) need a code typed on the
  controlling terminal or a signed one-use grant, and are written to a hash-chained audit log.
- Caps on sections, symbols, memory and MCP requests, so a crafted file fails with an error
  instead of exhausting the machine.

### Packaging

- `pip install .` builds a wheel with the `maid` command; the source distribution carries the
  tests, docs, Ghidra scripts, Claude Code plugin and accuracy banks. `requirements.lock` pins
  every dependency by hash.
- Apache-2.0 license text in `LICENSE`.

[Unreleased]: https://github.com/anotherfifteen/maid/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anotherfifteen/maid/releases/tag/v0.1.0
