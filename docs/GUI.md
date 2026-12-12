# The web interface (`maid gui`)

`maid gui` serves a local page over the runs on this machine: the list of runs, a report with every
claim and the evidence it cites, the story and diff views, your verdicts, and the task board of a
run in progress. It can also start, stop and resume a run. The desktop app (below) is the same page
in its own window.

```
maid gui                 # lists the runs under maid's home (~/.cache/maid, or $MAID_HOME)
maid gui --db maid-out   # also list this run (a folder holding maid.db, or the file itself)
maid gui --port 8765     # a fixed port instead of any free one
```

It prints an address such as `http://127.0.0.1:41873/#t=…`. Open it in a browser on the same
machine. maid starts no other program, so it does not open the browser for you.

## What it shows

- **Runs.** Every run it knows, with its model, status, and a bar of how many functions are
  verified, interpreted, accounted for and unresolved. A run elsewhere on disk is opened by path and
  remembered in `gui-runs.json` under maid's home.
- **Report.** The file, the count of functions read out of all functions, call targets left
  unresolved, claims kept and struck. Pick a function or task to see its claims. A claim's coloured
  edge says how far to trust it: blue for proved by a check, yellow for a model claim that passed
  review, grey for a rules fact, red for struck. Open a claim to see its citations; the cited lines
  are highlighted in the evidence record, which is the exact tool output the run stored.
- **Board.** Backlog, in progress, review, done and blocked, which agent holds what, any task's
  thread, and the last moves. It refreshes while the run is not complete.

- **Story and Diff.** The same text `maid story` and `maid diff` print: the timeline from the entry
  point, and what changed against an older run of your choice.
- **Feedback.** The verdicts waiting for you and the ones already applied.

Three themes: light, dark and AMOLED (true black). The choice is kept in the browser.

## Starting a run

Type the path of a program under **Analyse a file** (the desktop app's File menu has a native file
dialog for this). The page shows its size, SHA256, format by its first bytes, and any earlier run of
the same file, then the choices a run may be given from here:

| Choice | Values |
|---|---|
| Model | the local model server (optionally its `http://127.0.0.1…` address and model name), or no model (rules only) |
| Agents | multi, single |
| Judge | interpretive claims, every claim, off |
| Symbolic checks | on, off |
| Size limits | default, small, large |
| Memory cap | 1 to 512 GiB (`maid --max-memory`) |

The page shows the equivalent terminal command before you start. The run is `maid run` itself,
started as its own process through maid's normal entry point, so it is confined exactly like a run
typed in a terminal (docs/CONFINE.md). Its folder is `gui-runs/<sha256 prefix>-<n>` under maid's
home, with `run.log` beside the database. **Stop and keep** interrupts it (the board is kept);
**Resume** continues it with `--resume`. Closing the page, the window or `maid gui` does not stop a
run: it keeps going and can be opened again later.

What the page cannot choose, on purpose: a hosted provider, `--no-risky` (running the program),
`--memory-safe off`, `--no-confine`. Each of those needs your confirmation in a terminal, a run
started here has no terminal, and both the server (`gui.run_argv`) and the launcher
(`procs.start_gui_run`) refuse any other flag.

## Verdicts

Every claim has **Right**, **Wrong** and **Correct it…** with an optional reason. Pressing one only
queues the verdict as pending, the same queue Ghidra and the MCP server write to
([USAGE.md](USAGE.md#maid-feedback)). A queued verdict changes no claim, no status and nothing in the knowledge base.
The Feedback tab lists what is waiting, lets you drop an entry, and shows the command that applies
them, which asks for your confirmation in a terminal:

```
maid feedback accept --db PATH
```

## The desktop app

`desktop/` is a small Rust program (Tauri 2) that starts `python -m maid gui`, shows its page in
the system web view (WebKit on macOS, WebKitGTK on Linux; no bundled browser), and adds a File menu
with native dialogs: **Analyse a Program…** and **Open a Run Folder…**. Choosing a path only hands
it to the page, as if you had typed it.

The app is Rust. The web view is the operating system's own browser engine (C++), which maid does
not ship; it draws the same page any browser would, under the same Content-Security-Policy.

The page has no channel into the app: the app defines no commands, the Tauri script API is off, and
the window refuses to navigate anywhere but the server's own address. It finds Python in this
order: `$MAID_PYTHON`, the Python packed inside the app, `python3` on the PATH.

| Package | Build it with | Notes |
|---|---|---|
| Arch Linux | `cd desktop/packaging/arch && makepkg -si` | Uses the system Python and `webkit2gtk-4.1`. Installs `maid` and `maid-desktop`. |
| macOS `.dmg` (Apple silicon) | `desktop/packaging/build.sh dmg` | Carries its own Python with maid installed. Unsigned: the first launch needs right-click, Open. |
| Linux AppImage | `desktop/packaging/build.sh appimage` | Carries its own Python. For bubblewrap confinement, bubblewrap must be installed on the host. |
| Just the window | `desktop/packaging/build.sh plain` | For a machine that already has `pip install maid`. |

The two self-contained packages need a standalone Python archive that you name together with its
published SHA256 (`PYTHON_ARCHIVE`, `PYTHON_SHA256`; see the top of `build.sh`); nothing is unpacked
unless the checksum matches, and maid's dependencies are installed with the hashes in
`requirements.lock`. Packages are built on the machine they are for. There are no prebuilt
downloads yet: those need a release workflow, and it needs GitHub Actions.

Tested so far: the window was built and run on Linux (Ubuntu 24.04, WebKitGTK 2.52), its unit tests
pass, and the AppImage bundling step ran there without a packed Python (77 MiB; the window binary
alone is 4 MiB). Not run yet: the macOS build and `.dmg`, an AppImage with the packed Python, and
the PKGBUILD on Arch.

## Safety

The page will be open while you look at hostile samples, and everything a sample contains (strings,
symbol names, disassembly, claim text quoting them) ends up on it.

| Risk | What stops it |
|---|---|
| Sample text runs as script in the page | The API returns JSON only. The page inserts every string with `textContent` and never builds HTML from text. The Content-Security-Policy allows scripts and styles from this server only: no inline script, no inline style, no other origin. `tests/test_gui.py` fails if an HTML sink appears in `app.js`. |
| Another web page reads or drives the interface | The server binds 127.0.0.1. Every `/api` request needs the per-launch token in the `X-Maid-Token` header, which a cross-site page cannot send without a CORS preflight that the server never answers. |
| DNS rebinding (a hostile name that resolves to 127.0.0.1) | Every request must carry `Host: 127.0.0.1:<port>` or `localhost:<port>`; anything else gets 403. |
| The token leaks | It travels in the address fragment, which browsers do not send to servers or put in a Referer. The page moves it to session storage and clears the address bar. `Referrer-Policy: no-referrer` is set. |
| The interface damages a run | Reading opens every database with SQLite's `mode=ro`. The only write to a run's database is a pending verdict, through the same `feedback.propose` Ghidra uses; applying one needs `maid feedback accept` in a terminal. |
| A page request starts something dangerous | The only process the server starts is `python -m maid [--max-memory N] run FILE` with flags from a fixed list, as an argument list, never through a shell. Options are checked against fixed values twice (`gui.run_argv`, `procs.start_gui_run`); a model server must be an `http` address on 127.0.0.1 or localhost. No hosted provider, `--no-risky`, `--memory-safe off` or `--no-confine` can be asked for. |
| A path typed into the page reads other files | "Analyse a file" reads a file's size, hash and first bytes, and shows only those; it does not parse it. The analysis itself happens in the confined run. |
| A run path opened from the page reads other files | Only a file that starts with the SQLite magic and holds maid's tables is accepted, and it is opened read-only as a database. The page names runs by ID, never by path. |

The server itself is not confined (it is in `confine.UNCONFINED`): it never parses a sample, only
hashes one and reads run databases that maid wrote, and it needs its loopback socket. The runs it
starts are confined. Anyone who can already run programs as
you on this machine can read the token from the terminal; the interface protects against web pages
and against the sample's text, not against your own account.

## Design

- `src/maid/gui.py`: the server. Standard library only (`http.server`, `sqlite3`). The report is
  `report.collect()`, cached until the database file changes, so the page and `report.md` cannot
  disagree.
- `src/maid/procs.py`: `start_gui_run` and `stop_gui_run`, beside the worker launcher, so the list of
  files allowed to start a process stays at two (`tests/test_memory_safety.py`).
- `desktop/`: the window (`src/main.rs`), its icons, and the package builds.
- `src/maid/gui_static/`: one page, one script, one stylesheet. Plain JavaScript with no build step
  and no dependency, so what ships is what is in the repository.
