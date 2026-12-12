# The web interface (`maid gui`)

`maid gui` serves a local page over the runs on this machine: the list of runs, a report with every
claim and the evidence it cites, and the task board of a run in progress.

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

Three themes: light, dark and AMOLED (true black). The choice is kept in the browser.

## What it does not do yet

It is a reader. Starting, pausing and resuming a run, the verdict buttons (today:
`maid feedback mark`), the story and diff views, and the downloadable desktop app that wraps this
page are the next steps. When the interface starts runs it will do so through `maid run`, so the
analysis stays inside the OS confinement (docs/CONFINE.md).

## Safety

The page will be open while you look at hostile samples, and everything a sample contains (strings,
symbol names, disassembly, claim text quoting them) ends up on it.

| Risk | What stops it |
|---|---|
| Sample text runs as script in the page | The API returns JSON only. The page inserts every string with `textContent` and never builds HTML from text. The Content-Security-Policy allows scripts and styles from this server only: no inline script, no inline style, no other origin. `tests/test_gui.py` fails if an HTML sink appears in `app.js`. |
| Another web page reads or drives the interface | The server binds 127.0.0.1. Every `/api` request needs the per-launch token in the `X-Maid-Token` header, which a cross-site page cannot send without a CORS preflight that the server never answers. |
| DNS rebinding (a hostile name that resolves to 127.0.0.1) | Every request must carry `Host: 127.0.0.1:<port>` or `localhost:<port>`; anything else gets 403. |
| The token leaks | It travels in the address fragment, which browsers do not send to servers or put in a Referer. The page moves it to session storage and clears the address bar. `Referrer-Policy: no-referrer` is set. |
| The interface damages a run | Every database is opened with SQLite's `mode=ro`. There is no write path. |
| A path opened from the page reads other files | Only a file that starts with the SQLite magic and holds maid's tables is accepted, and it is opened read-only as a database. The page names runs by ID, never by path. |

The server itself is not confined (it is in `confine.UNCONFINED`): it never opens a sample, only run
databases that maid wrote, and it needs its loopback socket. Anyone who can already run programs as
you on this machine can read the token from the terminal; the interface protects against web pages
and against the sample's text, not against your own account.

## Design

- `src/maid/gui.py`: the server. Standard library only (`http.server`, `sqlite3`). The report is
  `report.collect()`, cached until the database file changes, so the page and `report.md` cannot
  disagree.
- `src/maid/gui_static/`: one page, one script, one stylesheet. Plain JavaScript with no build step
  and no dependency, so what ships is what is in the repository.
