"""maid gui: a local web interface over finished and running runs.

It opens each run's database read-only and serves the report, the claims, the evidence records,
the story, a diff of two runs and the task board as JSON, plus one static page that draws them.

It writes in two narrow places only (docs/GUI.md): it can start a run (`maid run`, through
procs.start_gui_run, so the analysis is confined like any other run and can ask for nothing that
needs the user's terminal), and it can queue an analyst verdict as pending (feedback.propose, the
same queue the MCP server uses; applying one stays a terminal action). The server itself never
parses a sample: of a file to analyse it reads the bytes to hash them and its first four bytes.

Three rules keep it safe to leave open while looking at hostile samples:

* Loopback only. The server binds 127.0.0.1, and every request must name that address in its Host
  header, so a web page that rebinds its own name to 127.0.0.1 is refused.
* A per-launch token. Every /api request carries it in a header that a cross-site page cannot set
  without a CORS preflight, which this server never answers.
* Text from the sample is data. The API returns JSON only; the page inserts every string with
  textContent, under a Content-Security-Policy that allows no inline script and no other origin.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
from importlib import resources

from . import __version__
from .board import STATES, Board
from .db import from_db, get_meta
from .evidence import EvidenceStore

STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
TOKEN_HEADER = "X-Maid-Token"
MAX_BODY = 16384         # a POST body is a path, a few options or one verdict
MAX_EVIDENCE = 400_000   # characters of one evidence record sent to the page
BOARD_PER_STATE = 60     # task cards per column; the counts are always whole
SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_SAMPLE = 1 << 30     # bytes of a file the interface will hash and hand to maid run
MAX_TEXT_OUT = 600_000   # characters of a story or diff sent to the page
LOG_TAIL = 6000          # characters of a run's log shown
MAGIC = ((b"\x7fELF", "ELF"), (b"MZ", "PE"), (b"\xcf\xfa\xed\xfe", "Mach-O (64-bit)"), (b"\xce\xfa\xed\xfe", "Mach-O (32-bit)"),
         (b"\xca\xfe\xba\xbe", "Mach-O (universal)"), (b"\xca\xfe\xba\xbf", "Mach-O (universal)"))
LOOPBACK = ("127.0.0.1", "localhost", "::1")
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}")
# what the page may choose for a run, and nothing else: no provider, no --no-risky, no memory-safe off
CHOICES = {"agents": ("multi", "single"), "judge": ("off", "interpretive", "all"), "symbolic": ("on", "off"),
           "limits": ("small", "large")}


class NotARun(ValueError):
    """The path is not a maid run database."""


def home() -> str:
    """Where maid keeps its workspaces (the MCP server's runs) and the GUI's list of opened runs."""
    return os.environ.get("MAID_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "maid")


def job_root() -> str:
    """Where runs started from the interface live: one folder each, holding maid.db, the report and run.log."""
    return os.path.join(home(), "gui-runs")


def run_id(path: str) -> str:
    return hashlib.sha256(os.path.realpath(path).encode()).hexdigest()[:16]


def connect_ro(path: str) -> sqlite3.Connection:
    """A read-only connection: the GUI can never change a run, whatever a handler does."""
    con = sqlite3.connect("file:" + urllib.parse.quote(os.path.abspath(path)) + "?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def check_run(path: str) -> str:
    """The real path of a run database, or NotARun. A folder stands for the maid.db inside it."""
    if os.path.isdir(path):
        path = os.path.join(path, "maid.db")
    path = os.path.realpath(os.path.expanduser(path))
    try:
        with open(path, "rb") as f:
            magic = f.read(len(SQLITE_MAGIC))
    except OSError as e:
        raise NotARun(f"cannot read {path}: {e.strerror or e}") from None
    if magic != SQLITE_MAGIC:
        raise NotARun(f"{path} is not a maid run database")
    try:
        con = connect_ro(path)
        try:
            names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            con.close()
    except sqlite3.Error as e:
        raise NotARun(f"{path}: {e}") from None
    if not {"tasks", "thread", "evidence", "meta"} <= names:
        raise NotARun(f"{path} is not a maid run database")
    return path


class Runs:
    """The runs the GUI knows: those under maid's home, those named on the command line, and those
    the user opened by path (remembered in gui-runs.json). The page only ever names a run by its ID."""

    def __init__(self, extra: list[str] | None = None, remember: bool = True):
        self._lock = threading.Lock()
        self._paths: dict[str, str] = {}
        self._cache: dict[str, tuple[tuple, dict]] = {}
        self._remember = remember
        for p in [*self._saved(), *(extra or [])]:
            try:
                self._add(check_run(p))
            except NotARun:
                if p in (extra or []):
                    raise
        self.rescan()

    def _list_file(self) -> str:
        return os.path.join(home(), "gui-runs.json")

    def _saved(self) -> list[str]:
        if not self._remember:
            return []
        try:
            with open(self._list_file()) as f:
                got = json.load(f)
            return [p for p in got if isinstance(p, str)] if isinstance(got, list) else []
        except (OSError, ValueError):
            return []

    def _add(self, path: str) -> str:
        rid = run_id(path)
        self._paths[rid] = path
        return rid

    def rescan(self) -> None:
        try:
            names = sorted(os.listdir(home()))
        except OSError:
            return
        found = [os.path.join(home(), n) for n in names if n.endswith(".db")]
        try:
            found += [os.path.join(job_root(), n, "maid.db") for n in sorted(os.listdir(job_root()))]
        except OSError:
            pass
        for f in found:
            try:
                path = check_run(f)
            except NotARun:
                continue
            with self._lock:
                self._add(path)

    def expect(self, path: str) -> str:
        """Name a run whose database a starting job is about to create."""
        with self._lock:
            return self._add(os.path.realpath(path))

    def add(self, path: str) -> str:
        path = check_run(path)
        with self._lock:
            rid = self._add(path)
            if self._remember:
                keep = sorted(set(self._saved()) | {path})
                try:
                    os.makedirs(home(), exist_ok=True)
                    tmp = self._list_file() + ".tmp"
                    with open(tmp, "w") as f:
                        json.dump(keep, f)
                    os.replace(tmp, self._list_file())
                except OSError:
                    pass  # the run is still open for this session
        return rid

    def path(self, rid: str) -> str:
        with self._lock:
            p = self._paths.get(rid)
        if p is None:
            raise KeyError(rid)
        return p

    def ids(self) -> list[str]:
        with self._lock:
            return list(self._paths)

    @staticmethod
    def _stamp(path: str) -> tuple:
        out = []
        for p in (path, path + "-wal"):
            try:
                st = os.stat(p)
                out.append((st.st_mtime_ns, st.st_size))
            except OSError:
                out.append(None)
        return tuple(out)

    def report(self, rid: str) -> dict:
        """report.collect() for the run, cached until the database file changes."""
        path = self.path(rid)
        stamp = self._stamp(path)
        with self._lock:
            hit = self._cache.get(rid)
        if hit and hit[0] == stamp:
            return hit[1]
        from .report import collect
        con = connect_ro(path)
        try:
            data = collect(con)
        finally:
            con.close()
        with self._lock:
            self._cache[rid] = (stamp, data)
        return data


def _brief(t: dict) -> dict:
    return {"id": t["id"], "kind": t["kind"], "key": t["key"], "name": t.get("name"), "state": t["state"],
            "lo": t["lo"], "hi": t["hi"], "grade": t.get("grade"), "claims": len(t["claims"]),
            "struck": len(t["disputed"]), "blocked_reason": t.get("blocked_reason")}


def summary(runs: Runs, rid: str) -> dict:
    """One row of the runs table. A run that cannot be read is listed with its error, not hidden."""
    path = runs.path(rid)
    row = {"id": rid, "path": path, "mtime": None}
    if not os.path.exists(path):
        return {**row, "status": "starting", "target": os.path.dirname(path), "functions": {}}
    try:
        row["mtime"] = os.stat(path).st_mtime
        d = runs.report(rid)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as e:
        return {**row, "error": f"{type(e).__name__}: {e}"}
    k = d["knowledge"]["functions"]
    return {**row, "target": d["binary"]["path"], "sha256": d["binary"]["sha256"], "model": d["model"],
            "status": d["status"], "functions": k, "tasks": len(d["tasks"]),
            "claims": sum(len(t["claims"]) for t in d["tasks"]),
            "struck": sum(len(t["disputed"]) for t in d["tasks"])}


def overview(runs: Runs, rid: str) -> dict:
    d = runs.report(rid)
    know = d["knowledge"]
    return {"id": rid, "path": runs.path(rid), "binary": d["binary"], "model": d["model"], "status": d["status"],
            "stall_reason": d["stall_reason"], "coverage": d["coverage"], "callgraph": d["callgraph"],
            "knowledge": {k: know[k] for k in ("functions", "regions", "data", "bytes")},
            "judged": d["judged"], "limits": d["limits"], "dynamic": d["dynamic"],
            "tasks": [_brief(t) for t in d["tasks"]]}


def task(runs: Runs, rid: str, task_id: int) -> dict:
    d = runs.report(rid)
    t = next((x for x in d["tasks"] if x["id"] == task_id), None)
    if t is None:
        raise KeyError(task_id)
    con = connect_ro(runs.path(rid))
    try:
        thread = [{"author": m["author"], "kind": m["kind"], "ts": m["ts"], "body": m["body"]}
                  for m in Board(con).thread(task_id)][-200:]
    finally:
        con.close()
    return {**{k: t[k] for k in ("id", "kind", "key", "name", "state", "lo", "hi", "grade", "attempts", "claims",
                                 "disputed", "rule_rejected", "blocked_reason", "shown_insns", "callsites")},
            "thread": thread}


def evidence(runs: Runs, rid: str, ev: str) -> dict:
    con = connect_ro(runs.path(rid))
    try:
        store = EvidenceStore(con, get_meta(con, "sha256") or "")
        rec = store.get(ev)
        if rec is None:
            raise KeyError(ev)
        text = rec["text"]
        return {"ev": rec["ev_id"], "tool": rec["tool"], "version": rec["version"], "args": rec["args"],
                "lo": rec["lo"], "hi": rec["hi"], "derived_from": rec["derived_from"], "intact": store.intact(rec),
                "text": text[:MAX_EVIDENCE], "truncated": len(text) > MAX_EVIDENCE}
    finally:
        con.close()


def board(runs: Runs, rid: str) -> dict:
    """The kanban board as it is now: whole counts, the first cards of each column, the last moves."""
    if not os.path.exists(runs.path(rid)):
        return {"starting": True}
    con = connect_ro(runs.path(rid))
    try:
        counts = {s: 0 for s in STATES}
        for r in con.execute("SELECT state, COUNT(*) n FROM tasks GROUP BY state"):
            counts[r["state"]] = r["n"]
        cols = {}
        for s in STATES:
            rows = con.execute("SELECT id, kind, key, owner, reviewer, attempts, lo, payload FROM tasks WHERE state=? "
                               "ORDER BY id DESC LIMIT ?", (s, BOARD_PER_STATE)).fetchall()
            cols[s] = [{"id": r["id"], "kind": r["kind"], "key": r["key"], "owner": r["owner"],
                        "reviewer": r["reviewer"], "attempts": r["attempts"], "lo": from_db(r["lo"]),
                        "name": (json.loads(r["payload"] or "{}") or {}).get("name")} for r in rows]
        log = [dict(r) for r in con.execute("SELECT task_id, frm, dst, actor, note, ts FROM transitions "
                                            "ORDER BY id DESC LIMIT 40")]
        workers: dict[str, dict] = {}
        for r in con.execute("SELECT id, kind, key, owner, reviewer, state FROM tasks "
                             "WHERE state IN ('in_progress', 'review')"):
            who = r["reviewer"] if r["state"] == "review" else r["owner"]
            if who:
                workers[who] = {"name": who, "task": r["id"], "kind": r["kind"], "key": r["key"], "state": r["state"]}
        return {"status": get_meta(con, "status"), "stall_reason": get_meta(con, "stall_reason"),
                "model": get_meta(con, "model"), "target": get_meta(con, "path"), "states": list(STATES),
                "counts": counts, "columns": cols, "log": log, "workers": sorted(workers.values(), key=lambda w: w["name"])}
    finally:
        con.close()


def inspect(runs: Runs, path: str) -> dict:
    """What the interface may say about a file before a run: its size, hash and container magic.
    Nothing is parsed here; this process is not confined."""
    path = os.path.realpath(os.path.expanduser(path.strip()))
    try:
        st = os.stat(path)
    except OSError as e:
        raise NotARun(f"cannot read {path}: {e.strerror or e}") from None
    if not os.path.isfile(path):
        raise NotARun(f"{path} is not a file")
    if st.st_size > MAX_SAMPLE:
        raise NotARun(f"{path} is larger than the interface accepts; use maid run in a terminal")
    h, head = hashlib.sha256(), b""
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                head = head or chunk[:4]
                h.update(chunk)
    except OSError as e:
        raise NotARun(f"cannot read {path}: {e.strerror or e}") from None
    sha = h.hexdigest()
    fmt = next((name for magic, name in MAGIC if head.startswith(magic)), None)
    seen = []
    for rid in runs.ids():
        try:
            if os.path.exists(runs.path(rid)) and runs.report(rid)["binary"]["sha256"] == sha:
                seen.append(rid)
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
            continue
    return {"path": path, "name": os.path.basename(path), "size": st.st_size, "sha256": sha, "format": fmt, "runs": seen}


def run_argv(binary: str, folder: str, opts: dict) -> list[str]:
    """The command line of a run the page asked for. Every value is checked against a fixed list or a
    pattern here, and procs.start_gui_run checks the flags again."""
    if not isinstance(opts, dict):
        raise ValueError("options must be an object")
    argv = [sys.executable, "-m", "maid"]
    mem = opts.get("max_memory")
    if mem is not None:
        if isinstance(mem, bool) or not isinstance(mem, (int, float)) or not 1 <= mem <= 512:
            raise ValueError("memory cap must be between 1 and 512 GiB")
        argv += ["--max-memory", f"{float(mem):g}"]
    argv += ["run", binary, "--out", folder, "--db", os.path.join(folder, "maid.db")]
    model = opts.get("model", "local")
    if model == "heuristic":
        argv += ["--model", "heuristic"]
    elif model == "local":
        argv += ["--model", "openai"]
        endpoint, name = opts.get("endpoint"), opts.get("model_name")
        if endpoint:
            url = urllib.parse.urlsplit(str(endpoint))
            if url.scheme != "http" or url.hostname not in LOOPBACK or url.username or len(str(endpoint)) > 200:
                raise ValueError("the model server must be an http address on this machine (127.0.0.1 or localhost)")
            argv += ["--endpoint", str(endpoint)]
        if name:
            if not isinstance(name, str) or not MODEL_NAME.fullmatch(name):
                raise ValueError("model name: letters, digits and . _ : / - only")
            argv += ["--model-name", name]
    else:
        raise ValueError("model must be local or heuristic; a hosted provider needs your confirmation in a terminal")
    for key, allowed in CHOICES.items():
        v = opts.get(key)
        if v is None:
            continue
        if v not in allowed:
            raise ValueError(f"{key} must be one of {', '.join(allowed)}")
        argv += ["--" + key, v]
    unknown = set(opts) - {"model", "endpoint", "model_name", "max_memory", *CHOICES}
    if unknown:
        raise ValueError(f"not an option the interface sets: {', '.join(sorted(unknown))}")
    return argv


class Jobs:
    """Runs started from the interface. Each has a folder under job_root(); the process is ours only
    while this server lives, but the run is its own session and keeps going (and stays resumable)."""

    def __init__(self, runs: Runs):
        self.runs = runs
        self._lock = threading.Lock()
        self._procs: dict[str, object] = {}

    def _folder(self, jid: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{16}-\d{1,6}", jid):
            raise KeyError(jid)
        return os.path.join(job_root(), jid)

    def _meta(self, jid: str) -> dict:
        try:
            with open(os.path.join(self._folder(jid), "job.json")) as f:
                return json.load(f)
        except (OSError, ValueError):
            raise KeyError(jid) from None

    def _launch(self, jid: str, argv: list[str]) -> None:
        from . import procs
        folder = self._folder(jid)
        with open(os.path.join(folder, "run.log"), "a") as f:
            f.write(f"\n--- {time.strftime('%Y-%m-%d %H:%M:%S')} maid gui starts: maid {' '.join(argv[3:])}\n")
        with self._lock:
            old = self._procs.get(jid)
            if old is not None and old.poll() is None:
                raise ValueError("this run is already going")
            self._procs[jid] = procs.start_gui_run(argv, os.path.join(folder, "run.log"))

    def start(self, path: str, opts: dict) -> dict:
        info = inspect(self.runs, path)
        if info["format"] is None:
            raise ValueError("not a PE, ELF or Mach-O file by its first bytes")
        run_argv(info["path"], job_root(), opts)  # refuse bad options before anything is created
        os.makedirs(job_root(), mode=0o700, exist_ok=True)
        n = 1
        while True:  # mkdir is the lock: two starts never share a folder
            jid = f"{info['sha256'][:16]}-{n}"
            try:
                os.mkdir(os.path.join(job_root(), jid), 0o700)
                break
            except FileExistsError:
                n += 1
        folder = self._folder(jid)
        argv = run_argv(info["path"], folder, opts)
        with open(os.path.join(folder, "job.json"), "w") as f:
            json.dump({"id": jid, "binary": info["path"], "sha256": info["sha256"], "argv": argv, "started": time.time()}, f)
        rid = self.runs.expect(os.path.join(folder, "maid.db"))
        self._launch(jid, argv)
        return {"job": jid, "run": rid}

    def resume(self, jid: str) -> dict:
        meta = self._meta(jid)
        argv = [a for a in meta["argv"] if a != "--resume"]
        argv[0] = sys.executable
        self._launch(jid, [*argv, "--resume"])
        return self.status(jid)

    def stop(self, jid: str) -> dict:
        from . import procs
        self._meta(jid)
        with self._lock:
            p = self._procs.get(jid)
        if p is None or p.poll() is not None:
            raise ValueError("this interface is not running that job (a run started elsewhere is stopped where it was started)")
        procs.stop_gui_run(p)
        return self.status(jid)

    def status(self, jid: str) -> dict:
        meta = self._meta(jid)
        folder = self._folder(jid)
        with self._lock:
            p = self._procs.get(jid)
        rc = p.poll() if p is not None else None
        state = "untracked" if p is None else "running" if rc is None else "exited"
        try:
            with open(os.path.join(folder, "run.log"), "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - 4 * LOG_TAIL))
                log = f.read().decode("utf-8", "replace")[-LOG_TAIL:]
        except OSError:
            log = ""
        return {"id": jid, "run": run_id(os.path.join(folder, "maid.db")), "binary": meta.get("binary"),
                "started": meta.get("started"), "state": state, "exit": rc, "log": log,
                "command": "maid " + " ".join(meta["argv"][3:])}

    def for_run(self, rid: str) -> dict | None:
        try:
            names = os.listdir(job_root())
        except OSError:
            return None
        for jid in names:
            if re.fullmatch(r"[0-9a-f]{16}-\d{1,6}", jid) and run_id(os.path.join(job_root(), jid, "maid.db")) == rid:
                try:
                    return self.status(jid)
                except KeyError:
                    return None
        return None


def story_md(runs: Runs, rid: str) -> dict:
    from . import story
    con = connect_ro(runs.path(rid))
    try:
        md = story.markdown(story.build(con))
    finally:
        con.close()
    return {"markdown": md[:MAX_TEXT_OUT], "truncated": len(md) > MAX_TEXT_OUT}


def diff_md(runs: Runs, old: str, new: str) -> dict:
    from . import diff
    a, b = connect_ro(runs.path(old)), connect_ro(runs.path(new))
    try:
        md = diff.markdown(diff.compare(a, b))
    finally:
        a.close()
        b.close()
    return {"markdown": md[:MAX_TEXT_OUT], "truncated": len(md) > MAX_TEXT_OUT}


def verdicts(runs: Runs, rid: str) -> dict:
    from . import feedback
    con = connect_ro(runs.path(rid))
    try:
        rows = feedback.rows(con)
    finally:
        con.close()
    keep = ("id", "claim_id", "task_id", "claim", "verdict", "why", "correction", "name", "source", "status", "created")
    return {"verdicts": [{k: r.get(k) for k in keep} for r in rows][-500:], "db": runs.path(rid)}


def propose_verdict(runs: Runs, rid: str, item: dict) -> dict:
    """Queue one verdict as pending: the interface's one write to a run. The claim text is looked up
    by ID from the run (feedback.check), and nothing changes until the user applies it in a terminal."""
    from . import feedback
    from .db import connect
    if not isinstance(item, dict):
        raise feedback.BadVerdict("a verdict is an object")
    clean = {k: item[k] for k in ("claim", "verdict", "why", "correction", "name") if item.get(k) not in (None, "")}
    con = connect(runs.path(rid))
    try:
        ids = feedback.propose(con, [clean], "gui")
    finally:
        con.close()
    return {"queued": ids, "db": runs.path(rid)}


def drop_verdicts(runs: Runs, rid: str, ids) -> dict:
    from . import feedback
    from .db import connect
    if not isinstance(ids, list) or not ids or len(ids) > 500 or not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
        raise ValueError("ids: a list of verdict numbers")
    con = connect(runs.path(rid))
    try:
        return {"dropped": feedback.drop(con, ids)}
    finally:
        con.close()


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "maid-gui/" + __version__
    protocol_version = "HTTP/1.1"
    runs: Runs
    jobs: Jobs
    token: str
    hosts: frozenset[str]

    def log_message(self, fmt, *args):  # quiet: request lines can carry text from the sample's names
        pass

    # --- plumbing -------------------------------------------------------------------------------
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def _fail(self, code: int, why: str) -> None:
        self._json(code, {"error": why})

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in self.hosts

    def _authed(self) -> bool:
        got = self.headers.get(TOKEN_HEADER) or ""
        return hmac.compare_digest(got.encode(), self.token.encode())

    # --- routes ---------------------------------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._fail(403, "this server answers only on its own loopback address")
        url = urllib.parse.urlsplit(self.path)
        if url.path in STATIC:
            name, ctype = STATIC[url.path]
            body = resources.files("maid").joinpath("gui_static", name).read_bytes()
            return self._send(200, body, ctype)
        if not url.path.startswith("/api/"):
            return self._fail(404, "not found")
        if not self._authed():
            return self._fail(401, "missing or wrong token: open the address maid gui printed")
        parts = [urllib.parse.unquote(p) for p in url.path.split("/")[2:]]
        try:
            return self._json(200, self._api(parts))
        except KeyError:
            return self._fail(404, "not found")
        except (sqlite3.Error, OSError, ValueError, TypeError) as e:
            return self._fail(500, f"{type(e).__name__}: {e}")

    do_HEAD = do_GET

    def _api(self, parts: list[str]):
        runs = self.runs
        if parts == ["runs"]:
            runs.rescan()
            rows = [summary(runs, rid) for rid in runs.ids()]
            rows.sort(key=lambda r: r.get("mtime") or 0, reverse=True)
            return {"runs": rows, "home": home(), "version": __version__}
        if len(parts) >= 2 and parts[0] == "runs":
            rid, rest = parts[1], parts[2:]
            if not rest:
                return overview(runs, rid)
            if rest == ["board"]:
                return board(runs, rid)
            if len(rest) == 2 and rest[0] == "tasks" and rest[1].isdigit():
                return task(runs, rid, int(rest[1]))
            if len(rest) == 2 and rest[0] == "evidence":
                return evidence(runs, rid, rest[1])
            if rest == ["story"]:
                return story_md(runs, rid)
            if len(rest) == 2 and rest[0] == "diff":
                return diff_md(runs, rest[1], rid)
            if rest == ["verdicts"]:
                return verdicts(runs, rid)
            if rest == ["job"]:
                return {"job": self.jobs.for_run(rid)}
        if len(parts) == 2 and parts[0] == "jobs":
            return self.jobs.status(parts[1])
        raise KeyError("/".join(parts))

    def do_POST(self):
        if not self._host_ok():
            return self._fail(403, "this server answers only on its own loopback address")
        origin = self.headers.get("Origin")
        if origin is not None and urllib.parse.urlsplit(origin).netloc.lower() not in self.hosts:
            return self._fail(403, "cross-site request refused")
        if not self._authed():
            return self._fail(401, "missing or wrong token: open the address maid gui printed")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self._fail(415, "send JSON")
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY:
            return self._fail(413, "body missing or too large")
        try:
            body = json.loads(self.rfile.read(n))
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._fail(400, "send a JSON object")
        parts = [urllib.parse.unquote(p) for p in urllib.parse.urlsplit(self.path).path.split("/")[2:]]
        from .feedback import BadVerdict
        try:
            return self._json(200, self._post(parts, body))
        except KeyError:
            return self._fail(404, "not found")
        except (NotARun, BadVerdict, ValueError) as e:
            return self._fail(400, str(e))
        except (sqlite3.Error, OSError, TypeError) as e:
            return self._fail(500, f"{type(e).__name__}: {e}")

    def _post(self, parts: list[str], body: dict):
        path = body.get("path")
        if parts in (["runs"], ["inspect"], ["jobs"]) and (not isinstance(path, str) or not path.strip()):
            raise ValueError("give a path")
        if parts == ["runs"]:
            return {"id": self.runs.add(path.strip())}
        if parts == ["inspect"]:
            return inspect(self.runs, path)
        if parts == ["jobs"]:
            return self.jobs.start(path, body.get("options") or {})
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] in ("stop", "resume"):
            return self.jobs.stop(parts[1]) if parts[2] == "stop" else self.jobs.resume(parts[1])
        if len(parts) == 3 and parts[0] == "runs" and parts[2] == "verdicts":
            return propose_verdict(self.runs, parts[1], body)
        if len(parts) == 4 and parts[0] == "runs" and parts[2:] == ["verdicts", "drop"]:
            return drop_verdicts(self.runs, parts[1], body.get("ids"))
        raise KeyError("/".join(parts))


def make_server(runs: Runs, port: int = 0, token: str | None = None) -> tuple[http.server.ThreadingHTTPServer, str]:
    """The server (not yet serving) and its token. Tests use this; `maid gui` wraps it."""
    token = token or secrets.token_urlsafe(24)
    handler = type("BoundHandler", (Handler,), {"runs": runs, "jobs": Jobs(runs), "token": token, "hosts": frozenset()})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    real = srv.server_address[1]
    handler.hosts = frozenset({f"127.0.0.1:{real}", f"localhost:{real}"})
    return srv, token


def address(srv, token: str) -> str:
    """The address to open. The token rides in the fragment, which browsers never send to a server
    or write to its log; the page moves it to sessionStorage and clears the address bar."""
    return f"http://127.0.0.1:{srv.server_address[1]}/#t={token}"


def serve(dbs: list[str], port: int = 0) -> int:
    """Serve until Ctrl-C. maid starts no other program (tests/test_memory_safety.py), so it prints
    the address for the user to open and does not launch a browser."""
    runs = Runs(dbs)
    srv, token = make_server(runs, port)
    print(f"maid gui: open {address(srv, token)}\n(only this machine can reach it; Ctrl-C stops it)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
