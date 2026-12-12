"""maid gui: a local web interface over finished and running runs.

It is a reader. It opens each run's database read-only, serves the report, the claims, the
evidence records and the task board as JSON, and serves one static page that draws them. It starts
no analysis and writes nothing to a run (docs/GUI.md).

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
import secrets
import sqlite3
import threading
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
MAX_BODY = 4096          # the only POST body is a path
MAX_EVIDENCE = 400_000   # characters of one evidence record sent to the page
BOARD_PER_STATE = 60     # task cards per column; the counts are always whole
SQLITE_MAGIC = b"SQLite format 3\x00"


class NotARun(ValueError):
    """The path is not a maid run database."""


def home() -> str:
    """Where maid keeps its workspaces (the MCP server's runs) and the GUI's list of opened runs."""
    return os.environ.get("MAID_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "maid")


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
        for n in names:
            if n.endswith(".db"):
                try:
                    path = check_run(os.path.join(home(), n))
                except NotARun:
                    continue
                with self._lock:
                    self._add(path)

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


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "maid-gui/" + __version__
    protocol_version = "HTTP/1.1"
    runs: Runs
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
        raise KeyError("/".join(parts))

    def do_POST(self):
        if not self._host_ok():
            return self._fail(403, "this server answers only on its own loopback address")
        origin = self.headers.get("Origin")
        if origin is not None and urllib.parse.urlsplit(origin).netloc.lower() not in self.hosts:
            return self._fail(403, "cross-site request refused")
        if not self._authed():
            return self._fail(401, "missing or wrong token: open the address maid gui printed")
        if urllib.parse.urlsplit(self.path).path != "/api/runs":
            return self._fail(404, "not found")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self._fail(415, "send JSON")
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY:
            return self._fail(413, "body missing or too large")
        try:
            path = json.loads(self.rfile.read(n)).get("path")
        except (ValueError, AttributeError):
            path = None
        if not isinstance(path, str) or not path.strip():
            return self._fail(400, "give the path of a run folder or its maid.db")
        try:
            return self._json(200, {"id": self.runs.add(path.strip())})
        except NotARun as e:
            return self._fail(400, str(e))


def make_server(runs: Runs, port: int = 0, token: str | None = None) -> tuple[http.server.ThreadingHTTPServer, str]:
    """The server (not yet serving) and its token. Tests use this; `maid gui` wraps it."""
    token = token or secrets.token_urlsafe(24)
    handler = type("BoundHandler", (Handler,), {"runs": runs, "token": token, "hosts": frozenset()})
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
