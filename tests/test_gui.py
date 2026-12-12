"""maid gui: the local web interface. The server must refuse anything but its own loopback address
and token, the page must treat sample text as text, reading must never change a run, and the two
things the page may change (start a run with a fixed set of flags, queue a verdict as pending) must
not reach anything that needs the user's confirmation in a terminal."""

import http.client
import json
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time

import pytest

from maid import gui

ROOT = pathlib.Path(__file__).resolve().parent.parent
BANK = ROOT / "bench" / "accuracy" / "combo-4b-20261208.db"
STATIC = ROOT / "src" / "maid" / "gui_static"


@pytest.fixture()
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("MAID_HOME", str(tmp_path / "home"))
    db = tmp_path / "run" / "maid.db"
    db.parent.mkdir()
    shutil.copy(BANK, db)
    runs = gui.Runs([str(db)])
    srv, token = gui.make_server(runs)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, token, db
    srv.shutdown()
    srv.server_close()


def call(srv, method, path, token=None, host=None, body=None, headers=None):
    port = srv.server_address[1]
    con = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": host or f"127.0.0.1:{port}", **(headers or {})}
    if token is not None:
        h[gui.TOKEN_HEADER] = token
    if body is not None:
        h.setdefault("Content-Type", "application/json")
    con.request(method, path, body=body, headers=h)
    r = con.getresponse()
    raw = r.read()
    con.close()
    return r, raw


def get(srv, token, path):
    r, raw = call(srv, "GET", path, token)
    assert r.status == 200, raw
    return json.loads(raw)


def test_page_is_served_with_a_strict_policy(server):
    srv, _, _ = server
    r, raw = call(srv, "GET", "/")
    assert r.status == 200 and b"<script src=\"/app.js\">" in raw
    csp = r.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe" not in csp
    assert r.getheader("X-Content-Type-Options") == "nosniff"


def test_api_needs_the_token(server):
    srv, token, _ = server
    assert call(srv, "GET", "/api/runs")[0].status == 401
    assert call(srv, "GET", "/api/runs", token + "x")[0].status == 401
    assert call(srv, "GET", "/api/runs", token)[0].status == 200


def test_other_host_names_are_refused(server):
    """DNS rebinding: a page at evil.example that resolves to 127.0.0.1 sends its own Host."""
    srv, token, _ = server
    port = srv.server_address[1]
    for host in ("evil.example", f"evil.example:{port}", "127.0.0.1", f"127.0.0.1:{port + 1}"):
        assert call(srv, "GET", "/api/runs", token, host=host)[0].status == 403
        assert call(srv, "GET", "/", host=host)[0].status == 403


def test_cross_site_post_is_refused(server):
    srv, token, db = server
    body = json.dumps({"path": str(db)})
    assert call(srv, "POST", "/api/runs", token, body=body, headers={"Origin": "http://evil.example"})[0].status == 403
    assert call(srv, "POST", "/api/runs", token, body=body, headers={"Content-Type": "text/plain"})[0].status == 415
    assert call(srv, "POST", "/api/runs", None, body=body)[0].status == 401
    port = srv.server_address[1]
    r, raw = call(srv, "POST", "/api/runs", token, body=body, headers={"Origin": f"http://127.0.0.1:{port}"})
    assert r.status == 200 and json.loads(raw)["id"] == gui.run_id(str(db))


def test_only_run_databases_open(server, tmp_path):
    srv, token, _ = server
    junk = tmp_path / "notes.db"
    junk.write_text("not a database")
    for path in (str(junk), str(tmp_path / "missing.db"), "/etc/passwd", ""):
        r, raw = call(srv, "POST", "/api/runs", token, body=json.dumps({"path": path}))
        assert r.status == 400, raw
    assert call(srv, "GET", "/api/runs/../../etc/passwd", token)[0].status == 404
    assert call(srv, "GET", "/app.js/../gui.py")[0].status == 404


def test_report_claims_and_evidence(server):
    srv, token, db = server
    rid = gui.run_id(str(db))
    rows = get(srv, token, "/api/runs")["runs"]
    assert [r["id"] for r in rows] == [rid] and rows[0]["status"] == "complete"
    over = get(srv, token, f"/api/runs/{rid}")
    assert sum(over["knowledge"]["functions"].values()) == over["coverage"]["functions_total"]
    brief = next(t for t in over["tasks"] if t["kind"] == "func" and t["claims"])
    task = get(srv, token, f"/api/runs/{rid}/tasks/{brief['id']}")
    assert len(task["claims"]) == brief["claims"] and task["thread"]
    cite = task["claims"][0]["cites"][0]
    ev = get(srv, token, f"/api/runs/{rid}/evidence/{cite['ev']}")
    assert ev["intact"] and cite["quote"] in ev["text"]
    assert call(srv, "GET", f"/api/runs/{rid}/evidence/ev:000000000000", token)[0].status == 404
    assert call(srv, "GET", f"/api/runs/{rid}/tasks/999999", token)[0].status == 404
    board = get(srv, token, f"/api/runs/{rid}/board")
    assert board["counts"]["done"] == len(over["tasks"]) and set(board["columns"]) == set(board["states"])


def test_reading_never_writes_the_run(server):
    srv, token, db = server
    before = db.read_bytes()
    rid = gui.run_id(str(db))
    for path in ("/api/runs", f"/api/runs/{rid}", f"/api/runs/{rid}/board", f"/api/runs/{rid}/tasks/1"):
        get(srv, token, path)
    assert db.read_bytes() == before
    con = gui.connect_ro(str(db))
    with pytest.raises(Exception):
        con.execute("DELETE FROM tasks")
    con.close()


def test_the_page_never_builds_html_from_text():
    """Sample text reaches the page through textContent only: no HTML sinks, no inline script or
    style, nothing loaded from another origin."""
    js = (STATIC / "app.js").read_text()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                 "srcdoc", "javascript:"):
        assert sink not in js, sink
    assert not re.search(r"setAttribute\(\s*['\"](on\w+|style|href|src)['\"]", js)
    html = (STATIC / "index.html").read_text()
    assert not re.search(r"\son\w+\s*=", html) and "style=" not in html and "<style" not in html
    for f in ("index.html", "app.js", "app.css"):
        assert not re.search(r"https?://(?!127\.0\.0\.1)", (STATIC / f).read_text()), f


def test_three_themes_and_amoled_is_true_black():
    css = (STATIC / "app.css").read_text()
    for theme in ("light", "dark", "amoled"):
        assert f"[data-theme={theme}]" in css and f'value="{theme}"' in (STATIC / "index.html").read_text()
    amoled = css.split("[data-theme=amoled]{")[1].split("}")[0]
    assert "--bg:#000;" in amoled and "--pn:#000;" in amoled


def post(srv, token, path, obj, want=200):
    r, raw = call(srv, "POST", path, token, body=json.dumps(obj))
    assert r.status == want, raw
    return json.loads(raw)


def test_run_options_are_a_fixed_list():
    argv = gui.run_argv("/x/prog", "/x/out", {"model": "heuristic", "max_memory": 4, "judge": "off", "agents": "single"})
    assert argv[:6] == [sys.executable, "-m", "maid", "--max-memory", "4", "run"] and argv[6] == "/x/prog"
    assert "--provider" not in argv and "--no-risky" not in argv and "--memory-safe" not in argv
    local = gui.run_argv("/x/prog", "/x/out", {"endpoint": "http://127.0.0.1:8080/v1", "model_name": "qwen3.5-9b"})
    assert local[local.index("--model") + 1] == "openai"
    for bad in ({"provider": "claude"}, {"risky": False}, {"memory_safe": "off"}, {"model": "claude"},
                {"endpoint": "https://api.example.com/v1"}, {"endpoint": "http://10.0.0.5:8080/v1"},
                {"endpoint": "http://user@127.0.0.1/v1"}, {"model_name": "x; rm -rf ~"}, {"model_name": "--no-risky"},
                {"judge": "--no-risky"}, {"max_memory": 0}, {"max_memory": True}, {"agents": ["multi"]}):
        with pytest.raises(ValueError):
            gui.run_argv("/x/prog", "/x/out", bad)


def test_the_launcher_starts_only_a_plain_maid_run(tmp_path):
    from maid import procs
    log = str(tmp_path / "log")
    run = [sys.executable, "-m", "maid", "run", "/x/prog"]
    for argv in (["/bin/sh", "-c", "true"], [sys.executable, "-c", "print(1)"], [sys.executable, "-m", "maid", "trust", "add", "/x"],
                 [sys.executable, "-m", "maid", "--no-confine", "run", "/x/prog"], [sys.executable, "-m", "maid", "run"],
                 [sys.executable, "-m", "maid", "run", "--no-risky"], run + ["--no-risky"], run + ["--provider", "claude"],
                 run + ["--memory-safe", "off"], run + ["--no-confine"], run + ["--trace-evidence", "on"]):
        with pytest.raises(ValueError):
            procs.start_gui_run(argv, log)
    assert not (tmp_path / "log").exists()


def test_inspect_reads_only_the_first_bytes(server, tmp_path):
    srv, token, _ = server
    prog = tmp_path / "prog"
    prog.write_bytes(b"\x7fELF" + b"\0" * 60)
    info = post(srv, token, "/api/inspect", {"path": str(prog)})
    assert info["format"] == "ELF" and info["size"] == 64 and len(info["sha256"]) == 64 and info["runs"] == []
    text = tmp_path / "notes.txt"
    text.write_text("hello")
    assert post(srv, token, "/api/inspect", {"path": str(text)})["format"] is None
    post(srv, token, "/api/jobs", {"path": str(text), "options": {"model": "heuristic"}}, want=400)
    post(srv, token, "/api/jobs", {"path": str(prog), "options": {"provider": "claude"}}, want=400)
    post(srv, token, "/api/inspect", {"path": str(tmp_path / "missing")}, want=400)
    assert not pathlib.Path(gui.job_root()).exists() or not any(pathlib.Path(gui.job_root()).iterdir())


def test_a_run_started_from_the_page(server, tmp_path):
    from conftest import CC
    if not shutil.which(CC):
        pytest.skip(f"{CC} not available")
    srv, token, _ = server
    src = tmp_path / "t.c"
    src.write_text("int twice(int x) { return 2 * x; }\nint main(int c, char **v) { return twice(c); }\n")
    prog = tmp_path / "t"
    subprocess.run([CC, "-O1", "-o", str(prog), str(src)], check=True)
    job = post(srv, token, "/api/jobs", {"path": str(prog), "options": {"model": "heuristic", "max_memory": 4, "judge": "off"}})
    rid, jid = job["run"], job["job"]
    for _ in range(240):
        st = get(srv, token, f"/api/jobs/{jid}")
        if st["state"] != "running":
            break
        time.sleep(0.5)
    assert st["state"] == "exited" and st["exit"] == 0, st["log"]
    assert " run " in st["command"] and "--model heuristic" in st["command"]
    assert get(srv, token, f"/api/runs/{rid}/job")["job"]["id"] == jid
    over = get(srv, token, f"/api/runs/{rid}")
    assert over["tasks"] and jid.startswith(over["binary"]["sha256"][:16])
    assert rid in post(srv, token, "/api/inspect", {"path": str(prog)})["runs"]
    post(srv, token, f"/api/jobs/{jid}/stop", {}, want=400)   # already over: nothing to stop
    assert "# " in get(srv, token, f"/api/runs/{rid}/story")["markdown"]
    assert "markdown" in get(srv, token, f"/api/runs/{rid}/diff/{rid}")


def test_verdicts_are_only_queued(server):
    srv, token, db = server
    rid = gui.run_id(str(db))
    over = get(srv, token, f"/api/runs/{rid}")
    full = next(get(srv, token, f"/api/runs/{rid}/tasks/{t['id']}") for t in over["tasks"] if t["claims"])
    claim = full["claims"][0]
    before = gui.connect_ro(str(db))
    tasks_before = before.execute("SELECT id, state, result FROM tasks ORDER BY id").fetchall()
    before.close()
    post(srv, token, f"/api/runs/{rid}/verdicts", {"claim": "c:000000000000", "verdict": "wrong"}, want=400)
    post(srv, token, f"/api/runs/{rid}/verdicts", {"claim": claim["id"], "verdict": "maybe"}, want=400)
    post(srv, token, f"/api/runs/{rid}/verdicts", {"claim": claim["id"], "verdict": "wrong", "why": "checked by hand"})
    listed = get(srv, token, f"/api/runs/{rid}/verdicts")["verdicts"]
    assert [(v["status"], v["verdict"], v["source"]) for v in listed] == [("pending", "wrong", "gui")]
    after = gui.connect_ro(str(db))
    assert after.execute("SELECT id, state, result FROM tasks ORDER BY id").fetchall() == tasks_before
    after.close()
    assert claim["id"] in {c["id"] for c in get(srv, token, f"/api/runs/{rid}/tasks/{full['id']}")["claims"]}
    post(srv, token, f"/api/runs/{rid}/verdicts/accept", {}, want=404)   # applying is the terminal's job
    assert post(srv, token, f"/api/runs/{rid}/verdicts/drop", {"ids": [listed[0]["id"]]})["dropped"] == 1
    assert not [v for v in get(srv, token, f"/api/runs/{rid}/verdicts")["verdicts"] if v["status"] == "pending"]
