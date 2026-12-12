"""maid gui: the read-only web interface. The server must refuse anything but its own loopback
address and token, must never change a run, and the page must treat sample text as text."""

import http.client
import json
import pathlib
import re
import shutil
import threading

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


def test_the_run_is_never_written(server):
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
