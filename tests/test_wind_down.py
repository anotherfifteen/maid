"""Near --timeout the run stops starting function reading and still writes its whole-program
summary (real-tools bench 2026-12-20: three of five tools timed out with no rollup)."""

import shutil
import subprocess
import time

import pytest
from conftest import CC

from maid import coordinator
from maid.binary import Binary
from maid.board import TIME_LIMIT_NOTE, Board
from maid.coordinator import Coordinator
from maid.db import connect
from maid.heuristic import HeuristicModel
from maid.roles import SINGLE_AGENT
from maid.report import collect, markdown


def test_wind_down_blocks_unstarted_reading_and_resume_reopens_it(tmp_path):
    con = connect(str(tmp_path / "b.db"))
    bd = Board(con)
    a, b = bd.add("func", "a"), bd.add("func", "b")
    part = bd.add("chunk", "c1")
    whole = bd.add("func", "w", payload={"chunks": [part]}, deps=[part])  # its part is done: kept
    m = bd.add("module", "m", payload={"members": [a, b, whole]}, deps=[a, b, whole])
    t = bd.claim(["chunk"], "w1", 10)
    bd.submit(t["id"], "w1", {})
    bd.claim_review("r", 10)
    bd.approve(part, "r")
    t = bd.claim(["func"], "w1", 10)  # a is in progress: it finishes
    assert t["id"] == a
    assert bd.wind_down(("func", "chunk", "region", "data")) == [b]  # the board's part; modules below
    assert bd.get(b)["payload"]["time_limit"] and bd.get(whole)["state"] == "backlog"
    assert dict(bd.release_blocked_deps()) == {m: [b]}
    assert bd.get(m)["state"] == "backlog" and bd.get(m)["payload"]["missing"] == [b]
    back = bd.recover()  # --resume without --retry-blocked still reads what the time limit stopped
    assert back["time_limit"] == 1 and bd.get(b)["state"] == "backlog"
    assert "time_limit" not in bd.get(b)["payload"]
    assert bd.get(m)["payload"].get("missing") is None  # the module waits for b again


def test_modules_wait_with_their_members_and_reopen_together(tmp_path):
    """The coordinator winds modules down too (their summaries cost as much time as functions):
    the rollup reads the function notes instead, and --resume reopens both."""
    bd = Board(connect(str(tmp_path / "b.db")))
    a = bd.add("func", "a")
    m = bd.add("module", "m", payload={"members": [a]}, deps=[a])
    assert "module" in coordinator.WIND_DOWN_KINDS
    assert bd.wind_down(coordinator.WIND_DOWN_KINDS) == [a, m]
    assert bd.recover()["time_limit"] == 2
    assert bd.get(m)["state"] == "backlog" and bd.get(a)["state"] == "backlog"
    assert bd.claim(["module"], "w", 10) is None  # still waits for its member


def test_failed_tasks_stay_blocked_on_plain_resume(tmp_path):
    bd = Board(connect(str(tmp_path / "b.db")), max_attempts=1)
    a = bd.add("func", "a")
    bd.claim(["func"], "w", 10)
    bd.release(a, "w", "failed")
    assert bd.recover().get("time_limit") is None and bd.get(a)["state"] == "blocked"


def test_timeout_still_writes_modules_and_rollup(tmp_path, monkeypatch):
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    src = tmp_path / "many.c"
    body = "\n".join(f"__attribute__((noinline)) int f{i}(int x) {{ return x * {i + 3} + {i}; }}" for i in range(40))
    calls = " + ".join(f"f{i}(argc)" for i in range(40))
    src.write_text(f"{body}\nint main(int argc, char **argv) {{ (void)argv; return {calls}; }}\n")
    exe = str(tmp_path / "many")
    subprocess.run([CC, "-O1", "-o", exe, str(src)], check=True)

    class Slow(HeuristicModel):  # a slow model: every function takes a while to read
        def act(self, messages, schema, ctx):
            if ctx.task["kind"] == "func":
                time.sleep(0.4)
            return super().act(messages, schema, ctx)
    monkeypatch.setattr(coordinator, "WIND_DOWN", 0.5)
    c = Coordinator(str(tmp_path / "run.db"), Binary(exe), Slow(), log=lambda *_: None, timeout=12,
                    workers=dict(SINGLE_AGENT))  # one reader: ~19 s of reading, far past the wind-down
    t0 = time.time()
    res = c.run()
    assert time.time() - t0 < 14
    assert res.status == "timeout", res.status
    bd = Board(c.con)
    roll = bd.find("rollup", "all")
    assert roll and roll["state"] == "done"
    late = [t for t in bd.tasks("blocked") if t["payload"].get("time_limit")]
    assert late and len(late) == len(bd.tasks("blocked"))
    assert roll["payload"]["unread"] == sum(1 for t in late if t["kind"] == "func")
    assert all(t["state"] in ("done", "blocked") for t in bd.tasks(kind="module"))
    # the rollup read the functions' own notes, not only module summaries the time limit stopped
    th = bd.thread(roll["id"])
    assert any(m["kind"] == "claim" for m in th), th
    md = markdown(collect(c.con))
    assert "Not read before the time limit" in md and "Blocked tasks" not in md, md[:3000]
    assert TIME_LIMIT_NOTE
