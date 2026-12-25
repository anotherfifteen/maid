"""The board under load: many workers at once, worker processes, and a run killed at arbitrary
moments and resumed. The races are otherwise tested one forced interleaving at a time."""

import shutil
import signal
import subprocess
import sys
import time

import pytest

from maid.binary import Binary
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.db import connect, get_meta

N_FUNCS = 160  # big enough that a kill lands mid-run, small enough to finish well inside the timeout


@pytest.fixture(scope="module")
def target(tmp_path_factory):
    """A generated program of N_FUNCS small functions in a call chain. It used to be /usr/bin/sort,
    but that is not the same file everywhere: on the CI runner it has over 23,000 functions and the
    run timed out at 240 s whatever was killed."""
    from conftest import CC
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    d = tmp_path_factory.mktemp("stress")
    src = d / "chain.c"
    body = ["#include <stdio.h>", "#include <stdlib.h>"] + [f"int f{i}(int x);" for i in range(N_FUNCS)]
    for i in range(N_FUNCS):  # "+ 1" after the call: no tail call, so no two functions merge
        nxt = f"f{i + 1}(x ^ {i * 7 + 3}) + 1" if i + 1 < N_FUNCS else "x"
        body.append(f"__attribute__((noinline)) int f{i}(int x) {{ if (x & {1 << (i % 8)}) x += rand() % {i + 2}; "
                    f"else x -= {i + 1}; return {nxt}; }}")  # an import call: not a "generated junk" run
    body.append('int main(int c, char **v) { printf("%d\\n", f0(c > 1 ? atoi(v[1]) : c)); return 0; }')
    src.write_text("\n".join(body) + "\n")
    exe = str(d / "chain")
    subprocess.run([CC, "-O1", "-o", exe, str(src)], check=True)
    subprocess.run(["strip", exe], check=True)
    return exe


def consistent(db: str) -> None:
    """What must hold of any finished board, however its workers interleaved."""
    con = connect(db)
    dup = con.execute(
        "SELECT task_id, json_extract(body, '$.claim.claim') AS text, COUNT(*) AS n FROM thread th JOIN tasks t "
        "ON t.id = th.task_id WHERE th.kind = 'claim' AND json_extract(th.body, '$.attempt') = t.attempts "
        "GROUP BY 1, 2 HAVING n > 1").fetchall()
    assert not dup, [tuple(r) for r in dup[:3]]  # two workers' posts merged into one attempt
    for r in con.execute("SELECT id, attempts FROM tasks WHERE state = 'done'").fetchall():
        ok = con.execute("SELECT COUNT(*) FROM thread WHERE task_id = ? AND kind = 'review' AND "
                         "json_extract(body, '$.approved') = 1 AND json_extract(body, '$.attempt') = ?",
                         (r["id"], r["attempts"])).fetchone()[0]
        assert ok == 1, (r["id"], ok)  # one approval per finished attempt
        subs = con.execute("SELECT COUNT(*) FROM thread WHERE task_id = ? AND kind = 'evidence' AND "
                           "json_extract(body, '$.attempt') = ?", (r["id"], r["attempts"])).fetchone()[0]
        assert subs == 1, (r["id"], subs)  # one worker's evidence post
    held = con.execute("SELECT COUNT(*) FROM tasks WHERE state IN ('in_progress', 'review')").fetchone()[0]
    assert held == 0


def _why_not_done(db: str) -> list:
    """For a failure message: the run's status and each unfinished task's last review reasons."""
    con = connect(db)
    out = [get_meta(con, "status"), get_meta(con, "elapsed"), get_meta(con, "agents"),
           [tuple(r) for r in con.execute("SELECT kind, state, COUNT(*) FROM tasks GROUP BY 1, 2")],
           [tuple(r) for r in con.execute("SELECT id, kind, state, owner, reviewer, attempts, lo, hi FROM tasks "
                                          "WHERE state IN ('in_progress', 'review', 'blocked') ORDER BY id")][:8]]
    for t in con.execute("SELECT id, kind, state, attempts FROM tasks WHERE state != 'done'").fetchall()[:5]:
        last = con.execute("SELECT kind, body FROM thread WHERE task_id = ? AND kind IN ('review', 'rejected', "
                           "'comment') ORDER BY id DESC LIMIT 3", (t["id"],)).fetchall()
        out.append((tuple(t), [(r["kind"], r["body"][:300]) for r in last]))
    return out


def test_many_workers_on_one_board(elf_pair, tmp_path):
    db = str(tmp_path / "many.db")
    c = Coordinator(db, Binary(elf_pair[1]), __import__("maid.heuristic", fromlist=["x"]).HeuristicModel(),
                    {"triage": 2, "disasm": 3, "strings": 2, "function": 8, "verify": 6}, lease=30, log=lambda *_: None,
                    timeout=120)
    res = c.run()
    assert res.status == "complete", res
    assert not [e for w in res.workers.values() for e in w.get("errors", [])]
    consistent(db)


def test_worker_processes_and_threads_share_the_board(elf_pair, tmp_path):
    out = tmp_path / "o"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet", "--agents", "multi", "--procs", "3", "--workers", "function=3,verify=4",
                "--timeout", "180"]) == 0
    consistent(str(out / "maid.db"))


@pytest.mark.parametrize("delays", [(0.6, 1.4), (1.0, 0.5, 0.9), (2.0,)])
def test_killed_at_arbitrary_moments_then_resumed(tmp_path, delays, target):
    """SIGKILL, not Ctrl-C: nothing gets to clean up. Each resume must take the board as it lies."""
    db, out = str(tmp_path / "d" / "k.db"), str(tmp_path / "o")  # a folder of its own: tmp_path holds the state folder
    base = [sys.executable, "-m", "maid", "run", target, "--db", db, "--out", out, "--quiet", "--timeout", "240"]
    for k, delay in enumerate(delays):
        p = subprocess.Popen(base + (["--resume"] if k else []), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(delay)
        p.send_signal(signal.SIGKILL)
        p.wait(30)
    t0 = time.time()
    done = subprocess.run(base + ["--resume"], capture_output=True, text=True, timeout=300)
    if done.returncode != 0:  # printed whole: pytest shortens a long assertion message
        print("seconds", round(time.time() - t0), "stderr", done.stderr[-800:])
        for x in _why_not_done(db):
            print(x)
    assert done.returncode == 0
    assert get_meta(connect(db), "status") == "complete"
    consistent(db)
