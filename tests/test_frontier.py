"""maid frontier: the estimate, the spending gate, and that only maid's own test programs go out.
Nothing here sends a request: hosted runs are never started (the gate stops them, or eval is faked)."""

from __future__ import annotations

import io
import shutil

import pytest

from maid import cli, frontier

pytestmark = pytest.mark.skipif(not shutil.which("gcc"), reason="builds the held-out programs with gcc")


@pytest.fixture(scope="module", autouse=True)
def built():
    import subprocess
    subprocess.run(["sh", str(frontier.bench_dir()) + "/heldout/build.sh"], check=True, stdout=subprocess.DEVNULL)


@pytest.fixture(autouse=True)
def creds(monkeypatch, tmp_path):
    monkeypatch.setenv("MAID_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(frontier, "credential", lambda p: {"local": "local", "anthropic": "key",
                                                           "openai": "chatgpt"}[p])
    from maid import authority
    monkeypatch.setattr(authority, "grants_left", lambda action, for_=None: 1)  # as if the user granted them


def test_unattended_without_grants_sends_nothing(tmp_path, monkeypatch, capsys):
    from maid import authority
    monkeypatch.setattr(authority, "grants_left", lambda action, for_=None: 0)
    calls = []
    monkeypatch.setattr(frontier, "_quiet_main", lambda argv, log: calls.append(argv) or 0)
    assert fr(tmp_path, "--arms", "local,local+claude", "--yes-spend-up-to", "1000") == 3
    assert calls == []  # not even the free arm: the run would stop half way
    err = capsys.readouterr().err
    assert "maid grant remote-endpoint --for https://api.anthropic.com" in err and "maid grant big-model-pass" in err


def test_grants_needed_once_per_command(tmp_path):
    need = frontier.grants_needed(["local", "claude", "local+claude"], ["rle", "tok", "combo"], str(tmp_path), False)
    assert need == {("remote-endpoint", "https://api.anthropic.com"): 1, ("big-model-pass", None): 1}
    assert frontier.grants_needed(["local"], ["rle"], str(tmp_path), False) == {}


def fr(tmp_path, *extra):
    return cli.main(["--max-memory", "0", "frontier", "--out", str(tmp_path / "fr"), "--programs", "rle,combo", *extra])


def test_estimate_prices_api_arms_and_marks_the_plan(tmp_path, capsys):
    assert fr(tmp_path, "--estimate-only") == 0
    out = capsys.readouterr().out
    assert "| claude | claude-opus-5-5 |" in out and "ChatGPT plan (no API charge)" in out
    assert "| local | local | 0 | free (local) |" in out


def test_no_spending_without_a_yes(tmp_path, monkeypatch, capsys):
    started = []
    monkeypatch.setattr(frontier, "_quiet_main", lambda argv, log: started.append(argv) or 2)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))  # not a terminal
    assert fr(tmp_path, "--arms", "claude") == 3
    assert fr(tmp_path, "--arms", "claude", "--yes-spend-up-to", "0.01") == 3
    assert started == []
    assert "above --yes-spend-up-to" in capsys.readouterr().err


def test_only_test_programs(tmp_path, capsys):
    assert cli.main(["--max-memory", "0", "frontier", "--programs", "/tmp/sample.exe", "--estimate-only"]) == 2
    with pytest.raises(SystemExit):  # no file argument at all
        cli.main(["--max-memory", "0", "frontier", "/tmp/sample.exe"])


def test_runs_local_first_with_each_arms_models(tmp_path, monkeypatch):
    calls = []

    def fake_main(argv, log):
        calls.append(argv)
        return 2  # every run fails: nothing is measured, nothing is spent
    monkeypatch.setattr(frontier, "_quiet_main", fake_main)
    assert fr(tmp_path, "--arms", "claude,local", "--yes-spend-up-to", "1000") == 0
    arms = [a[a.index("--out") + 1].split("/")[-2] for a in calls if a[0] == "eval"]
    assert arms == ["local", "local", "claude", "claude"]
    claude = next(a for a in calls if "--provider" in a)
    assert claude[claude.index("--provider") + 1] == "anthropic"
    assert all(a[1].startswith(str(frontier.bench_dir())) for a in calls)


def test_hosted_runs_stop_once_the_cost_passes_the_cap(tmp_path, monkeypatch, capsys):
    import os
    evals = []

    def fake_main(argv, log):
        if argv[0] == "eval":
            evals.append(argv)
            out = argv[argv.index("--out") + 1]
            open(os.path.join(out, "maid.db"), "w").close()
        return 0
    monkeypatch.setattr(frontier, "_quiet_main", fake_main)
    monkeypatch.setattr(frontier, "run_cost", lambda db: 60.0)
    monkeypatch.setattr(frontier, "measure", lambda db, truth, sheet: {
        "accuracy": {}, "usage_total": {"prompt_tokens": 1, "completion_tokens": 1}, "structure": {},
        "model_claims": 0, "kept": 0, "cost_usd": 60.0})
    rc = cli.main(["--max-memory", "0", "frontier", "--out", str(tmp_path / "fr"), "--programs", "rle,tok,combo",
                   "--arms", "claude", "--yes-spend-up-to", "1000", "--max-usd", "100"])
    assert rc == 1 and len(evals) == 2  # 60, then 120 > 100: the third is not started
    assert "passed the cap" in capsys.readouterr().err


def test_hybrid_arm_has_a_frontier_judge_and_summary(tmp_path):
    a = frontier.model_args("hybrid-claude", "http://127.0.0.1:8080/v1", "medium", {"anthropic": "claude-x"})
    assert a[a.index("--model") + 1] == "openai" and a[a.index("--judge-provider") + 1] == "anthropic"
    assert a[a.index("--synth-provider") + 1] == "anthropic" and a[a.index("--judge-model-name") + 1] == "claude-x"
    hy = frontier.estimate("hybrid-claude", 13, "claude-opus-5-5", "medium", "key")["usd"]
    assert frontier.estimate("local+claude", 13, "claude-opus-5-5", "medium", "key")["usd"] < hy < \
        frontier.estimate("claude", 13, "claude-opus-5-5", "medium", "key")["usd"]


def test_each_run_gets_what_is_left_of_the_cap(tmp_path, monkeypatch, capsys):
    """A run's own limit is the rest of the cap, and a run the relay cut short is no measurement."""
    from maid import confine
    from maid.relay import Budget
    argvs = []

    def fake_main(argv, log):
        argvs.append(argv)
        b = confine.last_budget = Budget(float(argv[argv.index("--max-usd") + 1]))
        b.spent, b.refused = 7.0, 3
        open(argv[argv.index("--out") + 1] + "/maid.db", "w").close()
        open(log, "w").close()
        return 0

    monkeypatch.setattr(frontier, "_quiet_main", fake_main)
    monkeypatch.setattr(frontier, "measure", lambda *a: pytest.fail("measured a run that was cut short"))
    rc = cli.main(["frontier", "--out", str(tmp_path / "o"), "--programs", "rle,tok", "--arms", "claude",
                   "--yes-spend-up-to", "1000", "--max-usd", "10"])
    assert rc == 1 and "left out of the results" in capsys.readouterr().err
    assert [float(a[a.index("--max-usd") + 1]) for a in argvs] == [10.0, 3.0]
    assert not list((tmp_path / "o").glob("claude/*/eval.log"))  # so a rerun does them again


def test_what_the_relay_counted_is_spent_whatever_became_of_the_run(tmp_path, monkeypatch):
    """The database holds only the calls that were answered: a call lost on the way, and a failed run, cost too."""
    from maid import confine
    from maid.relay import Budget
    left = []

    def fake_main(argv, log):
        if argv[0] != "eval":
            return 0
        cap = float(argv[argv.index("--max-usd") + 1])
        left.append(cap)
        b = confine.last_budget = Budget(cap)
        b.spent = 3.0
        open(argv[argv.index("--out") + 1] + "/maid.db", "w").close()
        open(log, "w").close()
        return 2 if len(left) == 1 else 0

    monkeypatch.setattr(frontier, "_quiet_main", fake_main)
    monkeypatch.setattr(frontier, "run_cost", lambda db: 1.0)
    monkeypatch.setattr(frontier, "measure", lambda *a: {
        "accuracy": {}, "usage_total": {"prompt_tokens": 1, "completion_tokens": 1}, "structure": {},
        "model_claims": 0, "kept": 0, "cost_usd": 1.0})
    cli.main(["--max-memory", "0", "frontier", "--out", str(tmp_path / "o"), "--programs", "rle,tok,combo", "--arms", "claude",
              "--yes-spend-up-to", "1000", "--max-usd", "10"])
    assert left == [10.0, 7.0, 4.0]
