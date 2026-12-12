from maid import ablate


def test_off_reads_the_env(monkeypatch):
    monkeypatch.delenv("MAID_ABLATE", raising=False)
    assert not ablate.off("bottomup")
    monkeypatch.setenv("MAID_ABLATE", " bottomup , ledger")
    assert ablate.off("bottomup") and ablate.off("ledger") and not ablate.off("specialists")


def test_heuristic_run_with_everything_ablated(tmp_path, monkeypatch):
    """A rules-only run still finishes with every switch on (the switches only skip work)."""
    import glob, subprocess, sys
    src = sorted(glob.glob("tests/fixtures/*.c"))[0]
    exe = tmp_path / "t"
    if subprocess.run(["cc", "-O1", "-o", str(exe), src], capture_output=True).returncode:
        import pytest
        pytest.skip("no C compiler")
    monkeypatch.setenv("MAID_ABLATE", "bottomup,specialists,ledger")
    monkeypatch.setenv("MAID_KB", str(tmp_path / "missing.sqlite"))
    r = subprocess.run([sys.executable, "-m", "maid", "run", str(exe), "--model", "heuristic",
                        "--out", str(tmp_path / "o"), "--db", str(tmp_path / "m.db")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
