"""What a function returns when the value comes from another function: by a jump to it (a tail call) or from a
call's result. The values view listed only the paths that reach the function's own `ret`, and the return check
both skipped the jumps ("every path returns 0") and took samples of a callee's result for what it returns."""

import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import symex as sx
from maid import values
from maid.binary import Binary
from maid.claimcheck import Checker
from maid.inventory import function_starting


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path_factory.mktemp("returns") / "returns")
    subprocess.run([CC, "-O2", "-o", exe, os.path.join(HERE, "fixtures", "returns.c")], check=True)
    b = Binary(exe)
    syms = {v[0]: a for a, v in b.symbols.items()}
    return b, Checker(b), syms


def _task(b, lo):
    f = function_starting(b, lo)
    return f, {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}


def test_a_function_that_ends_in_a_jump_returns_what_the_other_function_returns(built):
    b, ck, syms = built
    f, task = _task(b, syms["by_jump"])
    paths = sx.Executor(b).run(f.lo, f.lo, f.hi)
    if not any(p.end == "tail" for p in paths):
        pytest.skip("this compiler did not turn the calls into jumps")
    lines, result = values.render(b, f, sx.Executor(b))
    ret = next(ln for ln in lines if ln.startswith("; eax when it returns"))
    # 0 at its own ret, and the result of each jump: it used to read "eax when it returns: 0"
    shown = ret.split(": ", 1)[1].split(" | ")
    assert "0" in shown and sum("ret@" in v for v in shown) == 2, ret
    assert len(result["returns"]) == 3
    name = f"sub_{f.lo:x}"
    for text in (f"{name} returns 1.", f"{name} returns 14 when the mode is 1.", f"{name} returns the first argument."):
        assert ck.check({"claim": text}, task).result != "refuted", text  # was: "every path returns 0"


def test_a_callees_result_is_not_sampled_as_if_it_were_an_input(built):
    b, ck, syms = built
    f, task = _task(b, syms["by_call"])
    name = f"sub_{f.lo:x}"
    # true whenever atoi gives 77; it was refuted with "under that condition it returns 0 or 1 or 127 ..."
    r = ck.check({"claim": f"{name} returns 77 if rdi is zero."}, task)
    assert r.result != "refuted", r.text()
    # what the code does decide is still refuted: with rdi zero it never returns the 9 of the other path
    r = ck.check({"claim": f"{name} returns 9 if rdi is zero."}, task)
    assert r.result == "refuted", r.text()
