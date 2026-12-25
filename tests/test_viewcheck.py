"""Every computed line a writer is shown, on compiled fixtures, judged by bench/checks/viewcheck.py."""

import os
import re
import shutil
import subprocess
import sys

import pytest
from asmcode import Asm
from conftest import CC, HERE

sys.path.insert(0, os.path.join(HERE, "..", "bench", "checks"))
import viewcheck  # noqa: E402

PROGRAMS = ("returns", "cond", "flow", "shapes", "morefacts", "dated")


def compiled(folder, name, opt):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(folder / f"{name}{opt}")
    subprocess.run([CC, opt, "-g", "-w", "-o", exe, os.path.join(HERE, "fixtures", f"{name}.c"), "-lm"], check=True)
    return exe


@pytest.mark.parametrize("more", [False, True])
@pytest.mark.parametrize("opt", ["-O0", "-O2", "-Os"])
@pytest.mark.parametrize("name", PROGRAMS)
def test_no_line_shown_to_a_writer_is_wrong(tmp_path, name, opt, more):
    said, wrong = 0, []
    for f, rows in viewcheck.check(compiled(tmp_path, name, opt), more=more):
        said += len(rows)
        wrong += [(f.name, hex(addr), kind, text, why) for kind, addr, text, why, _ in rows
                  if why is not None and not kind.endswith("extra")]
    assert said > 10 and not wrong, wrong


OPPOSITE = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">",
            "<u": ">=u", ">=u": "<u", ">u": "<=u", "<=u": ">u"}
REL = r"(==|!=|<=u|<u|>=u|>u|<=|<|>=|>)"


def _more(m):
    """The number one larger, whichever way it is written."""
    return m[1] + hex(int(m[2], 0) + 1) + m[3]


# what is planted: (the function of viewcheck.py that must object, the pattern, what takes its place)
PLANTED = {
    "the opposite condition": ("conditions", rf"(if \(.*? ){REL}( )", lambda m: m[1] + OPPOSITE[m[2]] + m[3]),
    "the operands swapped": ("conditions", r"(if \()(\w+)( (?:<|<=|>|>=)u? )(0x\w+|\d+)(\))",
                             lambda m: m[1] + m[4] + m[3] + m[2] + m[5]),
    "signed for unsigned": ("conditions", r"(if \([^&)]* (?:<|<=|>|>=))u( 0x\w+| \d+)(\))", lambda m: m[1] + m[2] + m[3]),
    "another constant": ("conditions", r"(if \(\w+ (?:<|<=|>|>=|==|!=)u? )(0x\w+|\d+)(\))", _more),
    "another target": ("conditions", r"(goto (?:B\d+ at )?)(0x\w+)(.*)", _more),
    "no word of a change since": ("conditions", r"( \([^()]* as (?:it was|they were) at )(0x\w+\))(\))", lambda m: m[3]),
    "no word of an old source": ("arguments", r"( as it was at )(0x\w+)([,}])", lambda m: m[3]),
    "another number passed": ("arguments", r"(= )(0x\w+|\d+)([,}])", _more),
    "another register passed": ("arguments", r"(= )(r\w+|e\w+)([,}])", lambda m: m[1] + ("rbx" if m[2] != "rbx" else "rax") + m[3]),
    "another place read": ("arguments", r"(= value at \[r\w+[+-])(0x\w+|\d+)(\][,}])", _more),
    "computed elsewhere": ("arguments", r"(computed at )(0x\w+)([,}])", _more),
    "a jump out left out": ("returns", r"(; eax .*: )(.*\| )?trunc32\(ret@0x\w+\)(?: \| )?(.*)", None),
    "another number returned": ("returns", r"(; eax when it returns: )(0x\w+|\d+)()$", _more),
    "an argument left out": ("left_out", r"(\{args: .*), \w+ [^,}]*(\})", lambda m: m[1] + m[2]),
    "a register left out": ("reads_all", r"(\{reads only [\w, ]*), \w+(\})", lambda m: m[1] + m[2]),
    "said not to come back": ("never", r"(: call 0x\w+  ; <(?!\w+@)[^>]*>)(?! \{never)( .*)?$", lambda m: m[1] + " {never returns: no path}" + (m[2] or "")),
    "another number given": ("received", r"(= )(0x\w+|\d+)(: a constant)", _more),
}


@pytest.fixture(scope="module")
def programs(tmp_path_factory):
    folder = tmp_path_factory.mktemp("viewcheck")
    return [compiled(folder, name, opt) for name in PROGRAMS for opt in ("-O0", "-O2")]


@pytest.mark.parametrize("planted", PLANTED)
def test_the_checker_finds_a_planted_mistake(programs, monkeypatch, planted):
    """The script is only worth its verdict if it objects: one kind of mistake is put into the text it reads."""
    which, pattern, new = PLANTED[planted]
    real, changed, found = getattr(viewcheck, which), [], []

    def judge(c, code, text, *rest):
        if getattr(code, "name", "").endswith("register_tm_clones"):  # returns by a compare that cannot fail
            return
        for ln in text.splitlines():
            if new is None:  # the results of tail calls are taken out of a return line that has something else too
                out = {f"{a:#x}" for a in viewcheck.Ways(c, code.lo, code.hi, *rest).out}
                keep = [v for v in ln.split(": ", 1)[-1].split(" | ") if not set(re.findall(r"ret@(0x\w+)", v)) & out]
                bad = ln.split(": ", 1)[0] + ": " + " | ".join(keep) if ln.startswith("; eax") and keep else ln
            else:
                bad = re.sub(pattern, new, ln, count=1)
            for addr, _, why, _ in real(c, code, bad, *rest):
                if bad != ln and (which != "left_out" or ln.startswith(f"{addr:#x}: ")):  # it asks about every call
                    changed.append((ln, bad))
                    if why is not None:
                        found.append((ln, bad))
                        break
            yield from ()
    monkeypatch.setattr(viewcheck, which, judge)
    for exe in programs:
        for _ in viewcheck.check(exe, dwarf=False, more=True):
            pass
    missed = [c for c in dict.fromkeys(changed) if c not in found]
    # not looked for: a number that reached the call from before a jump, a register the callee reads only after a call
    allowed = {"received": len(found) // 10, "reads_all": len(changed), "left_out": len(changed)}.get(which, 0)
    assert found and len(missed) <= allowed, (len(found), missed[:5])
