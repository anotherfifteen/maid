"""claimcheck3.py: conditional claims ("returns 1 if ..., 0 otherwise"). The branch direction is computed,
a true claim is never refuted, and a wording that is not read says nothing."""

import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid.binary import Binary
from maid.claimcheck import Checker

BUILDS = [(cc, o) for cc in (CC, "clang") for o in ("-O0", "-O1", "-O2", "-Os")]


@pytest.fixture(scope="module", params=BUILDS, ids=lambda b: f"{b[0]}{b[1]}")
def build(request, tmp_path_factory):
    cc, opt = request.param
    if shutil.which(cc) is None:
        pytest.skip(f"{cc} not available")
    exe = str(tmp_path_factory.mktemp("cond") / "cond")
    subprocess.run([cc, opt, "-fno-inline", "-w", "-o", exe, os.path.join(HERE, "fixtures", "cond.c")], check=True)
    syms = {}
    for line in subprocess.run(["nm", "--defined-only", exe], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 3:
            syms[p[2]] = int(p[0], 16)
    return Checker(Binary(exe)), syms, opt


def _check(build, fn, text):
    ck, syms, _ = build
    names = {k: f"sub_{syms[k]:x}" for k in ("big", "same", "ready", "guard", "plain", "looks", "helper", "fails", "hidden", "formats", "wide", "letters", "below")}
    text = text.format(**names)
    return ck.check({"claim": text, "kind": "behavior"}, {"kind": "func", "lo": syms[fn]}), text


TRUE = [
    ("big", "{big} returns 1 if edi is greater than 1000."),
    ("big", "{big} returns 0 if edi is less than or equal to 1000, and 1 otherwise."),
    ("big", "{big} returns 1 only if edi exceeds 1000."),
    ("big", "{big} returns 0 unless edi is greater than 1000."),
    ("same", "{same} returns 7 if the strings match and 3 otherwise."),
    ("same", "{same} returns 3 if the strings differ."),
    ("guard", "{guard} exits if {ready} returns non-zero."),
    ("guard", "{guard} exits with status 2 when {ready} returns a non-zero value."),
    ("guard", "{guard} likely exits or takes a different path if {ready} returns zero."),
    ("plain", "{plain} calls puts if edi is equal to 5."),
    ("big", "{big} returns 0 except when edi is greater than 1000."),
    ("big", "{big} returns 0 except if edi is greater than 1000."),
    ("helper", "{helper} exits if edi is equal to 5."),
    ("fails", "{fails} exits if edi is equal to 5."),
    ("fails", "{fails} exits with status 4 if edi is equal to 5."),
    ("big", "{big} returns 0 or 1 if edi is greater than 1000."),
    ("big", "{big} returns either 0 or 1 if edi is greater than 1000."),
    ("big", "If edi is greater than 1000, {big} returns 0 or 1."),
]
FALSE = [
    ("big", "{big} returns 1 if edi is less than 1000."),
    ("big", "{big} returns 0 if edi is greater than 1000."),
    ("same", "{same} returns 7 if the strings differ."),
    ("same", "{same} returns 3 if the strings match."),
    ("guard", "{guard} exits if {ready} returns zero."),
    ("plain", "{plain} exits if edi is equal to 5."),
]


@pytest.mark.parametrize("fn,text", TRUE)
def test_true_conditionals_are_never_refuted(build, fn, text):
    r, t = _check(build, fn, text)
    assert r.result != "refuted", (build[2], t, r.text())


@pytest.mark.parametrize("fn,text", FALSE)
def test_reversed_conditionals_are_never_proved(build, fn, text):
    r, t = _check(build, fn, text)
    assert r.result != "proved", (build[2], t, r.text())


@pytest.mark.parametrize("fn,text", FALSE)
def test_reversed_conditionals_are_refuted_at_O1(build, fn, text):
    if build[2] != "-O1":
        pytest.skip("checked at -O1")
    r, t = _check(build, fn, text)
    assert r.result == "refuted", (t, r.text())


def test_a_condition_the_code_does_not_test_says_nothing(build):
    for text in ("{plain} returns 1 if the user is an administrator.", "{big} logs an error if the file is missing."):
        r, t = _check(build, "plain" if "plain" in text else "big", text)
        assert r.result == "unknown", (t, r.text())


def _facts(build, fn, text):
    return [f.result for f in _check(build, fn, text)[0].facts if f.shape == "cond"]


def test_only_if_is_not_held_when_it_also_happens_elsewhere(build):
    assert "held" not in _facts(build, "big", "{big} returns 1 only if edi is greater than 2000.")
    if build[2] == "-O1":
        assert "held" in _facts(build, "plain", '{plain} prints "five" only if edi is equal to 5.')


@pytest.mark.parametrize("text", ["{big} returns 1 if edi is greater than 1000 or zero.",
                                  "{big} returns 1 if edi is greater than 1000 and esi is 3.",
                                  "{big} returns 0 if edi is greater than 1000 or zero.",
                                  "{big} returns 1 if edi is greater than 1000, 7 or 9."])
def test_a_compound_condition_is_not_read_as_its_first_half(build, text):
    assert not _facts(build, "big", text)


def test_a_second_consequence_is_not_a_second_condition(build):
    if build[2] != "-O1":
        pytest.skip("shape is what is tested")
    assert "held" in _facts(build, "big", "{big} returns 1 if edi is greater than 1000 and returns 0 otherwise.")


def test_what_a_helper_prints_is_unknown(build):
    assert "refuted" not in _facts(build, "hidden", '{hidden} prints "five" if edi is equal to 5.')


def test_only_a_percent_s_argument_is_printed(build):
    assert not _facts(build, "formats", '{formats} prints "secret" if edi is equal to 5.')
    assert "refuted" not in _facts(build, "formats", '{formats} prints "treasure" if edi is not equal to 5.')
    if build[2] == "-O1":
        assert "held" in _facts(build, "formats", '{formats} prints "treasure" if edi is not equal to 5.')


def test_widths_that_disagree_are_unknown(build):
    assert not _facts(build, "wide", "{wide} returns 1 if edi is equal to 5.")
    assert not _facts(build, "big", "{big} returns 1 if rdi is greater than 1000.")


@pytest.mark.parametrize("word,n", [("five", 5), ("six", 6), ("seven", 7)])
def test_text_printed_in_pieces_is_unknown(build, word, n):
    assert "refuted" not in _facts(build, "letters", f'{{letters}} prints "{word}" if edi is equal to {n}.')


def test_a_number_the_operand_cannot_hold_is_unknown(build):
    assert not _facts(build, "below", "{below} returns 1 if edi is less than 4294967296.")
    assert "refuted" not in _facts(build, "below", "{below} returns 1 if edi is less than 0.")


def test_a_string_passed_to_a_compare_is_not_printed(build):
    assert not _facts(build, "looks", '{looks} prints "secret" if esi is equal to 5.')
