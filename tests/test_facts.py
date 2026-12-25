"""`--claims picked`: the facts code computes for the writer to pick from (facts.py), and the claims it writes."""

import re
from collections import deque

from maid import cfg, facts, symex as sx
from maid.agent import PICK_NOTE, batch_schema, build_messages, picks_offered, run_agent, shown_evidence
from maid.binary import Binary, Section
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.roles import make_context
from maid.tools import Tools
from maid.validator import Validator
from maid.verify import picked, review

A = r"0x[0-9a-f]+"


def setup(path, tmp_path, name="main"):
    b = Binary(path)
    store = EvidenceStore(connect(str(tmp_path / "f.db")), b.sha256)
    tools = Tools(b, store)
    f = next(i for i in inventory(b) if i.name == name)
    task = {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {"name": name}, "attempts": 1}
    return b, store, tools, task, f


def test_facts_of_main_say_which_outcome_leads_to_each_call(elf_pair, tmp_path):
    """sample.c's main: usage when argc < 2, "Access denied" and exit(2) when the check returned 0."""
    b, _, tools, _, main = setup(elf_pair[0], tmp_path)
    claims = [x.claim for x in facts.build(b, main, tools.name)]

    def one(pattern):
        hits = [c for c in claims if re.fullmatch(pattern, c)]
        assert len(hits) == 1, (pattern, claims)
        return hits[0]

    arg1 = r"\(\w+ is this function's 1st argument\)"
    checked = rf"\(eax is what `check_password` returned at {A}\)"
    one(rf'`main` calls puts@plt at {A} only when edi (<=|<) [12] at {A} {arg1}; it passes the string '
        r'"usage: sample <password>" as 1st argument\.')
    one(rf"`main` calls `check_password` at {A} only when edi (>|>=) [12] at {A} {arg1}\.")
    one(rf'`main` calls puts@plt at {A} only when eax == 0 at {A} {checked}; it passes the string '
        r'"Access denied" as 1st argument\.')
    one(rf"`main` calls exit@plt at {A} only when eax == 0 at {A} {checked}; it passes 2 as 1st argument\.")
    one(rf"`main` calls `greet` at {A} only when eax != 0 at {A} {checked}\.")
    # main has no caller in the file that reads its value, so nothing is said about what it returns
    assert not any(" returns " in c for c in claims)


def test_a_returned_constant_is_stated_only_when_a_caller_reads_the_value(elf_pair, tmp_path):
    b, _, tools, _, _ = setup(elf_pair[0], tmp_path)
    by_name = {i.name: i for i in inventory(b) if i.kind == "func"}
    ex = sx.Executor(b)
    assert facts.value_used(b, ex, by_name["check_password"])  # main tests eax after the call
    assert facts.value_used(b, ex, by_name["checksum"])  # greet passes it to printf
    assert not facts.value_used(b, ex, by_name["greet"])
    assert not facts.value_used(b, ex, by_name["main"])
    rets = [x.claim for x in facts.build(b, by_name["checksum"], tools.name) if " returns " in x.claim]
    # an empty string: the loop is never entered and the start value comes back
    assert all(re.fullmatch(rf"`checksum` returns 0x1505 when \w+ == 0 at {A}, through the return at {A}\.", c)
               for c in rets), rets


def _blocks(b, f, names):
    return [bl for bl in cfg.build(b, f.lo, f.hi, names, None) if not bl.pad]


def test_every_fact_holds_by_two_independent_checks(elf_pair, tmp_path):
    """Each "only when" is checked by cutting that branch edge (the call must become unreachable), and each
    "returns K when" against every path the symbolic executor follows."""
    n = 0
    for k, path in enumerate(elf_pair):
        b = Binary(path)
        tools = Tools(b, EvidenceStore(connect(str(tmp_path / f"p{k}.db")), b.sha256))
        ex = sx.Executor(b)
        for f in (i for i in inventory(b) if i.kind == "func"):
            fs = facts.build(b, f, tools.name)
            if not fs:
                continue
            blocks = _blocks(b, f, tools.name)
            index = {bl.start: bl for bl in blocks}
            block_of = {i.addr: bl.start for bl in blocks for i in bl.insns}
            roots = [f.lo] + [bl.start for bl in blocks if not bl.preds and bl.start != f.lo]
            for x in fs:
                assert len(x.claim) <= 400 and x.line.startswith(f"{x.addr:#x}: ")
                m = re.search(rf"; (?:only )?when \((.*?)\) at ({A})", x.line)
                if not m:
                    continue
                n += 1
                jb = index[block_of[int(m[2], 16)]]
                last = jb.insns[-1]
                setter = [i for i in jb.insns[:-1] if i.mnemonic in cfg.FLAG_SETTERS][-1]
                side = last.target if m[1] == cfg.condition(setter, last) else \
                    next(s for s in jb.succs if s != last.target)
                if ": returns " in x.line:
                    k_ = re.search(r": returns (\S+) ", x.line)[1]
                    for p in ex.run(f.lo, f.lo, f.hi):
                        tr = p.trace
                        if p.end == "ret" and any(tr[i] == last.addr and tr[i + 1] == side for i in range(len(tr) - 1)):
                            assert sx.show(sx.trunc(p.ret, 32)) == k_, (f.name, x.line)
                    continue
                seen, todo = set(roots), deque(roots)
                while todo:
                    a = todo.popleft()
                    for s in index[a].succs:
                        if (a, s) != (jb.start, side) and s in index and s not in seen:
                            seen.add(s)
                            todo.append(s)
                assert block_of[x.addr] not in seen, (f.name, x.line)
    assert n >= 8


def test_dominators_of_a_diamond_and_a_loop():
    def bl(start, succs, preds):
        return cfg.Block(start, [], list(succs), list(preds))

    #      1 -> 2 -> 4 -> 5 -> 4 (loop), 1 -> 3 -> 4, and 9 is a block nothing is seen to reach
    blocks = [bl(1, [2, 3], []), bl(2, [4], [1]), bl(3, [4], [1]), bl(4, [5], [2, 3, 5]), bl(5, [4, 6], [4]),
              bl(6, [], [5, 9]), bl(9, [6], [])]
    idom = facts._idoms(blocks, 1)
    assert idom[1] is None and idom[2] == 1 and idom[3] == 1 and idom[4] == 1 and idom[5] == 4
    assert idom[6] is None  # reachable from the unknown block 9 too: nothing in the function dominates it
    assert facts._dominates(idom, 4, 5) and not facts._dominates(idom, 2, 4)


def test_the_writer_picks_a_line_and_code_writes_the_claim(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    assert not any(store.get(e)["tool"] == "facts.view" for e in make_context(tools, task).evidence)  # off by default
    tools.picked = tools.plain = True
    ctx = make_context(tools, task)
    ev = next(e for e in ctx.evidence if store.get(e)["tool"] == "facts.view")
    listed = store.get(ev)["result"]["facts"]
    shown = shown_evidence(ctx)[0]
    offered = picks_offered(ctx, shown)
    assert sorted(offered) == sorted(x["addr"] for x in listed)
    assert PICK_NOTE in build_messages(ctx)[1]["content"]
    item = batch_schema([e for e, _ in shown], ctx.kinds, 4, sorted(offered))["properties"]["claims"]["items"]
    assert item["anyOf"][0]["properties"]["pick"]["enum"] == sorted(offered)
    denied = next(x for x in listed if "Access denied" in x["claim"])
    page = next(e for e in ctx.evidence if store.get(e)["tool"] == "disasm.range")
    line = next(ln for ln in store.get(page)["text"].splitlines() if "<puts@plt>" in ln)
    addr, insn = line.split("  ;")[0].split(": ", 1)
    own = {"claim": f"`main` calls puts@plt at {addr}.", "kind": "relation", "confidence": "high",
           "cites": [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}, {"ev": page, "quote": "<puts@plt>"}],
           "check": {"by": "facts", "result": "proved"}, "sure": 0.99, "picked": ev}  # marks only review may give

    class Picks:
        name = "scripted"

        def act(self, messages, schema, ctx):
            return {"claims": [{"pick": denied["addr"]}, {"pick": "0x1"}, {"pick": denied["addr"]}, own], "next": "done"}

    v = Validator(store, b.known_names())
    res = run_agent(ctx, Picks(), v)
    assert [c["claim"] for c in res.accepted] == [denied["claim"], own["claim"]]  # no such line, and said twice: dropped
    got, free = res.accepted
    assert got["picked"] == ev and got["cites"] == [{"ev": ev, "addr": denied["addr"], "quote": denied["line"][:280]}]
    assert not {"check", "sure", "picked"} & set(free)
    assert not res.rejected
    # review gives the mark to the sentence code wrote, and to no other sentence that names the record
    assert picked(got, store)
    assert not picked(dict(free, picked=ev), store) and not picked(dict(got, claim=got["claim"] + " Always."), store)
    thread = [{"kind": "claim", "body": {"claim": c, "by": "model", "attempt": 1}} for c in res.accepted]
    thread.append({"kind": "evidence", "body": {"ev": ctx.evidence, "attempt": 1}})

    class Judge:
        asked = []

        def judge_sure(self, claim, evidence):
            self.asked.append(claim)
            return 0.9

    class Checker:
        asked = []

        def check(self, claim, task):
            self.asked.append(claim["claim"])
            raise RuntimeError("not asked about a picked claim")

    ok, reasons, kept, disputed = review(task, thread, store, v, judge=Judge(), judge_mode="all", checker=Checker())
    assert ok and not disputed, reasons
    mine = next(c for c in kept if c["claim"] == denied["claim"])
    assert mine["check"] == {"by": "facts", "result": "proved", "ev": ev} and "sure" not in mine
    assert denied["claim"] not in Checker.asked and denied["claim"] not in Judge.asked  # code wrote it: nothing to judge
    assert own["claim"] in Checker.asked


def test_a_picked_claim_is_not_put_to_the_self_consistency_vote(elf_pair, tmp_path):
    """`--author-votes 3`: the later samples are asked under the same schema, and what code wrote from a pick
    stays whatever they hold; the writer's own claim still needs two of three."""
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    tools.picked = tools.plain = True
    ctx = make_context(tools, task)
    ev = next(e for e in ctx.evidence if store.get(e)["tool"] == "facts.view")
    listed = store.get(ev)["result"]["facts"]
    denied = next(x for x in listed if "Access denied" in x["claim"])
    page = next(e for e in ctx.evidence if store.get(e)["tool"] == "disasm.range")
    line = next(ln for ln in store.get(page)["text"].splitlines() if "<puts@plt>" in ln)
    addr, insn = line.split("  ;")[0].split(": ", 1)
    own = {"claim": f"`main` calls puts@plt at {addr}.", "kind": "behavior", "confidence": "high",
           "cites": [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}, {"ev": page, "quote": "<puts@plt>"}]}

    class Voting:
        name = "scripted"
        author_votes = 3
        seed = 1
        schemas = []

        def act(self, messages, schema, ctx, seed=None, temperature=None):
            self.schemas.append(schema)
            if seed is None:
                return {"claims": [{"pick": denied["addr"]}, dict(own)], "next": "done"}
            return {"claims": [{"pick": denied["addr"]}], "next": "done"}  # the later samples: the pick alone

    res = run_agent(ctx, Voting(), Validator(store, b.known_names()))
    assert [c["claim"] for c in res.accepted] == [denied["claim"]]
    assert [d["claim"]["claim"] for d in res.dropped] == [own["claim"]] and "self-consistency" in res.dropped[0]["errors"][0]
    assert len(Voting.schemas) == 3
    for schema in Voting.schemas[1:]:  # a sample may pick too
        assert schema["properties"]["claims"]["items"]["anyOf"][0]["properties"]["pick"]["enum"]


def test_a_part_of_a_long_function_gets_its_own_lines(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    whole = facts.build(b, main, tools.name)
    mid = sorted(x.addr for x in whole)[len(whole) // 2]
    ev = tools.facts_view(main.lo, mid, main.hi)
    rec = store.get(ev)
    assert (rec["lo"], rec["hi"]) == (mid, main.hi) and rec["args"]["part"] == f"{mid:#x}"
    assert [x["addr"] for x in rec["result"]["facts"]] == [f"{x.addr:#x}" for x in whole if x.addr >= mid]
    assert tools.facts_view(main.lo, main.lo, main.lo + 1) is None  # nothing computed there: no record


def test_a_string_argument_is_quoted_as_its_bytes_say():
    """The values line cuts a string at 40 characters and shows a tab as a tab; a claim may hold neither."""
    class Bin:
        data = b"\t- File\n\0" + b"x" * 300 + b"\0" + "wide".encode("utf-16-le") + b"\0\0"
        runs = {0: "\t- File", 9: "x" * 300, 310: "wide"}

        def string_at(self, addr):
            return self.runs.get(addr)

        def read(self, addr, n):
            return self.data[addr:addr + n]

        def section_for(self, addr):
            return Section(".rodata", 0, len(self.data), 0, "A", False, False)

    class Writable(Bin):
        def section_for(self, addr):
            return Section(".data", 0, len(self.data), 0, "AW", False, False)

    # in writable data the bytes in the file are not what a call gets: the address stays, the words go
    assert facts._string(Writable(), 0) is None
    assert facts._arg_words(Writable(), '1st rdi = 0x0: a constant, the string "\t- File"', {}) == ("1st rdi = 0x0: a constant", None)
    assert facts._string(Bin(), 0) == r'the string "\t- File\n"'  # to the NUL, the line break included
    assert facts._string(Bin(), 9) == 'a string that starts with "' + "x" * facts.MAX_STR + '"'
    assert facts._string(Bin(), 310) == 'the string "wide"' or facts._string(Bin(), 310).startswith("a string that")
    assert facts._string(Bin(), 5) is None
    part, words = facts._arg_words(Bin(), '1st rdi = 0x0: a constant, the string "\t- File"', {})
    assert part == r'1st rdi = 0x0: a constant, the string "\t- File\n"' and words == r'the string "\t- File\n" as 1st argument'
    assert not any(ord(ch) < 0x20 for ch in part + words)
    # a string that holds "; " does not end its argument
    assert facts._parts('1st rdi = 0x0: a constant, the string "a; b"; 2nd rsi = 0x5 = 5: a constant') == [
        '1st rdi = 0x0: a constant, the string "a; b"', "2nd rsi = 0x5 = 5: a constant"]


def test_shapes_that_would_make_a_fact_false(tmp_path):
    """tests/fixtures/facts.s: a jump that tests a later instruction's flags, a compared register overwritten
    before the jump, a 64-bit returned constant, a block entered from outside by a jump or through an address
    that is kept, memory that a callee or a store through a pointer may have changed, a string in writable data.
    Built as the compiler does by default and at a fixed address, where an address is a plain number."""
    import os
    import shutil
    import subprocess

    from conftest import CC, HERE

    if shutil.which(CC) is None:
        import pytest
        pytest.skip("no C compiler")
    for k, flags in enumerate(([], ["-no-pie"])):
        path = str(tmp_path / f"shapes{k}")
        subprocess.run([CC, *flags, "-o", path, os.path.join(HERE, "fixtures", "facts.s")], check=True)
        _shapes(path, tmp_path / str(k))


def _shapes(path, tmp_path):
    tmp_path.mkdir()
    b, _, tools, _, _ = setup(path, tmp_path)
    by = {i.name: i for i in inventory(b) if i.kind == "func"}
    said = {n: [x.claim for x in facts.build(b, by[n], tools.name)]
            for n in ("shifted", "moved", "bit", "wide", "opened", "kept", "lent", "reload", "regloss", "aliased", "speak")}
    assert said["shifted"] == []  # `cmp edi, 0; shr esi, 1; je`: nothing is said about edi
    # the compare's own address is named, where edi still is what was compared
    assert len(said["moved"]) == 1 and re.fullmatch(rf"`moved` calls `helper` at {A} only when edi != 5 at {A} "
                                                    r"\(edi is this function's 1st argument\)\.", said["moved"][0])
    cmp_at = next(i.addr for insns in b.sweep().values() for i in insns
                  if by["moved"].lo <= i.addr < by["moved"].hi and i.mnemonic == "cmp")
    assert f"at {cmp_at:#x} " in said["moved"][0]
    assert len(said["bit"]) == 1 and "only when edi != 3 at" in said["bit"][0]
    # 0x100000001 is not "returns 1"; the small constant on the other outcome is stated
    assert [c for c in said["wide"] if "returns" in c] == [c for c in said["wide"] if re.search(r"returns 7 when edi != 0 at", c)]
    assert len(said["wide"]) == 1
    assert said["opened"] == []  # `intruder` jumps to the call without passing the test
    assert said["kept"] == [] and said["lent"] == []  # so may a call through the address the data or a lea holds
    # a slot whose address a callee got, or that a store through a pointer may have hit, is not known afterwards
    for name in ("reload", "aliased"):
        assert [c for c in said[name] if "returns" in c] and all(
            re.search(r"returns 7 when edi == 0 at", c) for c in said[name] if "returns" in c), said[name]
    last = [c for c in said["regloss"] if "only when" in c]
    assert len(last) == 1 and re.fullmatch(rf"`regloss` calls `helper` at {A} only when eax != 0 at {A}\.", last[0]), last
    # the writable string is named by its address at most; the one in read-only data is quoted
    assert not any("hello" in c for c in said["speak"]) and len([c for c in said["speak"] if '"fixed words"' in c]) == 1
