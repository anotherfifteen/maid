"""Holds each computed contract (src/maid/contracts.py) and option line (outside.py) against runs of the function.

    python bench/runcheck.py prog.strip [other.strip ...] [--runs 24] [--only 0x1720] [--show 20] [--json out.json]

maid's own interpreter (emulate.py) runs one function at a time on made-up arguments and memory; every call it
makes is answered with a made-up result instead of being followed. Nothing of the program runs on this machine's
processor. Each name in a contract is something a run shows (a register at a block's start, what an instruction
loaded, what a call returned), so each line the run reaches can be held against what happened:

  when     the instruction ran though a condition said to be needed did not hold
  address  a write went somewhere else
  value    a write stored something else
  argument a call was given something else
  result   the function returned something none of its listed results allows
  option   a line "with -x" (or "not with -x") ran with the variable in the other state

A line counts as wrong only where the run settles it. A line no run reaches is not checked: the count of those
that were is printed. The path check in maid itself (replay.py) leaves everything inside a loop open; this does not.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import random
import re
import sys
import zlib
from collections import Counter, defaultdict

import iced_x86 as ix

from maid import contracts, libsigs, outside
from maid import symex as sx
from maid.binary import escape, open_binary
from maid.dataflow import In, Ways
from maid.emulate import PAGE, Limits, Machine, Stop

REG = {r: getattr(ix.Register, r.upper()) for r in sx.GPR64}
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
SCRATCH = ("rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
ARENA = 0x5000_0000_0000
WORDS = (b"-v", b"--help", b"a/../b/c", b"key=value", b"123", b"-7", b"0x1f", b"abc", b"", b"x", b"A,B;C", b"[sec]", b"hello world", b"#c", b"%d", b"\n")
ALLOCATES = {"malloc", "calloc", "realloc", "strdup", "strndup", "reallocarray", "_Znwm", "_Znam"}


class Unknown(Exception):
    """A name whose value the run does not show."""


class Seen(sx.Env):
    def __init__(self, seen: dict[str, int]):
        super().__init__(0)
        self.seen = seen

    def sym(self, name: str, w: int) -> int:
        v = self.seen.get(name.removeprefix("!"))
        if v is None:
            raise Unknown(name)
        return v & sx.mask(w)

    def load(self, addr: int, nbytes: int) -> int:
        raise Unknown("memory")


class Lab(Machine):
    """The interpreter with memory wherever the function looks: the file's own sections, and made-up bytes elsewhere."""

    def __init__(self, b, seed: int, like: list[int]):
        super().__init__(b, Limits(insns=12_000, write_bytes=1 << 20, seconds=20))
        self.r = random.Random(seed)
        self.like, self.arena = like, ARENA

    def _mapped(self, addr: int) -> bool:
        return 0x1000 <= addr < 1 << 47

    def _whole(self, a: int, k: int) -> bool:
        if not (self._mapped(a) and self._mapped(a + k - 1)):
            return False
        self._full[a // PAGE] = True
        return True

    def _backing(self, addr: int) -> bytes:
        base = addr - addr % PAGE
        back = super()._backing(addr)
        if back is None or self.stack_lo <= base < self.stack_top:
            return self.fill(PAGE, "mixed")
        page = bytearray(back)
        for slot, v in self.b.relative_slots.items():  # pointers the loader writes
            if base <= slot <= base + PAGE - 8:
                page[slot - base:slot - base + 8] = (v & sx.mask(64)).to_bytes(8, "little")
        return bytes(page)

    def write(self, addr: int, data: bytes) -> None:
        sec = self.b.section_for(addr)
        if sec is not None and "w" not in (sec.flags or "").lower():
            raise Stop("a write to memory that cannot be written")
        super().write(addr, data)

    def number(self) -> int:
        r = self.r
        n = r.choice([0, 1, 2, 3, 8, 10, 47, 48, 57, 64, 255, 256, -1, -2, -128, 2**31 - 1, -2**31, r.randrange(-20, 140), r.randrange(-20, 140),
                      r.getrandbits(32), r.getrandbits(64), *(self.like and [r.choice(self.like) + r.choice([-1, 0, 0, 0, 1]) for _ in range(9)])])
        return n & sx.mask(64)

    def fill(self, n: int, kind: str | None = None) -> bytes:
        r, out = self.r, bytearray()
        kind = kind or r.choice(["text", "text", "mixed", "small", "zero"])
        if kind == "zero":
            return bytes(n)
        while len(out) < n:
            if kind == "text":
                out += r.choice(WORDS) + r.choice([b"\0", b"\0", b"\n", b" ", b"/"])
            elif kind == "small":
                out += r.choice([0, 1, 2, 3, 5, r.choice(self.like or [0]) & 0xFFFFFFFF, r.randrange(300)]).to_bytes(4, "little") + bytes(r.choice([0, 4]))
            else:
                out += r.choice([0, 1, r.randrange(256), r.getrandbits(64), ARENA + 16 * r.randrange(1 << 12)]).to_bytes(8, "little")
        return bytes(out[:n - 1]) + b"\0"

    def block(self, n: int = 256) -> int:
        a, self.arena = self.arena, self.arena + (n + 47 & ~15)
        self.write(a, self.fill(n))
        if self.r.random() < 0.4:  # a structure with pointers in it
            for k in range(0, n - 8, 8):
                if self.r.random() < 0.3:
                    self.write(a + k, self.block(32 if n > 64 else 16).to_bytes(8, "little") if n > 32 else bytes(8))
        return a


def value(x, seen: dict[str, int]) -> int:
    return sx.ev(x, Seen(seen))


def truth(q, seen: dict[str, int]) -> bool | None:
    try:
        v = value(q.value if isinstance(q, In) else q, seen)
    except (Unknown, ValueError):
        return None
    return q.holds(v) if isinstance(q, In) else bool(v)


class Plan:
    """What to look at while one function runs: instruction -> what its contract says of it."""

    def __init__(self, p, c, opts: dict[int, list[dict]]):
        self.p, self.c, self.opts = p, c, opts
        x, self.flow = c.words.x, c.words.flow
        self.x, self.owner = x, x.owner
        self.sites = {s.at: s for s, _ in x.calls}
        self.facts, self.returns = defaultdict(list), []
        for f in c.facts:
            (self.returns if f.kind == "return" else self.facts[f.at]).append(f)
        self.loads: dict[int, list[tuple[str, int]]] = defaultdict(list)
        for n, (_, size, at) in self.flow.ex.loads.items():
            self.loads[at].append((n, size))
        self.meets: dict[int, list] = defaultdict(list)
        for t, (regs, mem, _) in self.flow.into.items():
            for r, v in regs.items():
                if v.op == "s" and v.a[0].endswith(f"~{t:#x}"):
                    self.meets[t].append((v.a[0], r, None, 8))
            for (a, n), v in mem.items():
                if v.op == "s" and v.a[0].endswith(f"~{t:#x}"):
                    self.meets[t].append((v.a[0], None, a, n))
        self.like, self.globals = [], {}
        for bl in x.body.blocks.values():
            for ins in bl.insns:
                code = self.flow.ex.fetch(ins.addr)
                if code is not None and code.mnemonic in (ix.Mnemonic.CMP, ix.Mnemonic.TEST, ix.Mnemonic.SUB) and code.op_count == 2 and "IMMEDIATE" in _KIND[code.op1_kind]:
                    self.like.append(code.immediate(1))
        for a, size, _ in self.flow.ex.loads.values():
            sec = p.b.section_for(a.const) if a.const is not None else None
            if sec is not None and "w" in (sec.flags or "").lower() and a.const not in p.b.relative_slots and not sec.name.startswith(".got"):
                self.globals[a.const] = size
        self.watch = {*self.facts, *self.loads, *self.meets, *self.sites, *opts}


_KIND = {getattr(ix.OpKind, n): n for n in dir(ix.OpKind) if n.isupper()}


class Run:
    def __init__(self, plan: Plan, seed: int):
        self.plan, self.m = plan, Lab(plan.p.b, seed, plan.like)
        self.seen: dict[str, int] = {}
        self.bad: list[tuple[str, int, str, str]] = []
        self.count: Counter = Counter()
        self.hit: set[int] = set()
        self.end, self.touched, self.void, self.ways = "", set(), None, []

    def reg(self, r: str) -> int:
        return self.m.regs.get(REG[r], 0) & sx.mask(64)

    def setup(self) -> None:
        m, r, c = self.m, self.m.r, self.plan.c
        pointers = {int(k[1]) for ln in c.inputs if (k := re.search(r"arg(\d+) is used as an address", ln))}
        for q in sx.GPR64:
            if q != "rsp":
                m.regs[REG[q]] = r.getrandbits(64)
        for k, q in enumerate(ARGS):
            m.regs[REG[q]] = m.block() if r.random() < (0.9 if k + 1 in pointers else 0.2) else m.number()
        if r.random() < 0.6:
            for a, size in self.plan.globals.items():
                if r.random() < 0.7:
                    v = m.block() if size == 8 and r.random() < 0.6 else m.number()
                    m.write(a, (v & sx.mask(8 * size)).to_bytes(size, "little"))
        m.push(m.ret_sentinel)
        self.seen = {q + "0": self.reg(q) for q in sx.GPR64}

    def note(self, kind: str, at: int, text: str, what: str) -> None:
        if not any(b[:2] == (kind, at) for b in self.bad):
            self.bad.append((kind, at, self.plan.c.words.fill(text)[:220], what))

    def passed(self, q) -> bool | None:
        """Whether a listed condition holds for the values of this moment; None when the run cannot say. A name in
        it is what its instruction gave the last time it ran, and no way leads there without running it."""
        if isinstance(q, Ways):
            rows = [[self.passed(k) for k, _ in w] for w in q.ways]
            return True if any(all(k is True for k in w) for w in rows) else False if all(False in w for w in rows) else None
        return truth(q, self.seen)

    def before(self, pc: int, ins) -> None:
        plan, m, seen = self.plan, self.m, self.seen
        for n, r, a, size in plan.meets.get(pc, ()):
            try:
                seen[n] = self.reg(r) if r else int.from_bytes(m.read(value(a, seen), size), "little")
            except (Unknown, ValueError, Stop):
                seen.pop(n, None)
        plain = not ins.is_string_instruction and ins.memory_segment not in (ix.Register.FS, ix.Register.GS)
        for n, size in plan.loads.get(pc, ()):
            try:
                if not plain or not any(ins.op_kind(k) == ix.OpKind.MEMORY for k in range(ins.op_count)):
                    raise Unknown(n)
                seen[n] = int.from_bytes(m.read(m.addr_of(ins), size), "little")
            except Unknown:
                seen.pop(n, None)
        s = plan.sites.get(pc)
        if s is not None and s.tail and ins.is_jcc_short_or_near and not m.cond(ins.condition_code):
            return  # a branch into another function, not taken
        for o in plan.opts.get(pc, ()):
            if "name" in o:
                now = seen.get(o["name"])
            elif o["var"] in self.touched:
                continue
            else:
                now = int.from_bytes(m.read(o["var"], o["size"]), "little")
            if now is None:
                continue
            now &= o["mask"]
            self.count["option line"] += 1
            if o["how"] == "changed by":  # a call that is told of the option
                for j, *vs in o["told"]:
                    got, want = self.reg(plan.p.regs[j]), dict(zip((o["given"], o["first"]), vs)).get(now)
                    if isinstance(want, str):
                        got = escape(plan.p.text_at(got) or "")
                    if want is not None and got != want and (isinstance(want, str) or (got ^ want) & 0xFFFFFFFF):
                        self.note("option", pc, o["line"], f"was given {got if isinstance(got, str) else hex(got)} as argument {j + 1} with the variable at {now:#x}")
            elif o["first"] != o["given"] and now == (o["first"] if o["how"] == "with" else o["given"]):
                self.note("option", pc, o["line"], f"ran with the variable at {now:#x}; the option gives it {o['given']:#x}, it starts as {o['first']:#x}")
        self.ways = [f for f in plan.facts.get(pc, ()) if f.way and not any(self.passed(q) is False for q, _ in f.conds)]
        if not self.ways and any(f.way for f in plan.facts.get(pc, ())):
            self.note("when", pc, "a write with several places", "the conditions of none of them held")
        for f in plan.facts.get(pc, ()):
            if f.way and f not in self.ways:
                continue
            self.hit.add(id(f))
            self.count["reached"] += 1
            for q, _ in f.conds:
                if self.passed(q) is False:
                    self.note("when", pc, f.text, f"{sx.show(q.value if isinstance(q, In) else q)[:160] if not isinstance(q, Ways) else 'none of the ways listed'} did not hold")
            for k, x in enumerate(f.site.args[:6] if f.site is not None else ()):
                try:
                    want = value(x, seen)
                except (Unknown, ValueError):
                    continue
                got = self.reg(plan.p.regs[k]) if k < len(plan.p.regs) else want
                self.count["argument"] += 1
                if (want ^ got) & sx.mask(x.w):
                    self.note("argument", pc, f.text, f"argument {k + 1} was {got & sx.mask(x.w):#x}, not {want:#x}")

    def after(self, pc: int, ins, where: int | None) -> None:
        rows = [f for f in self.plan.facts.get(pc, ()) if not f.way]
        if self.ways:  # one of them it must be
            rows += [f for f in self.ways if f.addr.const == where][:1] or self.ways[:1]
        for f in rows:
            if f.kind not in ("write", "local") or f.addr is None or where is None:
                continue
            try:
                a = value(f.addr, self.seen)
            except (Unknown, ValueError):
                continue
            self.count["address"] += 1
            if a != where:
                self.note("address", pc, f.text, f"wrote at {where:#x}, not {a:#x}")
                continue
            try:
                v = value(f.value, self.seen) if isinstance(f.value, sx.X) else None
            except (Unknown, ValueError):
                continue
            size = ix.MemorySizeInfo(ins.memory_size).size
            if v is None or not size:
                continue
            got = int.from_bytes(self.m.read(where, size), "little")
            self.count["value"] += 1
            if (v ^ got) & sx.mask(min(f.value.w, 8 * size)):
                self.note("value", pc, f.text, f"wrote {got:#x} ({size} bytes), not {v:#x}")

    def call(self, pc: int, ins) -> int | None:
        """Answers a call with a made-up result; None when the run ends there."""
        m, plan, s = self.m, self.plan, self.plan.sites.get(pc)
        if s is not None and s.noreturn:
            self.end = "a call that does not return"
            return None
        name = (s.name or "").split("@")[0] if s is not None else ""
        r = m.r
        if name in ALLOCATES:
            v = 0 if r.random() < 0.1 else m.block()
        elif name.startswith("getopt"):
            v = 0xFFFFFFFF if r.random() < 0.15 else (r.choice(plan.like) if plan.like and r.random() < 0.7 else r.randrange(48, 123)) & 0xFFFFFFFF
        else:
            v = r.choice([0, 0, 1, 0xFFFFFFFF, r.randrange(256), m.number(), m.number(), m.block(64)])
        self.void = v if name and plan.p.own(s.target) is None and libsigs.bare(name) in libsigs.VOID else None
        keep = plan.p.kept(s.target) if s is not None and s.target is not None else ()
        if "rax" in keep:
            v = self.reg("rax")  # the function called never writes it
        m.regs[REG["rax"]] = v
        for q in SCRATCH:
            if q not in keep:
                m.regs[REG[q]] = r.getrandbits(64)
        self.seen[f"ret@{pc:#x}"] = v
        for q in SCRATCH:
            self.seen[f"?clobbered {q}@{pc:#x}"] = self.reg(q)
        return ins.next_ip

    def go(self) -> None:
        from maid.emufast import compile_insn
        m, plan = self.m, self.plan
        pc, n = plan.c.lo, 0
        try:
            self.setup()
            while pc != m.ret_sentinel:
                n += 1
                if n > m.lim.insns:
                    self.end = "too long"
                    return
                ins, last = m.fetch(pc), pc
                if pc not in plan.owner:
                    self.end = "left the function"
                    return
                calls = ins.flow_control in (ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL)
                looked = pc in plan.watch
                if looked:
                    self.before(pc, ins)
                    s = plan.sites.get(pc)
                    if s is not None and s.tail and (not ins.is_jcc_short_or_near or m.cond(ins.condition_code)):
                        self.end = "a call in place of a return"
                        return
                if calls:
                    pc = self.call(pc, ins)
                    if pc is None:
                        return
                    continue
                writes = looked and pc in plan.facts and not ins.is_string_instruction and ins.op_count and ins.op_kind(0) == ix.OpKind.MEMORY
                where = m.addr_of(ins) if writes else None
                if where is not None:
                    size = ix.MemorySizeInfo(ins.memory_size).size or 1
                    self.touched |= {o["var"] for rows in plan.opts.values() for o in rows if "var" in o and where < o["var"] + o["size"] and o["var"] < where + size}
                if ins.flow_control == ix.FlowControl.INDIRECT_BRANCH:
                    nxt = self.switch(ins)
                else:
                    fn = m._fast.get(pc)
                    if fn is None:
                        fn = m._fast[pc] = compile_insn(m, ins) or (lambda d, ins=ins: m.step(ins, d))
                    nxt = fn(0)[0]
                if where is not None:
                    self.after(pc, ins, where)
                pc = nxt
            self.end = "returned"
            self.result(last)
        except Stop as e:
            self.end = re.sub(r"0x[0-9a-f]+", "N", str(e))

    def switch(self, ins) -> int:
        m = self.m
        t = m.get(ins, 0, 64)
        if t not in self.plan.x.body.blocks:
            raise Stop("a jump that leads nowhere")
        return t

    def result(self, at: int) -> None:
        plan, c, rax = self.plan, self.plan.c, self.reg("rax")
        if not c.known.get("outputs") or not plan.returns or rax in (self.seen["rax0"], self.void) or at in plan.x.padded:
            return  # nothing is claimed, or this way sets no result
        fits = unknown = False
        for f in plan.returns:
            ok = [self.passed(q) for q, _ in f.conds]
            if False in ok:
                continue
            try:
                v = value(f.value, self.seen) if isinstance(f.value, sx.X) else None
            except (Unknown, ValueError):
                v = None
            if v is None:
                unknown = True
            elif not (v ^ rax) & sx.mask(min(f.value.w, 32)):
                fits = True
        self.count["result"] += fits or not unknown
        if not fits and not unknown:
            self.note("result", c.lo, "; ".join(f.text for f in plan.returns[:6]), f"returned {rax & 0xFFFFFFFF:#x} (its low 4 bytes), which no listed result allows")


VALUE = r'"(?:[^"\\]|\\.)*"|-?(?:0x[0-9a-f]+|\d+)'


def told(text: str) -> list[tuple]:
    """(argument, what it is with the option, what it is without) of a "changed by" line: numbers, or texts."""
    found = re.findall(rf"(?<![\w&])({VALUE}) as argument ([1-6]), not ({VALUE})(?= and |$)", text)
    return [(int(j) - 1, *(k[1:-1] if k[0] == '"' else int(k, 0) for k in (x, y))) for x, j, y in found if (x[0] == '"') == (y[0] == '"')]


def options(b, p, cs, beh) -> dict[int, dict[int, list[dict]]]:
    """Function -> instruction -> the option lines about it, with the variable and its two values."""
    out: dict[int, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
    by = {c.name: c for c in cs}
    for o in beh.options:
        for row in o.decides:
            m, c = re.match(r"(with|not with|changed by) ", row.how or ""), by.get(row.func)
            if m is None or c is None or len(row.through) != 1 or row.text.startswith(("return", "leaves in")) or any(f.way and f.at == row.at for f in c.facts):
                continue
            place = row.through[0]
            given = o.sets[place][1]
            if given is None:
                continue
            if place[0] == ("reg", c.lo):  # what it is when its loop starts a round
                first, where = beh.start[place], {"name": place[1]}
                w = 8 if isinstance(first, outside.Low) else sx.S(place[1]).w
            else:
                size = next((k for a, k, _ in c.words.flow.ex.loads.values() if len(place) == 2 and a.const == place[1]), None)
                if place[0] != ("mem",) or size is None:
                    continue
                w, first, where = 8 * size, int.from_bytes((b.read(place[1], size) or b"").ljust(size, b"\0"), "little"), {"var": place[1], "size": size}
            out[c.lo][row.at].append({"how": m[1], **where, "told": told(row.text), "mask": sx.mask(w), "given": given & sx.mask(w), "first": first & sx.mask(w),
                                      "line": f"{row.how.format(o.names[0])}: {row.text}{row.when}"})
    return out


def check(job: tuple[str, int, tuple[int, ...]]) -> dict:
    path, runs, only = job
    b = open_binary(path)
    p, cs = contracts.compute(b)
    beh = outside.compute(b, p, [c for c in cs if c.words is not None])
    opts = options(b, p, cs, beh)
    out = {"path": path, "functions": 0, "facts": 0, "hit": 0, "decided": 0, "returning": 0, "loops": 0, "count": Counter(), "ends": Counter(), "bad": []}
    for c in cs:
        if c.words is None or c.part_of is not None or only and c.lo not in only or not c.facts:
            continue
        plan = Plan(p, c, opts.get(c.lo, {}))
        hit, bad, decided = set(), {}, 0
        for k in range(runs):
            run = Run(plan, zlib.crc32(f"{os.path.basename(path)}/{c.lo}/{k}".encode()))
            run.go()
            out["count"].update(run.count)
            out["ends"][run.end] += 1
            hit |= run.hit
            decided += run.count["result"]
            for kind, at, text, what in run.bad:
                bad.setdefault((kind, at), {"kind": kind, "func": c.name, "at": at, "text": text, "what": what, "n": 0})["n"] += 1
        out["functions"] += 1
        out["facts"] += sum(f.kind != "return" for f in c.facts)
        out["hit"] += len(hit)
        out["returning"] += bool(plan.returns)
        out["decided"] += decided > 0
        out["loops"] += bool(plan.x.body.loop)
        out["bad"] += bad.values()
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--runs", type=int, default=24)
    ap.add_argument("--only", action="append", default=[], type=lambda s: int(s, 16))
    ap.add_argument("--show", type=int, default=20)
    ap.add_argument("--json")
    a = ap.parse_args()
    total, kinds, rows = Counter(), Counter(), []
    with multiprocessing.Pool(min(len(a.binaries), os.cpu_count() or 1)) as pool:
        for r in pool.imap(check, [(path, a.runs, tuple(a.only)) for path in a.binaries], chunksize=1):
            rows.append(r)
            print(f"{os.path.basename(r['path'])}: {r['functions']} functions, {r['hit']} of {r['facts']} calls and writes reached, "
                  f"results settled in {r['decided']} of {r['returning']}, wrong: {len(r['bad'])}", flush=True)
            for x in r["bad"][:a.show]:
                print(f"    {x['kind']} {x['func']} {x['at']:#x} ({x['n']} runs): {x['text']}\n        {x['what']}")
            total.update({k: r[k] for k in ("functions", "facts", "hit", "decided", "returning")})
            total.update(r["count"])
            kinds.update(x["kind"] for x in r["bad"])
    print(f"\n{len(rows)} files, {total['functions']} functions; {total['hit']} of {total['facts']} calls and writes reached by a run, results settled in "
          f"{total['decided']} of {total['returning']} functions\nchecks made: " + ", ".join(f"{k} {total[k]}" for k in ("reached", "address", "value", "argument", "result", "option line")))
    print("wrong: " + (", ".join(f"{k} {n}" for k, n in kinds.most_common()) or "none"))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f)
    return bool(kinds)


if __name__ == "__main__":
    sys.exit(main())
