"""Values true on every way through one function, with where each came from (for contracts.py).

`values.flow_values` steps a function's blocks once from what all their predecessors agree on, and says
nothing about a register they differ on. A contract needs the other half too: a result that is 0 on one
way and 1 on the other, a pointer that starts as the first argument and moves along in a loop. So where
values meet and differ, this module names the meeting (`?rax~0x1234`: rax where ways join at 0x1234) and
keeps what each way brings, with the branch that leads there. Nothing is executed; symex.py steps each
instruction into an expression over the function's inputs.

What a stored value may be read back as is stricter than in symex.py: a store or a call forgets every
remembered value it could have changed. A stack slot is kept across a call or a store through a pointer
only below every stack address the function takes (an object starts at the address taken and grows up).
"""

from __future__ import annotations

import heapq
import re
from dataclasses import dataclass, field

import iced_x86 as ix

from . import cfg, values
from . import symex as sx
from .symex import KERNEL, C, S, X, hidden_write, stack_base

MAX_BLOCKS = 4000
_SITE = re.compile(r"@(0x[0-9a-f]+)\b")
_WHERE = re.compile(r"[~@!](0x[0-9a-f]+)$")
_WRITE = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
_READ = {ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ, ix.OpAccess.READ_COND_WRITE}
_FAM = {getattr(ix.Register, r.upper()): r for r in sx.GPR64}
_ENDS = ("jump", "cjump", "ijump", "ret")


def _steps_back(a: X) -> bool:
    """Is a an address before the one it was made from?"""
    c, terms = sx._lin_parts(a)
    return len(terms) == 1 and sx.signed(c, a.w) < 0


@dataclass
class Site:
    """One call: where it goes and what it is given."""
    at: int
    target: int | None
    name: str | None  # an import's name, a function's name; None through a pointer not followed
    args: list[X]
    through: X | None = None  # for a call through a pointer: where the pointer comes from
    stack: list[X] = field(default_factory=list)  # what lies at the top of the stack: arguments past the registers
    tail: bool = False
    noreturn: bool = False


class Steps:
    """Instructions and branch conditions symex.Executor leaves unknown: stepping them there would change
    what records made from it say, and with them what a model is shown."""

    kept = None  # contracts.Program.kept: the registers a function of the program leaves as they are
    own = None  # contracts.Program.own: the program's function at an address

    def _call(self, s, ins, target, at: int) -> X:
        """A function of the program that never writes a register its caller could lose in it is known not to by
        the compiler too, which then keeps values there over the call (gcc's -fipa-ra)."""
        ret = super()._call(s, ins, target, at)
        if target is not None and self.own is not None and self.own(target) is not None:
            s.calls[-1].noreturn = False  # its name may be that of a library function, err, that ends the program
        for r in self.kept(target) if self.kept is not None and target is not None else ():
            s.regs[r] = s.calls[-1].regs[r]
        return ret

    def step(self, s, ins, lo: int, hi: int, case):
        mn = sx._MN.get(ins.mnemonic)
        if mn in ("mul", "imul") and ins.op_count == 1 and self.width(ins, 0) == 64:
            a, b = s.regs["rax"], self.get(s, ins, 0, 64)
            self.setr(s, ix.Register.RAX, sx.mul(a, b), ins.ip)
            self.setr(s, ix.Register.RDX, sx.mulh("umulh" if mn == "mul" else "smulh", a, b), ins.ip)
            s.flags = None
            return None
        if mn in ("div", "idiv") and self.width(ins, 0) == 64:
            a, top = s.regs["rax"], s.regs["rdx"]
            if top is (C(0, 64) if mn == "div" else sx.shift("ashr", a, C(63, 64))):  # what cqo leaves: a on its own
                b, kind = self.get(s, ins, 0, 64), "u" if mn == "div" else "s"
                self.setr(s, ix.Register.RAX, X(f"{kind}div", (a, b), 64), ins.ip)
                self.setr(s, ix.Register.RDX, X(f"{kind}rem", (a, b), 64), ins.ip)
                s.flags = None
                return None
        if mn in ("adc", "sbb") and ins.op_count == 2:
            w = self.width(ins, 0)
            a, b = self.get(s, ins, 0, w), self.get(s, ins, 1, w)
            b = b if b.w == w else sx.ext("sext", b, w) if b.w < w else sx.trunc(b, w)
            carry = sx.ext("zext", self.cond(s, "b"), w)
            r = sx.add(sx.add(a, b), carry) if mn == "adc" else sx.sub(sx.sub(a, b), carry)
            self.put(s, ins, 0, r)
            s.flags = ("other", a, None, r)
            return None
        if mn == "bt" and not (ins.op0_kind == ix.OpKind.MEMORY and ins.op1_kind == ix.OpKind.REGISTER):
            w = self.width(ins, 0)  # one bit of a value, in the carry
            a, n = self.get(s, ins, 0, w), self.get(s, ins, 1, w if ins.op1_kind == ix.OpKind.REGISTER else 8)
            s.flags = ("bit", a, n, sx.trunc(sx.shift("lshr", a, sx.trunc(n, w)), 1))
            return None
        if mn in ("rorx", "shlx", "shrx", "sarx"):  # the BMI2 forms: a register of their own, no flags
            w = self.width(ins, 0)
            a = self.get(s, ins, 1, w)
            if mn == "rorx":
                k = ins.immediate(2) % w
                r = sx.bitop("or", sx.shift("lshr", a, C(k, w)), sx.shift("shl", a, C(w - k, w))) if k else a
            else:
                r = sx.shift({"shlx": "shl", "shrx": "lshr", "sarx": "ashr"}[mn], a, self.get(s, ins, 2, 8))
            self.put(s, ins, 0, r)
            return None
        if mn in ("andn", "blsr", "blsi", "blsmsk"):
            w = self.width(ins, 0)
            a = self.get(s, ins, 1, w)
            if mn == "andn":
                r = sx.bitop("and", sx.bitop("xor", a, C(-1, w)), self.get(s, ins, 2, w))
                s.flags = ("logic", r, r, r)
            else:
                r = sx.bitop("xor" if mn == "blsmsk" else "and", a, sx.sub(C(0, w), a) if mn == "blsi" else sx.sub(a, C(1, w)))
                s.flags = ("other", a, None, r)
            self.put(s, ins, 0, r)
            return None
        if mn in ("rol", "ror") and ins.op_count == 2 and ins.op1_kind == ix.OpKind.IMMEDIATE8:
            w = self.width(ins, 0)
            k = ins.immediate(1) % w
            if k:
                a, k = self.get(s, ins, 0, w), k if mn == "ror" else w - k
                self.put(s, ins, 0, sx.bitop("or", sx.shift("lshr", a, C(k, w)), sx.shift("shl", a, C(w - k, w))))
                s.flags = None
                return None
        got = super().step(s, ins, lo, hi, case)
        if mn == "or" and ins.op_count == 2 and ins.op1_kind not in (ix.OpKind.REGISTER, ix.OpKind.MEMORY):
            w = self.width(ins, 0)
            if ins.immediate(1) & sx.mask(w) == sx.mask(w):  # whatever was there: a short way to write -1
                self.put(s, ins, 0, C(-1, w))
                s.flags = ("logic", C(-1, w), C(-1, w), C(-1, w))
        elif s.flags is not None and s.flags[0] == "other" and mn in ("inc", "dec", "neg"):
            _, a, _, r = s.flags  # as if a had been compared with 1, -1; 0 with a
            s.flags = ("sub", C(0, a.w), a, r) if mn == "neg" else ("step", a, C(1 if mn == "dec" else -1, a.w), r)
        elif s.flags is not None and s.flags[0] == "other" and mn in ("shl", "sal", "shr", "sar"):
            _, a, _, r = s.flags
            k = (ins.immediate(1) if ins.op_count > 1 and ins.op1_kind == ix.OpKind.IMMEDIATE8 else 1) & (63 if a.w == 64 else 31)
            if ins.op_count == 1 or ins.op1_kind == ix.OpKind.IMMEDIATE8 and 0 < k <= a.w:  # the last bit moved out
                s.flags = ("shift", a, C(a.w - k if mn in ("shl", "sal") else k - 1, a.w), r)
        return got

    def cond(self, s, cc: str) -> X:
        """symex knows only equality and sign after an increment or an addition."""
        f = s.flags
        if f is not None and f[0] == "bit":
            return f[3] if cc == "b" else sx.lnot(f[3]) if cc == "ae" else self.fresh("flags", 1)
        if f is not None and cc in ("b", "ae", "be", "a") and (f[0] == "shift" or f[0] == "add" and f[2].op != "c"):
            c = sx.trunc(sx.shift("lshr", f[1], f[2]), 1) if f[0] == "shift" else sx.cmp("ult", f[3], f[1])
            c = c if cc in ("b", "ae") else sx.lor(c, sx.cmp("eq", f[3], C(0, f[3].w)))
            return c if cc in ("b", "be") else sx.lnot(c)
        if f is not None and f[0] in ("step", "add") and cc not in ("e", "ne", "s", "ns") and f[2].op == "c":
            kind, a, b, _r = f
            w, k = a.w, b.a[0]
            if kind == "step" and cc in ("l", "le", "g", "ge"):  # the carry is an older one
                return {"l": sx.cmp("slt", a, b), "ge": sx.lnot(sx.cmp("slt", a, b)),
                        "le": sx.cmp("sle", a, b), "g": sx.lnot(sx.cmp("sle", a, b))}[cc]
            if kind == "add" and 0 < k != 1 << w - 1:  # adding k is taking -k away, with the carry the other way round
                m = C(-k, w)
                t = {"l": sx.cmp("slt", a, m), "ge": sx.lnot(sx.cmp("slt", a, m)), "le": sx.cmp("sle", a, m),
                     "g": sx.lnot(sx.cmp("sle", a, m)), "b": sx.lnot(sx.cmp("ult", a, m)), "ae": sx.cmp("ult", a, m),
                     "be": sx.lnot(sx.cmp("ult", a, m)), "a": sx.cmp("ult", a, m)}
                if cc in t:
                    return t[cc]
        return super().cond(s, cc)


class Exec(Steps, values._Dated):
    """symex's executor, with names that do not change between rounds and memory that forgets."""

    back: frozenset[int] = frozenset()  # calls that may write below an address they are given (contracts.Program._stepping)

    def __init__(self, binary):
        super().__init__(binary)
        self.loads: dict[str, tuple[X, int, int]] = {}  # name of a value read -> (address, bytes, instruction)
        self.sites: dict[int, Site] = {}
        self.escaped: dict[X, int] = {}  # stack base -> the lowest offset whose address was taken
        self.past = False  # the address of the first argument on the stack was taken
        self.at, self._k = 0, 0
        self._dates: dict[X, frozenset[int]] = {}

    def fresh(self, why: str, w: int = 64) -> X:
        self._k += 1
        return S(f"?{why}.{self._k}@{self.at:#x}", w)

    def load(self, s, a, nbytes: int, at: int) -> X:
        v = super().load(s, a, nbytes, at)
        if v.op == "s" and v.a[0] in self.reads and v.a[0] not in self.loads:
            self.loads[v.a[0]] = (a, nbytes, at)
        return v

    def _safe(self, sa: X, below: bool = False) -> bool:
        """A remembered slot no pointer in the program can reach. below: nor code that steps back from the address
        it has, to the start of what holds the thing it points to (container_of)."""
        sb = stack_base(sa)
        if sb is None or not sb[2]:
            return False
        if not self.escaped:
            return True
        return not below and sb[0] in self.escaped and len(self.escaped) == 1 and sb[1] < self.escaped[sb[0]]

    def _forget(self, s, at: int, a: X | None = None, nbytes: int = 0) -> None:
        """Drops what a store at a or, with none, code not followed here may have changed. (symex names it anew.)"""
        sb = stack_base(a) if a is not None else None
        below = at in self.back if a is None else sb is None and _steps_back(a)
        keep = []
        for e in s.mem:
            eb = stack_base(e[0])
            if a is not None and sx.apart(a, e[0]) is not None:  # a fixed distance apart: load() sees whether they overlap
                keep.append(e)
            elif sb is not None:  # an indexed store into the frame: an array that starts at its fixed offset
                if eb is not None and eb[2] and eb[0] is sb[0] and eb[1] < sb[1]:
                    keep.append(e)
            elif self._safe(e[0], below) or eb is not None and eb[2] and e[2].op == "s" and (
                    e[2].a[0].startswith("fs:") or e[2].a[0][:-1] in self.saved and e[2].a[0].endswith("0")):
                keep.append(e)  # a register saved for the caller, or the canary: no correct program changes one
        s.mem = keep

    def _call(self, s, ins, target, at: int) -> X:
        slot = self.get(s, ins, 0, self.bits) if ins.op_count and ins.op_kind(0) == ix.OpKind.MEMORY else None  # before rax is its result
        sp, w = s.regs["rsp"], self.bits // 8
        room = 4 if self.win else 0  # Windows leaves room for the four register arguments
        slots = {a: v for a, n, v in s.mem if n == w}  # before the call can change them
        ret = super()._call(s, ins, target, at)
        c = s.calls[-1]
        stack = []
        for k in range(room, room + 8):
            v = slots.get(sx.trunc(sx.add(sp, C(w * k, 64)), self.bits))
            if v is None:
                break
            stack.append(v)
        through = None
        if target is None and c.name is None:
            through = slot if slot is not None else \
                c.regs.get(sx._REGNAME.get(ix.RegisterInfo(ins.op_register(0)).full_register)) \
                if ins.op_kind(0) == ix.OpKind.REGISTER else None
        self.sites[at] = Site(at, target, c.name, c.args, through, stack, ins.flow_control in (
            ix.FlowControl.UNCONDITIONAL_BRANCH, ix.FlowControl.CONDITIONAL_BRANCH), c.noreturn)
        return ret

    def dates(self, v: X) -> frozenset[int]:
        """The instructions whose results v is made of."""
        d = self._dates.get(v)
        if d is None:
            d = self._dates[v] = frozenset(int(a, 16) for n in v.syms() for a in _SITE.findall(n))
        return d

    def one(self, s, ins, code, lo: int, hi: int, looping: bool, prev: dict) -> None:
        """Steps one instruction that does not branch."""
        self.at, self._k = ins.addr, 0
        if looping:  # what this instruction gave last time round is no longer what its name says
            for r, v in s.regs.items():
                if ins.addr in self.dates(v):
                    name = f"?old {r}~{ins.addr:#x}"
                    prev.setdefault(name, set()).add(v)
                    s.regs[r] = S(name)
            for k, (a, n, v) in enumerate(s.mem):
                if ins.addr in self.dates(v) or ins.addr in self.dates(a):
                    name = f"?old {sx.show(a)}~{ins.addr:#x}"
                    prev.setdefault(name, set()).add(v)
                    s.mem[k] = (a, n, S(name, n * 8))
        writes, stored, odd = len(s.writes), len(s.stored), len(s.unk)
        self.step(s, code, lo, hi, None)
        if len(s.unk) > odd:  # an instruction symex does not model: whatever it may write is unknown
            for u in ix.InstructionInfoFactory().info(code).used_registers():
                fam = _FAM.get(ix.RegisterExt.full_register(u.register))
                if fam and fam != "rsp" and u.access in _WRITE:
                    s.regs[fam] = S(f"?{fam}.{sx._MN.get(code.mnemonic, 'x')}@{ins.addr:#x}")
            if hidden_write(code):  # symex stored nothing, or not all of it
                s.mem = [e for e in s.mem if self._safe(e[0])]
        # a stack address outside the frame registers, or stored right from one of them (mov [rsp+8], rsp): it was taken
        for v in [v for _, fam, v, _n in s.writes[writes:] if fam not in ("rsp", "rbp") or sx._MN.get(code.mnemonic) == "lea"] + [
                v for _, _a, v in s.stored[stored:]]:
            sb = stack_base(v) if v.w >= 32 else None
            if sb is not None:
                self.escaped[sb[0]] = min(sb[1], self.escaped.get(sb[0], sb[1]))
                self.past |= sb[2] and sb[0] is S("rsp0") and sb[1] == self.bits // 8


@dataclass
class Body:
    """A function's blocks, with the parts a compiler moved elsewhere (foo.cold) joined on."""
    f: object
    ranges: list[tuple[int, int]]
    blocks: dict[int, cfg.Block]
    exits: dict[int, int] = field(default_factory=dict)  # block start -> function its last jump leaves to
    lost: list[int] = field(default_factory=list)  # jumps nobody could follow
    orphans: list[int] = field(default_factory=list)  # blocks reached some way this module does not see
    order: list[int] = field(default_factory=list)  # reverse postorder from the entry
    loop: set[int] = field(default_factory=set)  # blocks that can run twice in one call


def body(b, f, names, noreturn=frozenset(), parts: list[tuple[int, int]] = (), stops=frozenset()) -> Body | None:
    """The blocks of f and of the split-off parts it jumps into. noreturn: starts of functions of the
    program that never come back; stops: calls that do not, whatever else the function called does."""
    ranges = [(f.lo, f.hi)] + list(parts)
    insns = [i for lo, hi in ranges for i in b.decode(lo, hi)]
    if not insns:
        return None
    at = {i.addr for i in insns}
    tables = cfg._switches(b)
    proven = b.jump_tables()

    def ends(ins) -> bool:
        return cfg._noreturn_call(ins, names, b) or ins.flow == "call" and ins.target in noreturn or ins.addr in stops \
            or ins.mnemonic in ("hlt", "ud2") or ins.flow == "invalid"

    leaders = {lo for lo, _ in ranges}
    foreign: set[int] = set()
    for k, ins in enumerate(insns):
        if ins.flow in ("jump", "cjump") and ins.target in at:
            leaders.add(ins.target)
        if ins.flow == "ijump" and ins.addr in tables:
            leaders.update(t for t in tables[ins.addr][1] if t in at)
        if (ins.flow in _ENDS or ends(ins)) and k + 1 < len(insns):
            leaders.add(insns[k + 1].addr)
    xr = b.xref_index()
    for lo, hi in ranges:
        for a in at:
            if lo < a < hi and a in xr and any(x.flow in ("jump", "cjump") and x.addr not in at for x in xr[a]):
                foreign.add(a)
    leaders |= foreign
    blocks: dict[int, cfg.Block] = {}
    cur = None
    for ins in insns:
        if cur is None or ins.addr in leaders or cur.insns and cur.insns[-1].end != ins.addr:
            cur = blocks[ins.addr] = cfg.Block(ins.addr, [])
            if len(blocks) > MAX_BLOCKS:
                return None
        cur.insns.append(ins)
    out = Body(f, ranges, blocks)
    starts = sorted(blocks)
    after = dict(zip(starts, starts[1:]))
    falls: list[int] = []  # blocks that run off the function's end
    for s, bl in blocks.items():
        last = bl.insns[-1]
        if last.flow in ("jump", "cjump"):
            if last.target in blocks:
                bl.succs.append(last.target)
            elif last.target is None:
                out.lost.append(last.addr)
            else:
                out.exits[s] = last.target
        elif last.flow == "ijump":
            if last.addr in tables:
                bl.succs += [t for t in dict.fromkeys(tables[last.addr][1]) if t in blocks]
                if last.addr not in proven:
                    out.lost.append(last.addr)
            else:
                out.lost.append(last.addr)
        if last.flow not in ("jump", "ijump", "ret") and not ends(last):
            nxt = after.get(s)
            if nxt == bl.end:
                bl.succs.append(nxt)
            else:
                falls.append(s)
        bl.succs = list(dict.fromkeys(bl.succs))
    for s, bl in blocks.items():
        for t in bl.succs:
            blocks[t].preds.append(s)
    # reverse postorder, first from the entry, then from blocks nothing seen here reaches (an exception
    # handler, an entry of a table not read in full); alignment filler nothing reaches is dropped
    seen: set[int] = set()

    def walk(root: int) -> list[int]:
        post, todo = [], [(root, iter(blocks[root].succs))]
        seen.add(root)
        while todo:
            n, it = todo[-1]
            for t in it:
                if t not in seen:
                    seen.add(t)
                    todo.append((t, iter(blocks[t].succs)))
                    break
            else:
                post.append(n)
                todo.pop()
        return post[::-1]

    out.order = walk(f.lo)
    # What a compiler leaves after a call that never returns (the jump of `die(...); break;`) nothing runs: it is
    # no way into the block it jumps to. It is only ruled out where no other way could hide.
    plain = b.format.startswith("ELF") and not b.from_segments and not any(i.flow == "ijump" for i in insns) \
        and not any(x.name == ".gcc_except_table" for x in b.sections)
    prev = {i.addr: p for p, i in zip(insns, insns[1:])}

    def dead(s: int) -> bool:
        return plain and s not in foreign and s in prev and prev[s].end == s and prev[s].flow != "ret" \
            and all(x.flow in ("jump", "cjump") for x in xr.get(s, ()))

    rest = [s for s in starts if s not in seen and not dead(s)]
    for s in rest:
        if s in seen or all(i.pad for i in blocks[s].insns):
            continue
        if any(p not in seen for p in blocks[s].preds):
            continue
        out.orphans.append(s)
        out.order += walk(s)
    for s in rest:  # a loop only an unseen way enters
        if s not in seen and not all(i.pad for i in blocks[s].insns):
            out.orphans.append(s)
            out.order += walk(s)
    out.orphans += [s for s in foreign if s in seen and s not in out.orphans]
    for s in [s for s in starts if s not in seen]:
        for t in blocks.pop(s).succs:
            if t in blocks and s in blocks[t].preds:
                blocks[t].preds.remove(s)
    here = {i.addr for bl in blocks.values() for i in bl.insns}
    out.lost = [a for a in out.lost if a in here] + [blocks[s].insns[-1].addr for s in falls if s in blocks]
    out.loop = _cyclic(out)
    return out


def components(nodes, after) -> list[list]:
    """Tarjan's strongly connected components, without recursion: what a component leads to comes before it."""
    num: dict = {}
    low: dict = {}
    stack, on, out = [], set(), []
    for root in nodes:
        if root in num:
            continue
        todo = [(root, iter(after(root)))]
        num[root] = low[root] = len(num)
        stack.append(root)
        on.add(root)
        while todo:
            n, it = todo[-1]
            for t in it:
                if t not in num:
                    num[t] = low[t] = len(num)
                    stack.append(t)
                    on.add(t)
                    todo.append((t, iter(after(t))))
                    break
                if t in on:
                    low[n] = min(low[n], num[t])
            else:
                todo.pop()
                if todo:
                    low[todo[-1][0]] = min(low[todo[-1][0]], low[n])
                if low[n] == num[n]:
                    comp = []
                    while not comp or comp[-1] != n:
                        comp.append(stack.pop())
                        on.discard(comp[-1])
                    out.append(comp)
    return out


def _cyclic(bd: Body) -> set[int]:
    """Blocks on a cycle."""
    return {n for c in components(bd.order, lambda n: bd.blocks[n].succs)
            if len(c) > 1 or c[0] in bd.blocks[c[0]].succs for n in c}


@dataclass
class In:
    """A switch entry's condition: the value it switches on is one of these."""
    value: X
    cases: list[int]
    rest: bool = False  # the default: where a value outside the table goes too
    no: bool = False  # it is none of these

    def holds(self, v: int) -> bool | None:
        """For the value v; None when that is not known."""
        return (v in self.cases) != self.no if v in self.cases or not self.rest else None


def _mask_bit(c: X) -> tuple[int, X, int, bool] | None:
    """(M, n, w, set) when a condition is that bit n of the w-bit constant M is set, or is not: how
    compilers test a value against a small set."""
    on, one = True, c.w == 1
    while True:
        if c.op == "lnot":
            on, c = not on, c.a[0]
        elif c.op == "eq":
            on, c, one = not on, c.a[0], False
        elif c.op in ("zext", "trunc"):
            one, c = one or c.w == 1, c.a[0]
        elif c.op == "and" and any(k.const is not None for k in c.a):
            k, y = c.a if c.a[0].const is not None else c.a[::-1]
            if y.op == "shl" and y.a[0].const == 1:  # (1 << n) & M
                return k.const, y.a[1], y.w, on
            if k.const != 1:
                return None
            one, c = True, y
        elif c.op == "lshr" and c.a[0].const is not None and one:
            return c.a[0].const, c.a[1], c.w, on
        else:
            return None


def _allowed(conds: list, t: X, name: str, limit: int) -> list[int] | None:
    """Every value of t (all or the low part of the named one) that passes the comparisons with
    constants among these conditions; None when those are more than the limit."""
    w, tests, consts = t.w, [], {0, 1 << (t.w - 1)}
    sym = next(k for k in sx._walk(t) if k.op == "s")
    for c in conds:
        if not isinstance(c, X) or c.syms() != {name}:
            continue
        ks = list(sx._walk(sx.subst(c, {t: S("t", w)})))
        if any(k.op not in ("lnot", "land", "lor", "eq", "ult", "ule", "slt", "sle", "lin", "c", "s", "zext", "sext", "trunc")
               or k.op == "trunc" and k.w < w or k.op == "s" and k.a[0] != "t" or k.op == "lin" and any(m not in (1, sx.mask(k.w)) for _, m in k.a[1])
               for k in ks):
            continue
        tests.append(c)
        consts |= {k.a[0] & sx.mask(w) for k in ks if k.op in ("c", "lin")}
    if not tests or len(consts) > 24:  # that many take long to tell apart, and leave more than a few values
        return None
    # where a comparison of t plus one constant with another can change: between two such points it does not
    ends = sorted({v & sx.mask(w) for a in consts for b in consts for d in (-1, 0, 1) for v in (a - b + d, b - a + d, a + b + d, -a - b + d)}
                  | {0, sx.mask(w)})
    out: list[int] = []
    for k, lo in enumerate(ends):
        hi = ends[k + 1] - 1 if k + 1 < len(ends) else lo
        m = {sym: C(lo, sym.w)}
        for a, z in ((lo, lo), (lo + 1, hi)):
            if a > z:
                continue
            m = {sym: C(a, sym.w)}
            if all(sx.subst(c, m).const == 1 for c in tests):
                if z - a >= limit or len(out) + z - a >= limit:
                    return None
                out += range(a, z + 1)
    return out


@dataclass
class Ways:
    """One of these lists of conditions held: the ways into a block where branches join."""
    ways: list[list[tuple[object, int]]]


def _key(c: tuple[object, int]):
    x = c[0]
    if isinstance(x, In):
        return x.value, tuple(x.cases), x.no
    if isinstance(x, Ways):
        return frozenset(frozenset(_key(k) for k in w) for w in x.ways)
    return x


def _named_in(c) -> set[str]:
    """The names in a branch condition."""
    if isinstance(c, Ways):
        return {n for w in c.ways for k, _ in w for n in _named_in(k)}
    return set((c.value if isinstance(c, In) else c).syms())


def _bounds(q: X) -> list[tuple[X, bool, int, int]]:
    """What a comparison with a constant says of the other side: (value, whether read as signed, least, most)."""
    no = q.op == "lnot"
    q = q.a[0] if no else q
    if q.op == "eq" and not no:
        k, terms = sx._lin_parts(q.a[0])
        t, n = next(iter(terms.items())) if len(terms) == 1 else (None, 0)
        if n not in (1, sx.mask(q.a[0].w)):
            return []
        v = (k if n != 1 else -k) & sx.mask(q.a[0].w)
        return [(t, False, v, v), (t, True, sx.signed(v, t.w), sx.signed(v, t.w))]
    if q.op not in ("ult", "ule", "slt", "sle") or (q.a[0].const is None) == (q.a[1].const is None):
        return []
    a, b = q.a
    signed, w = q.op[0] == "s", a.w
    least, most = (-(1 << w - 1), (1 << w - 1) - 1) if signed else (0, sx.mask(w))
    v = a.const if a.const is not None else b.const
    v, less = sx.signed(v, w) if signed else v, q.op[1:] == "lt"
    if (a.const is None) != no:  # t < v, t <= v
        return [(b if a.const is not None else a, signed, least, v - (less if not no else not less))]
    return [(b if a.const is not None else a, signed, v + (less if not no else not less), most)]


def _opposite(a: tuple[object, int], c: tuple[object, int]) -> bool:
    if isinstance(a[0], In) and isinstance(c[0], In):
        return a[0].value is c[0].value and a[0].cases == c[0].cases and a[0].no != c[0].no and not (a[0].rest or c[0].rest)
    return isinstance(a[0], X) and isinstance(c[0], X) and a[0] is sx.lnot(c[0])


def simplest(ways: list[list[tuple[object, int]]]) -> list[list[tuple[object, int]]]:
    """The same ways without what decides nothing: "A and B, or A and not B" is A."""
    rows = []
    for w in ways:
        row: dict = {}
        for c in w:
            if not (isinstance(c[0], X) and c[0].op == "c" and c[0].a[0]):  # not one that always holds
                row.setdefault(_key(c), c)
        if not any(isinstance(k, X) and k.op == "c" for k in row):  # no way at all: a branch that never goes there
            rows.append(row)
    rows = reduce(rows, _opposite, _join) or [{_key(c): c for c in w} for w in ways]
    return [list(w.values()) for w in rows]


def _join(x: tuple[object, int], y: tuple[object, int]) -> tuple | None:
    """Two entries of one switch, as one."""
    if isinstance(x[0], In) and isinstance(y[0], In) and x[1] == y[1] and x[0].value is y[0].value and not (x[0].no or y[0].no):
        c = In(x[0].value, sorted({*x[0].cases, *y[0].cases}), x[0].rest or y[0].rest), x[1]
        return _key(c), c
    return None


def reduce(rows: list[dict], opposite, join=lambda x, y: None) -> list[dict]:
    """Lists of conditions (each by what it says), of which one holds, without what decides nothing."""
    rows = [dict(r) for r in rows if not any(opposite(x, y) for x in r.values() for y in r.values())]
    k = 0
    while k < len(rows):
        a, again = rows[k], False
        for j, d in enumerate(rows):
            if j == k:
                continue
            only, other = [c for c in a if c not in d], [c for c in d if c not in a]
            if not only:
                del rows[j]
                again = True
                break
            if len(only) != 1:
                continue
            x = a[only[0]]
            foe = next((c for c in other if opposite(x, d[c])), None)
            if foe is not None:  # A, or not A and B: that is A or B
                del d[foe]
                again = True
                break
            both = join(x, d[other[0]]) if len(other) == 1 else None
            if both is not None:
                rows[k] = {(both[0] if q == only[0] else q): (both[1] if q == only[0] else v) for q, v in a.items()}
                del rows[j]
                again = True
                break
        k = 0 if again else k + 1
    return rows


def spread(way: list[tuple[object, int]]) -> list[list[tuple[object, int]]]:
    """A way with ways inside it, as ways without."""
    out: list[list] = [[]]
    for c in way:
        inner = c[0].ways if isinstance(c[0], Ways) else [[c]]
        out = [w + v for w in out for v in inner]
        if len(out) > 12:
            return [way]
    return out


def _bare(x: X) -> tuple[X, list]:
    """(what x is made from by changes of width and constant shifts alone, those changes)."""
    wrap = []
    while x.op in ("trunc", "zext", "sext") or x.op in ("shl", "lshr", "ashr") and x.a[1].op == "c":
        wrap.append((x.op, x.w if len(x.a) == 1 else x.a[1]))
        x = x.a[0]
    return x, wrap


def _rewrap(y: X, wrap: list) -> X:
    """Does to y what _bare took off."""
    for op, w in reversed(wrap):
        y = sx.shift(op, y, w) if isinstance(w, X) else sx.trunc(y, w) if op == "trunc" else sx.ext(op, y, w) if y.w <= w else sx.trunc(y, w)
    return y


def lowest(x: X, w: int, memo: dict[X, X] | None = None) -> X:
    """The low w bits of x, without what never reaches them: a byte moved into the bottom of a register
    leaves the register's old upper part in the expression. memo: parts done already for this w; a hash
    function's value holds the same parts many times over, and going through each again never ends."""
    if x.w <= w or x.op in ("s", "c"):
        return sx.trunc(x, w)
    memo = {} if memo is None else memo
    if x in memo:
        return memo[x]
    a = x.a
    if x.op in ("zext", "sext"):
        out = lowest(a[0], w, memo) if a[0].w >= w else sx.ext(x.op, a[0], w)
    elif x.op == "trunc":
        out = lowest(a[0], w, memo)
    elif x.op in ("and", "or", "xor"):
        out = sx.bitop(x.op, lowest(a[0], w, memo), lowest(a[1], w, memo))
    elif x.op == "lin":
        out = sx.C(a[0], w)
        for t, k in a[1]:
            out = sx.add(out, sx.mul(lowest(t, w, memo), sx.C(k, w)))
    else:
        out = sx.trunc(x, w)
    memo[x] = out
    return out


def demand(flow: Flow, values) -> dict[str, int]:
    """Every name the values are made of, through joins, loops and memory reads -> which of its bits they need."""
    got: dict[str, int] = {}
    todo = [(v, sx.mask(v.w)) for v in values]
    seen: dict[X, int] = {}
    while todo:
        x, m = todo.pop()
        m &= sx.mask(x.w)
        if not m or m & ~seen.get(x, 0) == 0:
            continue
        m = seen[x] = m | seen.get(x, 0)
        op, a = x.op, x.a
        if op == "s":
            n = a[0]
            got[n] = got.get(n, 0) | m
            todo += [(y, m) for _, y in flow.meet.get(n, ())] + [(y, m) for y in flow.prev.get(n, ())]
            if n in flow.ex.loads:
                y = flow.ex.loads[n][0]
                todo.append((y, sx.mask(y.w)))
        elif op == "trunc":
            todo.append((a[0], m))
        elif op == "zext":
            todo.append((a[0], m))
        elif op == "sext":
            top = 1 << (a[0].w - 1)
            todo.append((a[0], m & sx.mask(a[0].w) | (top if m >> a[0].w else 0)))
        elif op in ("and", "or"):
            for k in (0, 1):
                c = a[1 - k]
                todo.append((a[k], (m & c.a[0] if op == "and" else m & ~c.a[0]) if c.op == "c" else m))
        elif op == "xor":
            todo += [(a[0], m), (a[1], m)]
        elif op == "lin":  # a sum's bit depends on that one and those below it
            todo += [(t, sx.mask(m.bit_length())) for t, _ in a[1]]
        else:
            todo += [(k, sx.mask(k.w)) for k in sx._kids(x)]
    return got


class Flow:
    """What holds on entry to each block of one function, on every way there."""

    def __init__(self, b, bd: Body, ex: Exec | None = None):
        self.b, self.bd = b, bd
        self.ex = ex or Exec(b)
        self.into: dict[int, tuple] = {}
        self.outs: dict[int, tuple] = {}
        self.meet: dict[str, list[tuple[int | None, X]]] = {}  # name of a meeting -> (block it comes from, value)
        self.prev: dict[str, set[X]] = {}  # name of an earlier round's value -> what it was
        self.edge: dict[tuple[int, int], tuple[object, int]] = {}  # (from, to) -> (condition, branch address)
        self.idom: dict[int, int] = {}
        self.same: dict[X, X] = {}  # a meeting where every way brings one value -> that value
        self._needed: dict[int, list] = {}
        self._roots: dict[X, set[tuple]] = {}
        self._cycles: dict[str, set[str]] | None = None
        self._between: dict[tuple[int, int, bool], set[int]] = {}
        self._owner = {i.addr: s for s, bl in bd.blocks.items() for i in bl.insns}
        self._solve()

    # ---------------------------------------------------------------- the fixed point
    def _entry(self) -> tuple:
        return {r: S(r + "0") for r in sx.GPR64}, {}, None

    def _through(self, start: int, see=None) -> tuple:
        ex = self.ex
        regs, mem, flags = self.into[start]
        s = ex.entry_state()
        s.regs, s.mem, s.flags = dict(regs), [(a, n, v) for (a, n), v in mem.items()], flags
        lo, hi = self.bd.f.lo, self.bd.f.hi
        looping = start in self.bd.loop
        for ins in self.bd.blocks[start].insns:
            if see is not None:
                see(ins, s)
            if ins.flow in _ENDS:
                self._branch(start, ins, s)
                break
            code = ex.fetch(ins.addr)
            if code is None:
                s.regs, s.mem, s.flags = {r: S(f"?{r}!{ins.addr:#x}") for r in sx.GPR64}, [], None
                continue
            ex.one(s, ins, code, lo, hi, looping, self.prev)
        slots: dict = {}
        for a, n, v in s.mem:  # only the frame's own slots go on to the next block, the latest of any that overlap
            sb = stack_base(a)
            if sb is None or not sb[2]:
                continue
            for k in [k for k in slots if (d := sx.apart(k[0], a)) is not None and -k[1] < d < n]:
                del slots[k]
            if v.w == 8 * n:  # else: a block of memory cleared or copied to, with no value of its own
                slots[(a, n)] = v
        return s.regs, slots, s.flags

    def _branch(self, start: int, ins, s) -> None:
        """The condition on each way out of the block."""
        ex, bl = self.ex, self.bd.blocks[start]
        ex.at, ex._k = ins.addr, 0
        code = ex.fetch(ins.addr)
        if code is None:
            return
        if ins.flow == "cjump" and code.condition_code != ix.ConditionCode.NONE:
            c = ex.cond(s, sx._CC[code.condition_code])
            fall = ins.end
            taken = ins.target
            if taken == fall:
                return
            for t, x in ((taken, c), (fall, sx.lnot(c))):
                if t in bl.succs:
                    self.edge[(start, t)] = (x, ins.addr)
                elif t == taken:
                    self.edge[(start, -t)] = (x, ins.addr)  # it leaves the function
        elif ins.flow == "ijump" and ins.addr in cfg._switches(self.b):
            table, targets = cfg._switches(self.b)[ins.addr]
            got = self._switched(ex.get(s, code, 0, ex.bits), table)
            if got is None:
                return
            v, first = got  # the table's entry k is taken when v == first + k
            outside = {t for p in bl.preds for t in self.bd.blocks[p].succs}
            for t in bl.succs:
                self.edge[(start, t)] = (In(v, [first + k for k, x in enumerate(targets) if x == t], t in outside), ins.addr)

    def _switched(self, target: X, table: int) -> tuple[X, int] | None:
        """The value a jump through a table switches on (the scaled part of the address read), and the value
        that takes the table's first entry. A compiler may index from 1 (`lea r12, [rbx-1]`), and the table found
        may start past the address the read is counted from: entry k is then not the value k (figlet's UTF-8
        writer, clang -O1: values 5 and 6 were written as cases 0 and 1)."""
        loose = None
        for n in sorted(target.syms()):
            if n not in self.ex.loads:
                continue
            a, _, _ = self.ex.loads[n]
            c, terms = sx._lin_parts(a)
            scaled = [(t, k) for t, k in terms.items() if k in (4, 8)]
            if len(scaled) != 1:
                continue
            t, k = scaled[0]
            if len(terms) == 1:  # the address is a constant and the scaled value: the constant says where it counts from
                if (table - c) % k == 0 and 0 <= (table - c) // k < 4096:
                    return t, (table - c) // k
            elif len(terms) == 2 and c == 0:
                loose = t  # a register holds the table's address and nothing is added: counted from the table, as before
        return None if loose is None else (loose, 0)

    def _merge(self, t: int, old: tuple, new: tuple) -> tuple | None:
        regs, mem, flags = old
        nregs, nmem, nflags = new
        ch = False
        out = {}
        for r, v in regs.items():
            name = f"?{r}~{t:#x}"
            if v is nregs[r] or v.op == "s" and v.a[0] == name:
                out[r] = v
            else:
                out[r], ch = S(name), True
        omem = {}
        for k, v in mem.items():
            if k not in nmem:
                ch = True
                continue
            name = f"?{sx.show(k[0]).replace(':', '.')}/{k[1]}~{t:#x}"  # no colon: symex reads that as fs:[...]
            if v is nmem[k] or v.op == "s" and v.a[0] == name:
                omem[k] = v
            else:
                omem[k], ch = S(name, k[1] * 8), True
        if flags is not None and flags != nflags:
            alone = len(self.bd.blocks[t].preds) == 1 and t != self.bd.f.lo and t not in self.bd.orphans
            flags, ch = nflags if alone else None, True  # one way in: not two values, a later round's
        return (out, omem, flags) if ch else None

    def _solve(self) -> None:
        bd = self.bd
        rank = {s: k for k, s in enumerate(bd.order)}
        for _ in range(3):
            taken = dict(self.ex.escaped)
            self.into = {bd.f.lo: self._entry()}
            for s in bd.orphans:
                self.into[s] = ({r: S(f"?{r}!{s:#x}") for r in sx.GPR64}, {}, None)
            self.edge.clear()
            work = [rank[s] for s in self.into if s in rank]
            heapq.heapify(work)
            queued = set(work)
            rounds = 0
            while work:
                k = heapq.heappop(work)
                queued.discard(k)
                s = bd.order[k]
                rounds += 1
                if rounds > 40 * len(bd.order) + 200:
                    raise RuntimeError("no fixed point")
                out = self._through(s)
                for t in bd.blocks[s].succs:
                    if t not in self.into:
                        self.into[t] = out
                    else:
                        m = self._merge(t, self.into[t], out)
                        if m is None:
                            continue
                        self.into[t] = m
                    if rank[t] not in queued:
                        queued.add(rank[t])
                        heapq.heappush(work, rank[t])
            if self.ex.escaped == taken:
                break  # else: an address was taken after slots above it were trusted
        self._dominators()

    def visit(self, see) -> None:
        """Calls see(ins, state) for every instruction, in reverse postorder; keeps each block's result.
        Then settles which meetings are one value; tidy() writes a value that way."""
        syms: dict[str, X] = {}
        for s in self.bd.order:
            if s in self.into:
                self.outs[s] = self._through(s, see)
        for t, (regs, mem, _) in self.into.items():
            bl = self.bd.blocks[t]
            for v, get in [(v, (lambda st, r=r: st[0][r])) for r, v in regs.items()] + \
                          [(v, (lambda st, k=k: st[1].get(k))) for k, v in mem.items()]:
                if v.op == "s" and v.a[0].endswith(f"~{t:#x}") and v.a[0] not in self.meet \
                        and not v.a[0].startswith("?old "):
                    rows = [(p, get(self.outs[p])) for p in bl.preds if p in self.outs]
                    if t == self.bd.f.lo:
                        rows.append((None, get(self._entry()) if v.w == 64 and v.a[0][1:].split("~")[0] in sx.GPR64 else None))
                    self.meet[v.a[0]] = [(p, x if x is not None else S(f"?{t:#x}")) for p, x in rows]
                    syms[v.a[0]] = v
        self._settle(syms)

    # ---------------------------------------------------------------- one name for one value
    def tidy(self, v: X) -> X:
        if not self.same:
            return v
        got = self._tidied.get(v)
        if got is None:
            got = self._tidied[v] = sx.subst(v, self.same) if any(n in self.meet for n in v.syms()) else v
        return got

    def _settle(self, syms: dict[str, X]) -> None:
        """Which meetings are no meeting: every way brings one value, or brings the meeting itself (a
        register a loop leaves alone), a circle of meetings that only name each other counting as one
        (Braun and others, 2013); and which are one another, a register and its copy."""
        self._tidied: dict[X, X] = {}
        rank = {s: k for k, s in enumerate(self.bd.order)}
        block = {n: int(n.rsplit("~", 1)[1], 16) for n in syms}
        names = sorted(syms, key=lambda n: (rank.get(block[n], 0), n))
        for _ in range(6):
            before = len(self.same)
            todo = [[n for n in names if syms[n] not in self.same]]
            while todo:
                group = todo.pop()
                here = set(group)
                for comp in components(group, lambda n: [y.a[0] for _, y in self.meet[n] if y.op == "s" and y.a[0] in here]):
                    mine = {syms[n] for n in comp}
                    outer, inner = set(), []
                    for n in comp:
                        ys = {self.tidy(y) for _, y in self.meet[n]} - mine
                        outer |= ys
                        if not ys:
                            inner.append(n)
                    if len(outer) == 1:
                        v = outer.pop()
                        for n in comp:
                            self.same[syms[n]] = v
                        self._tidied = {}
                    elif inner:
                        todo.append(inner)
            for n, rows in self.meet.items():
                self.meet[n] = [(p, self.tidy(y)) for p, y in rows]
            self.same = {k: self.tidy(v) for k, v in self.same.items()}
            self._tidied = {}
            if len(self.same) == before:
                break
        left = [n for n in names if syms[n] not in self.same]
        cls = {n: (block[n], syms[n].w) for n in left}
        for _ in range(12):
            first: dict[object, str] = {}
            for n in left:
                first.setdefault(cls[n], n)
            m = {syms[n]: syms[first[cls[n]]] for n in left if first[cls[n]] != n}
            memo: dict = {}
            new = {n: (cls[n], tuple(sx.subst(y, m, memo) if any(q in cls for q in y.syms()) else y
                                     for _, y in self.meet[n])) for n in left}
            ids: dict = {}
            new = {n: ids.setdefault(k, len(ids)) for n, k in new.items()}
            if len(ids) == len(first):
                self.same = {k: sx.subst(v, m) for k, v in self.same.items()} | m
                break
            cls = new
        self._tidied = {}
        for n, rows in self.meet.items():
            self.meet[n] = [(p, self.tidy(y)) for p, y in rows]
        self.ex.loads = {n: (self.tidy(a), k, at) for n, (a, k, at) in self.ex.loads.items()}
        for c in self.ex.sites.values():
            c.args, c.stack = [self.tidy(v) for v in c.args], [self.tidy(v) for v in c.stack]
            c.through = self.tidy(c.through) if c.through is not None else None
        self.edge = {k: (In(self.tidy(c.value), c.cases, c.rest, c.no) if isinstance(c, In) else self.tidy(c), at)
                     for k, (c, at) in self.edge.items()}
        self._needed.clear()
        self._roots.clear()
        self._masks()

    def member(self, c, before: list) -> In | None:
        """A test of one bit of a constant as what it stands for, that a value is one of a few: before are
        the conditions passed on the way there, which bound the value."""
        got = _mask_bit(c) if isinstance(c, X) else None
        if got is None or len(got[1].syms()) != 1:
            return None
        m, n, w, on = got
        while n.op in ("zext", "trunc") or n.op == "and" and n.a[0].const is not None and n.a[0].const & (w - 1) == w - 1:
            n = n.a[-1]
        off, terms = sx._lin_parts(n)
        name = next(iter(n.syms()))
        if len(terms) != 1 or next(iter(terms.values())) != 1:
            return None
        y = next(iter(terms))
        while y.op in ("zext", "sext", "trunc"):
            y = y.a[0]
        if y.op != "s":
            return None
        before = [q for q, _ in before]
        y = min((k for q in before if isinstance(q, X) for k in sx._walk(q) if k.op == "trunc" and k.a[0] is y),
                key=lambda k: -k.w, default=y)
        fit = _allowed(before, y, name, w)
        if not fit:
            return None
        few = [v for v in fit if m >> ((v + off) & (w - 1)) & 1]
        rest = [v for v in fit if v not in few]
        return In(y, few, False, not on) if len(few) <= len(rest) else In(y, rest, False, on)

    def _masks(self) -> None:
        for (p, t), (c, at) in list(self.edge.items()):
            got = self.member(c, self.needed(p)) if isinstance(c, X) and _mask_bit(c) else None
            if got is not None:
                self.edge[(p, t)] = (got, at)
        self._needed.clear()

    # ---------------------------------------------------------------- which branch leads where
    def _dominators(self) -> None:
        bd = self.bd
        order = [s for s in bd.order if s in self.into]
        top = -1  # stands above every way in: the entry, and blocks reached some way not seen here
        rank = {top: -1} | {s: k for k, s in enumerate(order)}
        roots = {bd.f.lo, *bd.orphans}
        idom = {top: top} | dict.fromkeys(roots, top)
        ch = True
        while ch:
            ch = False
            for s in order:
                ps = [p for p in bd.blocks[s].preds if p in idom]
                if s in roots or not ps:
                    continue
                new = ps[0]
                for c in ps[1:]:
                    while new != c:
                        while rank[new] > rank[c]:
                            new = idom[new]
                        while rank[c] > rank[new]:
                            c = idom[c]
                if idom.get(s) != new:
                    idom[s] = new
                    ch = True
        del idom[top]
        self.idom = {s: s if d == top else d for s, d in idom.items()}

    def dominates(self, a: int, s: int) -> bool:
        while True:
            if a == s:
                return True
            up = self.idom.get(s)
            if up is None or up == s:
                return False
            s = up

    def needed(self, s: int) -> list[tuple[object, int]]:
        """Branch conditions every way into s has passed, first to last, each with the branch's address
        (for the ways that join at a block, Ways and the block's address)."""
        chain = []
        while s not in self._needed:
            chain.append(s)
            up = self.idom.get(s)
            if up is None or up == s:
                self._needed[s] = []
                chain.pop()
                break
            s = up
        for s in reversed(chain):
            base = self._needed[self.idom[s]]
            self._needed[s] = base  # a way round a loop back to s adds nothing new
            ways = [self.way(p, s) for p in self.bd.blocks[s].preds if not self.dominates(s, p) and p in self.idom]
            if len(ways) > 1:
                last = [w[-1:] for w in ways]
                ways = [w for way in ways for w in spread(way)]
                ways = simplest(ways) if len(ways) <= 12 and all(len(w) <= 8 for w in ways) else []
                if (not ways or len(ways) > 4) and len(last) <= 4 and all(w and not isinstance(w[0][0], Ways) for w in last):
                    ways = simplest(last)  # too many to say: what was decided last on each
            if len(ways) == 1:
                self._needed[s] = base + ways[0]
            elif ways and len(ways) <= 4 and all(ways):
                self._needed[s] = base + [(Ways(ways), s)]
        return self._needed[s]

    def way(self, p: int, s: int) -> list[tuple[object, int]]:
        """The conditions passed on the way into s from p, after the last block every way to s goes through."""
        base = self.needed(self.idom[s]) if self.idom.get(s, s) != s else []
        w = self.needed(p)
        return (w[len(base):] if w[:len(base)] == base else w) + ([self.edge[(p, s)]] if (p, s) in self.edge else [])

    def along(self, path: list[tuple[int, int]] | None, here: tuple[int, int]) -> list[tuple[object, int]]:
        """The conditions passed on the way here (block, instruction) when a value took this path (see expand); with
        no path, only those every way here passes. Not one about a value that is another by now: what a loop
        tested on its last round but one."""
        blk = here[0]
        if path is None:
            return [c for c in self.needed(blk) if not isinstance(c[0], Ways)]
        out: list = []
        for a, b in reversed(path):
            out += [c for c in self.needed(a) + ([self.edge[(a, b)]] if (a, b) in self.edge else [])
                    if not self._stale(_named_in(c[0]), b, here)]
        joins = {b for _, b in path}
        return out + [c for c in self.needed(blk) if c not in out and not (isinstance(c[0], Ways) and c[1] in joins) and not (
            isinstance(c[0], In) and any(isinstance(q, In) and q.value is c[0].value and at == c[1] for q, at in out))]  # all the ways' cases

    def runs(self, path: list[tuple[int, int]] | None, conds: list[tuple[object, int]], here: tuple[int, int]) -> bool:
        """Can these conditions all hold on the way here that this path is (see expand)? Not when what the joins of the
        path bring settles one of them the other way (i is 1 when a loop is first come to, and i < n held), or when two
        of them set an argument apart: n < 2 and n > 6."""
        now: dict[X, X] = {}
        for a, b in path or ():
            for n, rows in self.meet.items():
                if n.endswith(f"~{b:#x}") and not (b != path[0][1] and self._stale({n}, path[0][1], here)):
                    got = [y for p, y in rows if p == a]
                    if len(got) == 1 and got[0].const is not None:
                        now[S(n, got[0].w)] = got[0]
        span: dict[tuple[X, bool], tuple[int, int]] = {}
        for c, _ in conds:
            if isinstance(c, Ways):
                continue
            q = sx.subst(c.value if isinstance(c, In) else c, now) if now else c.value if isinstance(c, In) else c
            if q.const is not None and not (c.holds(q.const) if isinstance(c, In) else q.const):
                return False
            for t, signed, lo, hi in () if isinstance(c, In) else _bounds(q):
                if all(n.endswith("0") and n[:-1] in sx.GPR64 for n in t.syms()):  # nothing changes what an argument was
                    a, b = span.get((t, signed), (lo, hi))
                    span[(t, signed)] = lo, hi = max(a, lo), min(b, hi)
                    if lo > hi:
                        return False
        return True

    # ---------------------------------------------------------------- where a value comes from
    def expand(self, v: X, here: tuple[int, int], limit: int = 24) -> list[tuple[X, list[tuple[int, int]] | None]] | None:
        """The values v may be at here (block, instruction) where ways met, each with the joins (from, to) it came
        through, once for each such path. No path either for a value a loop carries: it may be from an earlier time
        round, when other conditions held. A meeting itself, where a way brings something made of a value that is
        another by now: i after i += 1 is not i + 1. When there are too many paths, each value once and no path;
        None when that is too many too."""
        got = self._expand(v, limit, True, here)
        if got is None:
            got = self._expand(v, limit, False, here)
            got = got and [(x, None) for x in {x: 1 for x, _ in got}]
        return got

    def sources(self, v: X, limit: int = 24) -> list[X] | None:
        """What v may have been made from, in terms of its names: for where a value comes from, not for what it is
        now. None when that is too many."""
        got = self._expand(v, limit, False)
        return got if got is None else list(dict.fromkeys(x for x, _ in got))

    def _after(self, t: int, blk: int, again: bool) -> set[int]:
        """The blocks that can run after block t and before a later blk, with no t in between unless again; blk
        itself only when it can run twice."""
        got = self._between.get((t, blk, again))
        if got is None:
            def reach(start: int, way: str) -> set[int]:
                seen: set[int] = set()
                todo = [start]
                while todo:
                    for s in getattr(self.bd.blocks[todo.pop()], way):
                        if (s != t or again) and s not in seen:
                            seen.add(s)
                            todo.append(s)
                return seen
            got = self._between[(t, blk, again)] = reach(t, "succs") & reach(blk, "preds") if again or blk != t else set()
        return got

    def _stale(self, names, t: int, here: tuple[int, int], again: bool = False) -> bool:
        """Can one of these names have got another value since block t was last entered, or with again, since some
        time it was?"""
        blk, at = here
        for n in names:
            m = _WHERE.search(n)  # where it gets its value: an instruction, or for a meeting a block's start
            if m is None:
                continue
            z = int(m[1], 16)
            zb = self._owner.get(z)
            if zb is None or zb == blk and (z < at or n in self.meet) or zb == t != blk or zb in self._after(t, blk, again):
                return True
        return False

    def _moved(self, n: str, rows: list[tuple[int | None, X]], here: tuple[int, int]) -> bool:
        """Is a value that some way brings to the meeting n no longer what its names say here?"""
        mates = self._carried().get(n)
        if mates is None:
            t = int(n.rsplit("~", 1)[1], 16)
            return any(self._stale(y.syms(), t, here) for _, y in rows)
        for m in mates:  # a loop may bring the value back unchanged: it can be from any time round
            t = int(m.rsplit("~", 1)[1], 16)
            for _, y in self.meet[m]:
                base, wrap = _bare(y)
                if base.op == "s" and base.a[0] in mates:
                    if any(op not in ("trunc", "zext", "sext") or op == "trunc" and w < 32 for op, w in wrap):
                        return True
                elif self._stale(y.syms(), t, here, True):
                    return True
        return False

    def _carried(self) -> dict[str, set[str]]:
        """Meetings that a loop brings back to themselves -> those it does so through."""
        if self._cycles is None:
            def after(n: str) -> list[str]:
                return [b.a[0] for _, y in self.meet[n] if (b := _bare(y)[0]).op == "s" and b.a[0] in self.meet]
            self._cycles = {n: set(c) for c in components(list(self.meet), after) for n in c if len(c) > 1 or n in after(n)}
        return self._cycles

    def _expand(self, v: X, limit: int, every: bool, here: tuple[int, int] | None = None) -> list[tuple[X, list[tuple[int, int]] | None]] | None:
        out: dict = {}
        seen: set[str] = set()
        steps = 0

        def go(x: X, path: list | None) -> bool:
            nonlocal steps
            steps += 1
            if steps > 40 * limit + 400:
                return False
            base, wrap = _bare(x)
            if base.op == "s" and base.a[0] in self.meet:
                n = base.a[0]
                if n in seen:
                    return True
                rows = [(p, _rewrap(y, wrap)) for p, y in self.meet[n]]
                if here is None or not self._moved(n, rows, here):
                    seen.add(n)
                    t = int(n.rsplit("~", 1)[1], 16)
                    loop = path is None or n in self._carried()
                    for p, y in rows:
                        if not go(y, None if loop else path + ([(p, t)] if p is not None else [])):
                            return False
                    if every:
                        seen.remove(n)
                    return True
            out.setdefault((x, None if path is None else tuple(path)), None)
            return len(out) <= limit

        return [(x, path if path is None else list(path)) for x, path in out] if go(v, []) else None

    def rounds(self, n: str) -> tuple[int, list[X], list[tuple[int, X]]] | None:
        """For a meeting at the head of a loop: (the head, what it is on the ways in, what each way round brings and
        from which block)."""
        t = int(n.rsplit("~", 1)[1], 16)
        first, later = [], []
        for p, y in self.meet.get(n, ()):
            if p is not None and self.dominates(t, p):
                later.append((p, y))
            else:
                first.append(y)
        return (t, first, later) if later else None

    def round(self, t: int) -> set[int]:
        """The blocks from which the loop head t is come to again: every one that one time round may pass."""
        out, todo = {t}, [p for p in self.bd.blocks[t].preds if self.dominates(t, p)]
        while todo:
            b = todo.pop()
            if b not in out:
                out.add(b)
                todo += [p for p in self.bd.blocks[b].preds if self.dominates(t, p)]
        return out

    def straight(self, t: int, s: int) -> list[int] | None:
        """The blocks from the loop head t to s when there is one way only within one time round. Then the conditions
        passed on it are all there are, and a time round that did not come to s failed one of them."""
        out = [s]
        while s != t:
            preds = self.bd.blocks[s].preds
            if len(preds) != 1 or len(out) > 64 or not self.dominates(t, s):
                return None
            s = preds[0]
            out.append(s)
        return out[::-1]

    def roots(self, v: X) -> set[tuple]:
        got = self._roots.get(v)
        if got is None:
            got = self._roots[v] = self._base(v, set())
        return got

    def _base(self, v: X, seen: set[str]) -> set[tuple]:
        """What an address was built from: ("arg", register), ("stack",), ("call", site), ("load", name),
        ("const", address) or ("unknown",). Offsets, indexes and steps in a loop are looked through.
        seen: meetings already looked into, which add nothing the second time."""
        w = self.b.bitness
        c, terms = sx._lin_parts(v)
        ptr = [t for t, k in terms.items() if k == 1 and t.op not in ("zext", "sext", "mul", "shl", "lshr", "ashr")]
        if self.b.bitness == 64:
            ptr = [t for t in ptr if not (t.op == "trunc" or t.w < 64)]
        if not ptr or len(ptr) > 1 and self._known(c):
            return {("const", c)} if self._known(c) else {("unknown",)}
        out: set[tuple] = set()
        rows = []
        for t in ptr:
            r = self._root(t, seen, w)
            if r is not None:
                rows.append(r)
        if not rows:
            return set()
        if len(rows) > 1:  # base plus index: the part known to be an address
            sure = [r for r in rows if r and all(x[0] in ("stack", "call", "const") for x in r)]
            if len(sure) == 1:
                return sure[0]
        for r in rows:
            out |= r
        return out if len(rows) == 1 else out | {("either",)}

    def _known(self, c: int) -> bool:
        return c >= 0x1000 and self.b.section_for(c) is not None

    def _root(self, t: X, seen: set[str], w: int) -> set[tuple] | None:
        if t.syms() == {"rsp0"}:
            return {("stack",)}
        if t.op == "c":
            return {("const", t.a[0])}
        if t.op == "ite":
            return self._base(t.a[1], seen) | self._base(t.a[2], seen)
        if t.op == "and" and any(k.op == "c" for k in t.a):
            return self._base(next(k for k in t.a if k.op != "c"), seen) if any(k.op != "c" for k in t.a) else {("unknown",)}
        if t.op == "trunc" and t.w == w:
            t = t.a[0]
        if t.op != "s":
            return {("unknown",)}
        n = t.a[0]
        if n in seen:
            return None  # a step round the loop: the other ways say where it began
        if n in self.meet:
            seen.add(n)
            out: set[tuple] = set()
            for _, y in self.meet[n]:
                out |= self._base(y, seen)
            return out
        if n in self.prev:
            seen.add(n)
            out = set()
            for y in self.prev[n]:
                out |= self._base(y, seen)
            return out
        if n in self.ex.loads:
            return {("load", n)}
        if n.startswith("ret@"):
            return {("call", int(n[4:], 16))}
        if n.endswith("0") and n[:-1] in sx.GPR64:
            return {("arg", n[:-1])}
        return {("unknown",)}
