"""Which function a call through a register or a memory slot reaches, when code can prove it.

Windows code calls its imports through a slot (`call [CreateFileA]`), often loaded once into a register
(`mov rbx, [CreateFileA]` ... `call rbx`), and looks others up by name while it runs
(`p = GetProcAddress(dll, "NtDelayExecution")` ... `p(0, &t)`), sometimes both in one program with no
pattern (smelly_vx on LLM-written malware, 2026-12-25). maid printed the first form's name in the
disassembly only and called the rest "through a pointer" everywhere, so the writer guessed and the
computed checks, which look a call up by its name, had nothing to check.

`callees(b, f)` steps the function's blocks once from what all their predecessors agree on, until nothing
changes, so a name holds on every path to the call. What it follows: a load from an import slot, copies
between registers and through the function's own stack frame, a call to GetProcAddress or dlsym (or to a
function here that only passes its argument on to one) with a constant name, and a pointer variable in the
data sections whose every write in the program stores a pointer looked up under that one name.
Anything else leaves the call unnamed.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass

import iced_x86 as ix

from .names import safe_name

# a run-time lookup: which argument (0-based) is the name; the result is the pointer
LOOKUPS = {"GetProcAddress": 1, "dlsym": 1, "dlvsym": 1}
_IDENT = re.compile(r"[A-Za-z_]\w{2,127}\Z")
_KEEP_SYSV = {"rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"}
_KEEP_WIN = _KEEP_SYSV | {"rdi", "rsi"}
_SYSV = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_WIN = ("rcx", "rdx", "r8", "r9")
_REG = {getattr(ix.Register, n): n.lower() for n in dir(ix.Register) if n.isupper()}
_WRITES = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
_IMM32 = {ix.OpKind.IMMEDIATE32, ix.OpKind.IMMEDIATE32TO64}
MAX_INSNS = 20_000  # of one function
REGION = 1 << 20  # stack offsets counted from a base not known relative to the function's own frame
BEFORE = 0x40  # a write or an address this close below a variable may belong to a structure that holds it
NEAR = 0x80  # a frame slot this close above one whose address was taken may be part of the same structure


@dataclass(frozen=True)
class Callee:
    name: str  # CreateFileA, NtDelayExecution
    how: str  # "slot": the import's own slot; "register": an import's slot, loaded earlier; "looked up": by name
    at: int = 0  # for "looked up": the call that looked it up

    def label(self, b) -> str:
        """As call lines print it: an import with its slot's suffix, a looked-up function by its bare name."""
        return self.name if self.how == "looked up" else self.name + b.slot_suffix

    def note(self) -> str:
        """What a disassembly line says of a pointer looked up at run time. The name is an identifier the
        program passes to the lookup, so it can hold no delimiter (_IDENT)."""
        return f"{{calls {self.name}: the pointer looked up by that name at {self.at:#x}}}"


# values: ("import", name) | ("ptr", name, lookup site) | ("addr", n) | ("arg", k) | ("frame", offset)
def _full(reg: int) -> str:
    return _REG.get(ix.RegisterInfo(reg).full_register, "?")


class _Flow:
    def __init__(self, b, slots: dict, wrappers: dict):
        self.b, self.slots, self.wrappers = b, slots, wrappers
        self.win = b.format.startswith("PE") or b.format == "COFF"
        self.w = b.bitness // 8
        self.keep = _KEEP_WIN if self.win or b.bitness == 32 else _KEEP_SYSV
        self.info = ix.InstructionInfoFactory()
        self.found: dict[int, Callee] = {}
        self.stores: list[tuple[int, tuple | None]] = []  # (data address, value) of each store to a fixed address
        self.rets: list[tuple | None] = []

    def _mem(self, s: dict, i) -> tuple | None:
        """The operand's address: ("addr", n), ("frame", off), or None when it is not known."""
        if i.memory_segment in (ix.Register.FS, ix.Register.GS):
            return None
        if i.is_ip_rel_memory_operand:
            return ("addr", i.ip_rel_memory_address)
        if i.memory_index != ix.Register.NONE:
            return None
        disp = i.memory_displacement
        if i.memory_base == ix.Register.NONE:
            return ("addr", disp)
        base = s.get(_full(i.memory_base))
        if base is None or base[0] not in ("addr", "frame"):
            return None
        n = base[1] + disp
        bits = 64 if self.w == 8 else 32
        n &= (1 << bits) - 1
        return (base[0], n - (1 << bits) if base[0] == "frame" and n >> (bits - 1) else n)

    def _load(self, s: dict, a: tuple | None) -> tuple | None:
        if a is None:
            return None
        if a[0] == "frame":
            return s.get(a)
        name = self.b.got_names.get(a[1])
        return ("import", name) if name else self.slots.get(a[1])

    def _value(self, s: dict, i, k: int) -> tuple | None:
        kind = i.op_kind(k)
        if kind == ix.OpKind.REGISTER:
            r = i.op_register(k)
            return s.get(_full(r)) if ix.RegisterInfo(r).size == self.w else None
        if kind == ix.OpKind.MEMORY:
            return self._load(s, self._mem(s, i)) if ix.MemorySizeInfo(i.memory_size).size == self.w else None
        try:
            return ("addr", i.immediate(k) & ((1 << (8 * self.w)) - 1))
        except ValueError:
            return None

    def _arg(self, s: dict, k: int) -> tuple | None:
        if self.w == 8:
            regs = _WIN if self.win else _SYSV
            return s.get(regs[k]) if k < len(regs) else None
        sp = s.get("rsp") or s.get("esp")
        return s.get(("frame", sp[1] + 4 * k)) if sp and sp[0] == "frame" else None

    def _call(self, s: dict, i, target: tuple | None) -> None:
        at, result = i.ip, None
        name = target[1] if target and target[0] in ("import", "ptr") else None
        if name and target:
            direct = i.op_kind(0) == ix.OpKind.MEMORY and target[0] == "import"
            self.found[at] = Callee(name, "slot" if direct else "register") if target[0] == "import" else \
                Callee(name, "looked up", target[2])
        which = LOOKUPS.get(name or "")
        if which is None and target and target[0] == "addr":
            plt = self.b.plt_names().get(target[1])
            which = LOOKUPS.get((plt or "").split("@")[0]) if plt else self.wrappers.get(target[1])
        if which is not None:
            what = self._arg(s, which)
            if what and what[0] == "addr":
                sec = self.b.section_for(what[1])  # a name the program can write over may be another by now
                text = self.b.string_at(what[1]) if sec and "W" not in (sec.flags or "").upper() else None
                if text and _IDENT.match(text):
                    result = ("ptr", safe_name(text), at)
            elif what and what[0] == "arg":
                result = ("lookup", what[1])
        for r in [r for r in s if isinstance(r, str) and r not in self.keep]:
            del s[r]
        if self.w == 4 and self.win:  # a stdcall callee pops its arguments, and how many is not known
            s["rsp"] = ("frame", -REGION * (at - self.base + 1))
        self._through_pointer(s)
        if result:
            s["rax"] = result

    def _through_pointer(self, s: dict) -> None:
        """Forget the frame slots that code can write through a pointer: their address was taken, or they may be
        a field of something whose address was."""
        for k in [k for k in s if isinstance(k, tuple) and (self.loose or any(
                t <= k[1] < t + NEAR for t in self.taken))]:
            del s[k]

    def step(self, s: dict, i) -> None:
        mn, fc = i.mnemonic, i.flow_control
        M = ix.Mnemonic
        if fc in (ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL):
            k = i.op_kind(0)
            near = k in (ix.OpKind.NEAR_BRANCH64, ix.OpKind.NEAR_BRANCH32, ix.OpKind.NEAR_BRANCH16)
            self._call(s, i, ("addr", i.near_branch_target) if near else self._value(s, i, 0))
            return
        if fc == ix.FlowControl.INDIRECT_BRANCH:
            t = self._value(s, i, 0)
            if i.op_kind(0) == ix.OpKind.REGISTER and i.ip not in self.tables and not (
                    t and (t[0] in ("import", "ptr") or t[0] == "addr" and not self.lo <= t[1] < self.hi)):
                self.lost = True
            if t and t[0] in ("import", "ptr"):  # a tail call
                name = t[1]
                self.found[i.ip] = Callee(name, "looked up", t[2]) if t[0] == "ptr" else \
                    Callee(name, "slot" if i.op_kind(0) == ix.OpKind.MEMORY else "register")
            k = LOOKUPS.get(t[1]) if t and t[0] == "import" else None
            what = self._arg(s, k) if k is not None and self.w == 8 else None
            self.rets.append(("lookup", what[1]) if what and what[0] == "arg" else None)
            return
        if fc in (ix.FlowControl.UNCONDITIONAL_BRANCH, ix.FlowControl.CONDITIONAL_BRANCH):
            if not self.lo <= i.near_branch_target < self.hi:
                self.rets.append(None)  # another function returns in this one's place
        elif i.next_ip == self.hi and fc == ix.FlowControl.NEXT:
            self.rets.append(None)  # runs on into the next function
        if fc == ix.FlowControl.RETURN:
            self.rets.append(s.get("rax"))
            return
        if mn == M.LEA:
            v = self._mem(s, i)
            s.pop(_full(i.op_register(0)), None)
            if v and ix.RegisterInfo(i.op_register(0)).size == self.w:
                s[_full(i.op_register(0))] = v
                if v[0] == "frame":
                    self.taken.add(v[1])
            elif v is None and (base := s.get(_full(i.memory_base))) and base[0] == "frame":  # an element of an array
                self.taken.add(base[1] + i.memory_displacement - ((1 << 64) if i.memory_displacement >> 63 else 0))
            return
        if mn in (M.MOV, M.PUSH, M.POP):
            if mn == M.POP:
                sp = s.get("rsp")
                v = s.get(sp) if sp and sp[0] == "frame" else None
            else:
                v = self._value(s, i, 1 if mn == M.MOV else 0)
                if v and v[0] == "frame" and not (mn == M.MOV and i.op_kind(0) == ix.OpKind.REGISTER
                                                  and _full(i.op_register(0)) in ("rsp", "rbp")):
                    self.taken.add(v[1])  # `mov rdi, rsp` hands the address on as lea does
            if mn == M.PUSH:
                sp = s.get("rsp")
                if sp and sp[0] == "frame":
                    s["rsp"] = ("frame", sp[1] - self.w)
                    self._store(s, ("frame", sp[1] - self.w), self.w, v, push=True)
                return
            if mn == M.POP and s.get("rsp"):
                s["rsp"] = ("frame", s["rsp"][1] + self.w)
            if i.op_kind(0) == ix.OpKind.REGISTER:
                s.pop(_full(i.op_register(0)), None)
                size = ix.RegisterInfo(i.op_register(0)).size
                if size == 4 and self.w == 8 and mn == M.MOV and i.op_kind(1) in _IMM32:
                    v, size = ("addr", i.immediate(1) & 0xFFFFFFFF), 8  # a 32-bit write clears the upper half
                if v is not None and size == self.w:
                    s[_full(i.op_register(0))] = v
            else:
                self._write(s, i, v)
            return
        if mn in (M.ADD, M.SUB) and i.op_kind(0) == ix.OpKind.REGISTER and i.op_register(0) in (ix.Register.RSP, ix.Register.ESP):
            n = self._value(s, i, 1) if i.op_kind(1) != ix.OpKind.REGISTER else None
            sp = s.pop("rsp", None)
            if n and sp and n[0] == "addr":
                bits = 8 * self.w
                d = n[1] - (1 << bits) if n[1] >> (bits - 1) else n[1]
                s["rsp"] = ("frame", sp[1] + (d if mn == M.ADD else -d))
            return
        if mn == M.XOR and i.op_kind(0) == i.op_kind(1) == ix.OpKind.REGISTER and i.op_register(0) == i.op_register(1):
            s.pop(_full(i.op_register(0)), None)
            if ix.RegisterInfo(i.op_register(0)).size >= 4:
                s[_full(i.op_register(0))] = ("addr", 0)
            return
        if mn == M.AND and i.op_kind(0) == ix.OpKind.REGISTER and i.op_register(0) in (ix.Register.RSP, ix.Register.ESP):
            s["rsp"] = ("frame", -REGION * (i.ip - self.base + 1))
            return
        if mn == M.LEAVE:
            bp = s.get("rbp")
            s.pop("rbp", None)
            s.pop("rsp", None)
            if bp and bp[0] == "frame":
                s["rsp"] = ("frame", bp[1] + self.w)
            return
        info = self.info.info(i)
        dest = i.op_kind(0) == ix.OpKind.REGISTER if i.op_count else False
        if dest and mn not in (M.CMP, M.TEST) and any(
                i.op_kind(k) == ix.OpKind.REGISTER and (s.get(_full(i.op_register(k))) or ("",))[0] == "frame"
                for k in range(i.op_count)):
            self.loose = True  # arithmetic on a stack address: it may now point at any slot
        for u in info.used_registers():
            if u.access in _WRITES:
                s.pop(_full(u.register), None)
        for m in info.used_memory():
            if m.access in _WRITES:
                self._write(s, i, None)

    def _write(self, s: dict, i, v: tuple | None) -> None:
        """The instruction's store to memory, wherever it goes."""
        explicit = i.memory_base != ix.Register.NONE or i.is_ip_rel_memory_operand or i.memory_displacement
        a = self._mem(s, i) if explicit else None
        if a is not None:
            self._store(s, a, ix.MemorySizeInfo(i.memory_size).size, v)
            return
        if explicit and (s.get(_full(i.memory_base)) or ("",))[0] == "frame" or \
                _full(i.memory_base) in ("rsp", "rbp"):  # an element of an array here: which one is not known
            for k in [k for k in s if isinstance(k, tuple)]:
                del s[k]
        self._through_pointer(s)

    def _store(self, s: dict, a: tuple | None, size: int, v: tuple | None, push: bool = False) -> None:
        if a is None:
            return
        if a[0] == "addr":
            self.stores.append((a[1], v))
            return
        region = round(a[1] / REGION)
        for k in [k for k in s if isinstance(k, tuple) and (a[1] - self.w < k[1] < a[1] + max(size, 1) or
                                                            not push and round(k[1] / REGION) != region)]:
            del s[k]  # overwritten, or perhaps the same place counted from another base
        if v is not None and size == self.w:
            s[a] = v

    def run(self, blocks: list) -> None:
        """Fill found, stores and rets for the function whose blocks (cfg.build) are given."""
        b = self.b
        self.base = blocks[0].start if blocks else 0
        self.lo = min((bl.start for bl in blocks), default=0)
        self.hi = max((bl.insns[-1].end for bl in blocks if bl.insns), default=0)
        self.tables = b.jump_table_details()
        self.lost = False  # a jump to an address not known, which may be a block here: an arrival nothing shows
        self.taken: set[int] = set()
        self.loose = False
        code: dict[int, list] = {}
        for bl in blocks:
            if bl.pad or not bl.insns:
                continue
            lo, hi = bl.insns[0].addr, bl.insns[-1].end
            code[bl.start] = [i for i in ix.Decoder(b.bitness, b.read(lo, hi - lo), ip=lo)]
        if not code:
            return
        regs = (_WIN if self.win else _SYSV) if self.w == 8 else ()
        first = blocks[0].start
        entry: dict = {r: ("arg", k) for k, r in enumerate(regs)}
        entry["rsp"] = ("frame", 0)
        if self.w == 4:
            entry.update({("frame", 4 * k + 4): ("arg", k) for k in range(6)})
        into = {bl.start: {} for bl in blocks if bl.start in code and not bl.preds}
        into[first] = entry
        index = {bl.start: bl for bl in blocks}
        work, rounds = list(into), 0
        while work and rounds < 40 * len(code) + 40:
            rounds += 1
            at = work.pop()
            s = dict(into[at])
            for i in code[at]:
                self.step(s, i)
            for t in index[at].succs:
                if t not in code:
                    continue
                old = into.get(t)
                new = dict(s) if old is None else {k: v for k, v in old.items() if s.get(k) == v}
                if old is None or len(new) != len(old):
                    into[t] = new
                    if t not in work:
                        work.append(t)
        if work:
            self.found, self.stores, self.rets = {}, [], []
            return
        # settled: read off the results, now that every address the function takes is known
        self.found, self.stores, self.rets, self.lost = {}, [], [], False
        for at, s0 in into.items():
            s = {k: v for k, v in s0.items() if not (isinstance(k, tuple) and (
                self.loose or any(t <= k[1] < t + NEAR for t in self.taken)))}
            for i in code[at]:
                self.step(s, i)
        if self.lost:
            self.found, self.stores, self.rets = {}, [], []


def _blocks(b, f) -> list:
    from . import cfg
    insns = b.decode(f.lo, f.hi)
    if not insns or len(insns) > MAX_INSNS:
        return []
    tables = b.jump_table_details()
    if any(i.flow == "ijump" and i.addr not in tables and not any(r in b.got_names for r in i.refs)
           and not re.match(r"jmp r?[a-z0-9]+$", i.text) for i in insns):
        return []  # a computed jump that may land anywhere in the function
    if _entered(b).get(f.lo):
        return []
    return cfg.build(b, f.lo, f.hi, None, None)


def _entered(b) -> dict[int, bool]:
    """Functions that code elsewhere jumps into the middle of: their blocks have arrivals not seen in them."""
    if "_entered_mid" not in b.__dict__:
        from .inventory import function_at
        out: dict[int, bool] = {}
        for insns in b.sweep().values():
            for i in insns:
                if i.flow in ("jump", "cjump") and i.target is not None:
                    f = function_at(b, i.target)
                    if f is not None and f.lo != i.target and not f.lo <= i.addr < f.hi:
                        out[f.lo] = True
        b.__dict__["_entered_mid"] = out
    return b.__dict__["_entered_mid"]


def _program(b) -> tuple[dict, dict]:
    """(pointer variables, wrappers): data slot -> ("ptr", name, lookup site); function -> which argument it looks up."""
    if "_callee_program" in b.__dict__:
        return b.__dict__["_callee_program"]
    b.__dict__["_callee_program"] = ({}, {})
    names = {a for a, n in {**b.plt_names(), **b.got_names}.items() if n.split("@")[0] in LOOKUPS}
    if not names:
        return b.__dict__["_callee_program"]
    from .inventory import function_at
    xr = b.xref_index()

    def users(addrs) -> dict:
        fs = {}
        for a in addrs:
            for i in xr.get(a, []):
                f = function_at(b, i.addr)
                if f is not None and f.kind == "func" and f.lo not in names:
                    fs[f.lo] = f
        return fs

    wrappers: dict[int, int] = {}
    looked = users(names)
    for f in looked.values():
        fl = _Flow(b, {}, {})
        fl.run(_blocks(b, f))
        kinds = {r for r in fl.rets if r != ("addr", 0)}
        if len(kinds) == 1 and (r := kinds.pop()) and r[0] == "lookup":
            wrappers[f.lo] = r[1]
    looked.update(users(wrappers))
    held: dict[int, set] = {}
    for f in looked.values():
        fl = _Flow(b, {}, wrappers)
        fl.run(_blocks(b, f))
        for a, v in fl.stores:
            if v and v[0] == "ptr":
                held.setdefault(a, set()).add(v)
    slots: dict[int, tuple] = {}
    for a, vals in held.items():
        if len({v[1] for v in vals}) != 1:
            continue
        v = min(vals, key=lambda x: x[2])
        if _only_writes(b, a, v[1], xr.get(a, []), looked, wrappers):
            slots[a] = v
    b.__dict__["_callee_program"] = (slots, wrappers)
    return b.__dict__["_callee_program"]


def _overlapped(b, a: int, xr: dict) -> bool:
    """Code may write the variable at a without naming it: a wider store that starts below it or one inside it, or
    an address taken just below it, which may be a structure that holds it."""
    w = b.bitness // 8
    if any(b.pointer_slots(t, 1) for t in range(a - BEFORE, a + 1, w)):
        return True
    fac = ix.InstructionInfoFactory()
    for t in range(a - BEFORE, a + w):
        for ref in xr.get(t, []):
            i = next(iter(ix.Decoder(b.bitness, b.read(ref.addr, ref.end - ref.addr), ip=ref.addr)), None)
            mem = [m for m in fac.info(i).used_memory()] if i else []
            if t == a:  # what names the variable itself is _only_writes' to judge, but for an indexed or partial store
                if any(m.access in _WRITES and (m.index != ix.Register.NONE or ix.MemorySizeInfo(m.memory_size).size != w)
                       for m in mem):
                    return True
                continue
            if not mem or i.mnemonic == ix.Mnemonic.LEA:
                return True  # its address, not what it holds
            size = max(ix.MemorySizeInfo(m.memory_size).size for m in mem)
            if any(m.access in _WRITES for m in mem) and (t + max(size, 1) > a or i.memory_index != ix.Register.NONE):
                return True
    return False


def _only_writes(b, a: int, name: str, refs: list, looked: dict, wrappers: dict) -> bool:
    """Every instruction that names the variable at a reads it, compares it, or stores the pointer looked up as
    name (or 0): its address is never taken, and nothing else is written there."""
    from .inventory import function_at
    if b.pointer_at(a) or _overlapped(b, a, b.xref_index()):
        return False  # it starts out holding something else, or something may write it without naming it
    for i in refs:
        op = i.mnemonic
        if op in ("cmp", "test", "call", "jmp", "push") or re.match(r"mov \w+, (?!0x)", i.text) and "[" in i.text.split(",", 1)[1]:
            continue
        if not re.match(r"mov (?:[dq]word ptr )?\[", i.text):
            return False  # lea, push offset, xchg ...
        if re.search(r", 0$", i.text):
            continue
        f = function_at(b, i.addr)
        if f is None or f.lo not in looked:
            return False
        fl = _Flow(b, {}, wrappers)
        fl.run(_blocks(b, f))
        vals = [v for s, v in fl.stores if s == a]
        if not vals or any(v != ("addr", 0) and (not v or v[0] != "ptr" or v[1] != name) for v in vals):
            return False
    return True


def _slot(b, i) -> Callee | None:
    """An import called through its own slot: the instruction names it."""
    if i.flow not in ("icall", "ijump") or not re.search(r"\[0x[0-9a-f]+\]$", i.text):
        return None  # [table+eax*4] names the table's first slot and may call any of them
    n = next((b.got_names[r] for r in i.refs if r in b.got_names), None)
    return Callee(n, "slot") if n else None


_LOCK = threading.RLock()  # workers share one Binary; _program and the results below are built once


def callees(b, f) -> dict[int, Callee]:
    """Call and tail-jump site -> the function it reaches, for the indirect ones in f that code can prove."""
    with _LOCK:
        cache = b.__dict__.setdefault("_callees", {})
        if f.lo in cache:
            return cache[f.lo]
        sites = [i for i in b.decode(f.lo, f.hi) if i.flow in ("icall", "ijump")]
        out = {i.addr: c for i in sites if (c := _slot(b, i)) is not None}
        if b.__dict__.get("_callees_busy"):  # cfg.build asks while the blocks are being built for the flow below
            return out
        if len(out) < len(sites):
            b.__dict__["_callees_busy"] = True
            try:
                slots, wrappers = _program(b)
                fl = _Flow(b, slots, wrappers)
                fl.run(_blocks(b, f))
                out = {**fl.found, **out}
            except Exception:  # noqa: BLE001 - optional facts: a bug here costs names, not the task
                pass
            finally:
                b.__dict__["_callees_busy"] = False
        cache[f.lo] = out
        return out


def at(b, addr: int) -> Callee | None:
    """The proven callee of the indirect call at addr."""
    from .inventory import function_at
    f = function_at(b, addr)
    return callees(b, f).get(addr) if f is not None and f.kind == "func" else None
