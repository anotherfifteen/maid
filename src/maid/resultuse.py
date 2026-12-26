"""What the callers of a function do with what it leaves in rax, rdx, xmm0 and xmm1.

compare.py asks: a reconstruction that returns an int where the original returns a long gives the same int, and
is still another function to a caller that uses all of it. So the code after every direct call is followed, over
branches, into the functions it calls next and back out to the callers of the caller, for as long as the register
still holds what the call left in it.
"""

from __future__ import annotations

import bisect
import io
from dataclasses import dataclass, field

import iced_x86 as ix
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from . import emulate, jumptables, libsigs
from .inventory import function_at
from .lockstep import FLOAT_RESULT, FLOATS

RAX, RDX, XMM0, XMM1 = ix.Register.RAX, ix.Register.RDX, ix.Register.ZMM0, ix.Register.ZMM1
NAMES = {RAX: "rax", RDX: "rdx", XMM0: "xmm0", XMM1: "xmm1"}
# how many floating-point numbers the C library's functions take, beside those lockstep knows and without the f of the short ones
_REALS = {**FLOATS, **dict.fromkeys("""frexp ldexp modf scalbn scalbln ilogb logb log1p expm1 asinh acosh atanh lround llround lrint llrint nearbyint
erf erfc tgamma lgamma exp10 sincos isnan isinf finite __isnan __isinf __finite __signbit __fpclassify""".split(), 1),
          **dict.fromkeys("copysign nextafter remainder fdim drem".split(), 2), "fma": 3,
          **dict.fromkeys("strtod strtof strtold atof nan drand48 difftime abort __libc_start_main".split(), 0)}
_PLAIN_LIBRARIES = {"libc", "libm", "libdl", "libpthread", "librt", "ld-linux-x86-64", "libgcc_s"}  # they give a program no functions to call but by dlsym
_VARIABLES = frozenset("""stdin stdout stderr optarg optind opterr optopt environ program_invocation_name program_invocation_short_name timezone daylight
tzname signgam obstack_alloc_failed_handler error_print_progname error_message_count error_one_per_line""".split())
STEPS = 250_000  # instructions looked at for one function
_GIVEN = {ix.Register.RDI: 0, ix.Register.RSI: 1, ix.Register.RDX: 2, ix.Register.RAX: 3}
_INTS = [ix.Register.RDI, ix.Register.RSI, ix.Register.RDX, ix.Register.RCX, ix.Register.R8, ix.Register.R9]
_TAKE_A_LIST = {p + n + q for n in "vprintf vfprintf vdprintf vsprintf vsnprintf vasprintf vsyslog".split() for p, q in (("", ""), ("__", "_chk"))} | {"verr", "verrx", "vwarn", "vwarnx"}
_UNSET, _SET = -2, -1  # what a register holds: nothing the caller put there since the call, something; or a constant
_F = ix.FlowControl
_BLANK = {ix.Mnemonic.XOR, ix.Mnemonic.PXOR, ix.Mnemonic.XORPS, ix.Mnemonic.XORPD}
_WRITES = (ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE)
_CHANGES = {*_WRITES, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
# they write this many low bytes of an xmm register and leave the rest, whatever iced says of reading it
_LOW = {"cvtsi2sd": 8, "cvtsi2ss": 4, "cvtss2sd": 8, "cvtsd2ss": 4, "sqrtsd": 8, "sqrtss": 4, "roundsd": 8, "roundss": 4, "movsd": 8, "movss": 4}
_LANES = frozenset("andps andpd orps orpd xorps xorpd andnps andnpd pand por pxor pandn".split())  # byte by byte: the sign of a number, say
_MOVES = frozenset("movaps movapd movups movupd movdqa movdqu movq".split())
_UPPER = ("movh", "unpckh", "punpckh", "pextr", "extractps", "movmsk")  # they look at the upper half too


class _Enough(Exception):
    pass


def _needed(binary) -> set[str]:
    """The libraries an ELF program asks for by itself, without their versions."""
    out = set()
    for seg in ELFFile(io.BytesIO(binary.data)).iter_segments():
        if isinstance(seg, DynamicSegment):
            out |= {t.needed.split(".so")[0] for t in seg.iter_tags() if t.entry.d_tag == "DT_NEEDED"}
    return out


def _exported(binary) -> list[tuple[str, int]]:
    """(name, address) of what an ELF file lets others call: one function may have several names there."""
    if "_exported_names" not in binary.__dict__:
        out = []
        try:
            sec = ELFFile(io.BytesIO(binary.data)).get_section_by_name(".dynsym")
            for s in sec.iter_symbols() if isinstance(sec, SymbolTableSection) else ():
                if s["st_shndx"] != "SHN_UNDEF" and s["st_info"]["type"] in ("STT_FUNC", "STT_GNU_IFUNC"):
                    out.append((s.name, s["st_value"]))
        except Exception:  # noqa: BLE001 - whatever pyelftools raises on a damaged file, or on another format
            pass
        binary.__dict__["_exported_names"] = out
    return binary.__dict__["_exported_names"]


def _full(size: int) -> int:
    return (1 << size) - 1


def _whole(reg: int) -> int:
    return _full(8 if reg in (RAX, RDX) else 16)


def _bits(mask: int) -> int:
    return 8 * mask.bit_length()


class Effect:
    """What one instruction does to registers, as masks of bytes: what it reads, what it leaves another value in, and where it
    puts what a register holds."""
    __slots__ = ("reads", "ends", "goes", "given")

    def __init__(self, ins, info):
        self.reads: list[tuple[int, int]] = []
        self.ends: dict[int, int] = {}
        self.goes: list[tuple[int, int, int]] = []  # (from, to, bytes)
        self.given: list[tuple[int, int]] = []
        name = emulate.ix_mnemonic(ins)
        if name == "vzeroupper":
            return
        wide = name[0] == "v" and ins.encoding != ix.EncodingKind.LEGACY
        name = name[1:] if wide else name
        regs = [ins.op_register(i) if ins.op_kind(i) == ix.OpKind.REGISTER else None for i in range(ins.op_count)]
        same = len(regs) >= 2 and regs[-1] is not None and regs[-1] == regs[-2]
        blank = same and name in ("xor", "sub", "sbb", "pxor", "xorps", "xorpd") or ins.op_count == 2 and (
            name == "or" and self._number(ins) == -1 or name == "and" and self._number(ins) == 0)
        size = emulate._msize(ins.op_code().memory_size)
        n = 16 if name.startswith(_UPPER) or not 0 < size < 16 else size
        full = [emulate._rinfo(r)[0] if r is not None else None for r in regs]
        first = full[0] if full else None
        vector = [ix.Register.ZMM0 <= r <= ix.Register.ZMM31 if r is not None else False for r in full]
        low = _LOW.get(name) if vector and vector[0] and len(regs) > 1 else None
        if low and name in ("movsd", "movss") and regs[-1] is None:
            low = None  # from memory: the rest becomes 0
        carries = not blank and vector and vector[0] and (name in _LANES or name in _MOVES and vector[-1])
        if carries:
            for r in {full[0], *full[1:]} if name in _LANES and not wide else full[1:]:
                if r is not None:
                    self.goes.append((r, first, _full(8 if name == "movq" else 16)))
        for u in info.info(ins).used_registers():
            reg, count = emulate._rinfo(u.register)
            if ix.Register.ZMM0 <= reg <= ix.Register.ZMM31:
                if carries:
                    self.ends[first] = _full(16)
                    if u.access in emulate._READS and reg not in full:
                        self.reads.append((reg, _full(16)))
                    continue
                skip = blank or low and (reg == first and u.access != ix.OpAccess.READ or wide and len(regs) > 2 and reg == full[1] and reg != full[2])
                if u.access in emulate._READS and not skip:
                    self.reads.append((reg, _full(n)))
                if u.access in _WRITES:
                    part = _full(16) if wide or u.access == ix.OpAccess.WRITE or not size else _full(low or n)
                    self.ends[reg] = self.ends.get(reg, 0) | part
                continue
            mask = 2 if ix.Register.AH <= u.register <= ix.Register.BH else _full(count)
            if u.access in emulate._READS and not blank:
                self.reads.append((reg, mask))
            if u.access in _WRITES:
                self.ends[reg] = self.ends.get(reg, 0) | (0xFF if count >= 4 else mask)
                if reg in _GIVEN:
                    self.given.append((_GIVEN[reg], self._constant(ins, name, blank) if reg == first else _SET))
        if name == "syscall":
            self.reads += [(r, 0xFF) for r in (RAX, RDX)]

    @staticmethod
    def _number(ins) -> int | None:
        k = ins.op_kind(1)
        if not ix.OpKind.IMMEDIATE8 <= k <= ix.OpKind.IMMEDIATE32TO64:
            return None
        v, bits = ins.immediate(1), 8 * emulate._rinfo(ins.op_register(0))[1] if ins.op_kind(0) == ix.OpKind.REGISTER else 64
        v &= (1 << bits) - 1
        return v - (1 << bits) if v >> bits - 1 else v

    def _constant(self, ins, name: str, blank: bool) -> int:
        if blank:
            return _SET if name == "or" else 0
        if name == "lea" and ins.is_ip_rel_memory_operand:
            return ins.ip_rel_memory_address
        if name == "mov" and ins.op_count == 2 and (v := self._number(ins)) is not None and v >= 0:
            return v
        return _SET


@dataclass
class Body:
    """What one function does, wherever in it: the registers it writes, the functions it goes to, the imports it calls, and whether
    it also goes where nothing says."""  # (reads: with those in name only, as of `cvtsi2sd xmm0, eax`)
    writes: set[int] = field(default_factory=set)
    reads: set[int] = field(default_factory=set)
    calls: set[int] = field(default_factory=set)
    imports: set[str] = field(default_factory=set)
    wild: bool = False
    wide: bool = False  # it puts something in the upper half of an xmm register


class Callers:
    def __init__(self, binary, lo: int, hi: int, steps: int = STEPS):
        self.b, self.lo, self.hi, self.left = binary, lo, hi, steps
        copied = getattr(binary, "copied", ())
        self.stubs = {a: n.split("@")[0] for a, n in binary.plt_names().items()}
        self.slots = {a: n.split("@")[0] for a, n in binary.got_names.items() if a not in copied}
        self.defined: dict[str, int] = {}
        for n, a in (*((n, a) for a, (n, _) in binary.symbols.items()), *_exported(binary)):
            if a not in self.stubs:
                self.defined.setdefault(n.split("@")[0], a)
        self.code: dict[int, tuple] = {}
        self.bodies: dict[int, Body] = {}
        self.texts: dict[int, str | None] = {}
        self.known: dict[tuple, int] = {}
        shared = binary.__dict__.setdefault("_arguments_read", ({}, {}))  # these hang on the program alone
        self.floats: dict[tuple[int, int], bool] = shared[0]
        self.args: dict[tuple[int, int], tuple[int, int, set]] = shared[1]
        self.deep = 0
        self.labels: dict[int, list[int]] = {}
        self.kept: list[int] | None = None
        self.why: dict[str, None] = {}  # what could not be followed
        self.info = ix.InstructionInfoFactory()
        self.index = binary.xref_index()
        self.targets = sorted(self.index)
        self.sets, self.spoils = self._leaves()

    # ------------------------------------------------------------------ whole functions
    def _body(self, lo: int, hi: int) -> Body:
        if lo in self.bodies:
            return self.bodies[lo]
        out = self.bodies[lo] = Body(wild=hi - lo > 1 << 16)
        for ins in ix.Decoder(64, self.b.read(lo, hi - lo), ip=lo) if not out.wild else ():
            if ins.code == ix.Code.INVALID:
                out.wild = True
                break
            used = self.info.info(ins).used_registers()
            out.writes |= {emulate._rinfo(u.register)[0] for u in used if u.access in _CHANGES}
            if ins.mnemonic not in _BLANK or ins.op_kind(1) != ix.OpKind.REGISTER or ins.op_register(0) != ins.op_register(1):
                out.reads |= {emulate._rinfo(u.register)[0] for u in used if u.access in emulate._READS}
            if ins.op_count and ins.op_kind(0) == ix.OpKind.REGISTER and ix.Register.ZMM0 <= emulate._rinfo(ins.op_register(0))[0] <= ix.Register.ZMM31:
                name = emulate.ix_mnemonic(ins).removeprefix("v")
                out.wide |= not (name in _LANES or name in _MOVES and ins.op_kind(ins.op_count - 1) == ix.OpKind.REGISTER) and (
                    name.startswith(_UPPER) or emulate._msize(ins.op_code().memory_size) >= 16)
            if ins.flow_control in (_F.CALL, _F.UNCONDITIONAL_BRANCH, _F.CONDITIONAL_BRANCH, _F.INDIRECT_CALL, _F.INDIRECT_BRANCH):
                to, name = self._target(ins)
                if name is not None:
                    out.imports.add(name)
                elif to is None:
                    out.wild |= ins.flow_control == _F.INDIRECT_CALL or ins.ip not in self.b.jump_tables()
                elif not lo <= to < hi or ins.flow_control == _F.CALL:
                    out.calls.add(to)
        return out

    def _reach(self, lo: int, hi: int):
        """The body of the function and of every one it calls; None at the end when not all are known."""
        todo, seen = [(lo, hi)], {lo}
        while todo:
            got = self._body(*todo.pop())
            yield got
            for to in sorted(got.calls):
                by = function_at(self.b, to)
                if by is None or len(seen) > 5000:
                    yield None
                    return
                if by.lo not in seen:
                    seen.add(by.lo)
                    todo.append((by.lo, by.hi))

    def _leaves(self) -> tuple[set[int], set[int]]:
        """(the result registers it may put something in for its caller, those of rdi and rsi it does not keep). A call through a
        pointer, or to something nobody knows, may do so too, but there is no mark for a function that makes one.
        The others may hold its result as well when it does not touch them: an argument, handed back (`return x`)."""
        args = {ix.Register.RDI, ix.Register.RSI}
        spoils = set()
        self.wide = False
        for body in self._reach(self.lo, self.hi):
            self.wide |= body is None or body.wide
            spoils |= args if body is None or body.wild or body.imports else args & body.writes
        self.puts = {reg for reg in NAMES if self._left(self.lo, self.hi, reg)}
        return {reg for reg in NAMES if reg != RAX or reg in self.puts}, spoils

    def _left(self, lo: int, hi: int, reg: int) -> bool:
        """Whether what is in reg on some way out of the function was put there by it, or by one it calls."""
        if all(b is not None and not b.imports and reg not in b.writes for b in self._reach(lo, hi)):
            return False
        todo, done = [(lo, False)], set()
        while todo:
            at, own = todo.pop()
            while (at, own) not in done:
                done.add((at, own))
                got = self._at(at)
                if got is None or len(done) > 1 << 15:
                    return True
                ins, does = got
                flow = ins.flow_control
                own |= reg in does.ends or any(to == reg for _, to, _ in does.goes)
                if flow == _F.RETURN:
                    if own:
                        return True
                    break
                if flow in (_F.INTERRUPT, _F.EXCEPTION):
                    break
                if flow in (_F.CALL, _F.INDIRECT_CALL, _F.INDIRECT_BRANCH, _F.CONDITIONAL_BRANCH, _F.UNCONDITIONAL_BRANCH):
                    to, name = self._target(ins)
                    call = flow in (_F.CALL, _F.INDIRECT_CALL)
                    if to is None:
                        ways = None if call or name is not None else self._ways(ins.ip)
                        if ways is None:  # it leaves the program: what is there then is its result, or nothing to rely on
                            after = reg == RAX or reg == XMM0 and name in FLOAT_RESULT
                            if not call and after:
                                return True
                            own = after if call else own
                        else:
                            todo += [(t, own) for t in ways]
                    elif call:
                        by = function_at(self.b, to)
                        if by is None:
                            return True
                        own = own if self._keeps(to, reg) else any(b is None or reg in b.writes or b.imports & FLOAT_RESULT and reg == XMM0 or b.imports and reg == RAX
                                                                  for b in self._reach(by.lo, by.hi))
                    else:
                        todo.append((to, own))
                    if not call and flow != _F.CONDITIONAL_BRANCH:
                        break
                at = ins.next_ip
        return False

    def _ways(self, at: int) -> list[int] | None:
        """Where a jump through a register or a table goes, as far as that can be known: the cases of a switch; or, where a program keeps the
        addresses of its own labels, all of those in the function, and every place in it that nothing else leads to."""
        table = self.b.jump_tables().get(at)
        if table is not None:
            return table[1]
        by = function_at(self.b, at)
        table = self.b.jump_table_details().get(at)
        if by is None or table is not None and (table.kind != "switch" or table.how == "scanned" and len(table.targets) >= jumptables.MAX_SCAN):
            return None  # (as many cases as are looked for: there may be more)
        if by.lo not in self.labels:
            if self.kept is None:
                self.kept = sorted(self.b.pointed_at())
            kept = set(self.kept[bisect.bisect_right(self.kept, by.lo):bisect.bisect_left(self.kept, by.hi)])
            inside, ends = [], False
            if kept:  # (a number that is no label may look like one: then no instruction begins there)
                for ins in ix.Decoder(64, self.b.read(by.lo, by.hi - by.lo), ip=by.lo):
                    if ins.ip in kept or ends and ins.mnemonic != ix.Mnemonic.NOP and ins.ip not in self.index:
                        inside.append(ins.ip)
                    ends = ins.flow_control in (_F.UNCONDITIONAL_BRANCH, _F.RETURN, _F.INDIRECT_BRANCH) or ends and ins.mnemonic == ix.Mnemonic.NOP
            self.labels[by.lo] = inside
        starts = {i.ip for i in ix.Decoder(64, self.b.read(by.lo, by.hi - by.lo), ip=by.lo)} if table is not None else ()
        cases = [t for t in table.targets if t in starts] if table is not None else self._offsets(at, by.lo, by.hi)
        return None if cases is None else [*self.labels[by.lo], *cases] or None

    def _offsets(self, at: int, lo: int, hi: int) -> list[int] | None:
        """The cases of a switch without a default, for which nothing says how many there are: from the table of offsets whose address is
        taken just before the jump, as long as they lead to an instruction of the function."""
        before = [ins for ins in ix.Decoder(64, self.b.read(lo, at - lo), ip=lo)]
        table = next((ins.ip_rel_memory_address for ins in before[:-13:-1] if ins.mnemonic == ix.Mnemonic.LEA and ins.is_ip_rel_memory_operand), None)
        sec = self.b.section_for(table) if table is not None else None
        if sec is None or sec.exec or sec.nobits:
            return []
        raw, starts, out = self.b.read(table, min(4096, sec.end - table)), {ins.ip for ins in ix.Decoder(64, self.b.read(lo, hi - lo), ip=lo)}, []
        for k in range(0, len(raw) - 3, 4):
            to = table + int.from_bytes(raw[k:k + 4], "little", signed=True)
            if to not in starts:
                break
            out.append(to)
        else:
            if len(raw) == 4096:
                return None  # there may be more
        return out if len(out) > 1 else []

    def _keeps(self, to: int, reg: int) -> bool:
        """Whether no way through the function at this address changes reg: only then can a compiler count on its still being there."""
        key = to, reg
        if key not in self.known:
            by = function_at(self.b, to)
            self.known[key] = by is not None and all(b is not None and not b.wild and not b.imports and reg not in b.writes for b in self._reach(by.lo, by.hi))
        return self.known[key]

    def _target(self, ins) -> tuple[int | None, str | None]:
        """Where a call or jump goes: (an address in the program, None) or (None, the name of an import)."""
        name = to = None
        if ins.flow_control in (_F.INDIRECT_CALL, _F.INDIRECT_BRANCH):
            if ins.op_kind(0) == ix.OpKind.MEMORY and ins.is_ip_rel_memory_operand:
                name = self.slots.get(ins.ip_rel_memory_address)
        else:
            to = ins.near_branch_target
            name = self.stubs.get(to)
        return (to, None) if name is None else (self.defined[name], None) if name in self.defined else (None, name)

    # ------------------------------------------------------------------ following one register
    def _at(self, ip: int):
        if ip not in self.code:
            for ins in ix.Decoder(64, self.b.read(ip, 128), ip=ip):
                if ins.ip in self.code or ins.code == ix.Code.INVALID:
                    break
                self.code[ins.ip] = ins, Effect(ins, self.info)
                if ins.flow_control not in (_F.NEXT, _F.CONDITIONAL_BRANCH, _F.CALL, _F.INDIRECT_CALL):
                    break
        return self.code.get(ip)

    def _walk(self, starts: list[int], reg: int, given: tuple, calm: dict | None = None) -> tuple[int, int, set]:
        """(The most of what reg holds at any of these places that is read from there on, its bytes that are still there when the code
        returns), as masks; and the (function, register, mask) of the calls it is still there for. calm: what earlier walks for the same
        register went through and found nothing read after, with what they found still there at the end."""
        read, back, on = 0, 0, set()
        if reg != RDX:  # (whether two others are set says something of a third)
            given = tuple(max(v, _SET) for v in given)
        todo, done, kinds = [(start, ((reg, _whole(reg)),), given) for start in starts], {}, {}
        while todo:
            at, live, given = todo.pop()
            zero = False  # whether the zero flag says that eax is 0
            while live:
                if reg != RDX and given not in (seen := kinds.setdefault(at, set())):  # not every place with every text that may be in rdi
                    given = given if len(seen) < 3 else (_SET,) * 3 + given[3:]
                    seen.add(given)
                if calm and (was := calm.get((at, given, zero))) is not None and all(m & ~was[0].get(r, 0) == 0 for r, m in live):
                    back |= was[1]
                    break
                now = done.setdefault((at, given, zero), {})
                if all(m & ~now.get(r, 0) == 0 for r, m in live):
                    break
                for r, m in live:  # what ways that meet have left of it, taken together
                    now[r] = now.get(r, 0) | m
                self.left -= 1
                if self.left < 0:
                    raise _Enough
                got = self._at(at)
                if got is None:
                    self._lost(at)
                    break
                ins, does = got
                flow = ins.flow_control
                now = dict(now)
                for r, m in does.reads:
                    if r != RAX or ins.mnemonic != ix.Mnemonic.PUSH or not self._room(at):
                        read |= now.get(r, 0) & m
                moved: dict[int, int] = {}
                for r, to, m in does.goes:
                    moved[to] = moved.get(to, 0) | now.get(r, 0) & m
                for r, m in does.ends.items():
                    now[r] = now.get(r, 0) & ~m
                now.update(moved)
                live = tuple(sorted((r, m) for r, m in now.items() if m))
                for k, v in does.given if reg != RAX else ():
                    given = (*given[:k], v if v < 0 or (v < 9 if k == 3 else self._text(v) is not None) else _SET, *given[k + 1:])
                if ins.rflags_modified & ix.RflagsBits.ZF or any(k == 3 for k, _ in does.given):
                    zero = ins.mnemonic == ix.Mnemonic.TEST and ins.op_register(0) == ins.op_register(1) in (ix.Register.EAX, ix.Register.RAX, ix.Register.AL)
                if flow == _F.RETURN:
                    back |= now.get(reg, 0)
                    for r, m in live:  # moved, and given back in the other one
                        read |= m if r != reg and r in NAMES else 0
                    break
                if flow in (_F.INTERRUPT, _F.EXCEPTION) or not live:
                    break
                if flow in (_F.CALL, _F.INDIRECT_CALL):
                    to, name = self._target(ins)
                    read |= self._call(to, name, live, given, on)
                    live = tuple((r, left) for r, m in live if to is not None and (left := m & self._entered(to, r)[1]))
                    given = (_UNSET if reg == RDX else _SET,) * 3 + (_SET,)
                elif flow in (_F.INDIRECT_BRANCH, _F.CONDITIONAL_BRANCH, _F.UNCONDITIONAL_BRANCH):
                    to, name = self._target(ins)
                    taken = given
                    if zero and ins.condition_code in (ix.ConditionCode.E, ix.ConditionCode.NE) and reg != RAX:
                        nought = (*given[:3], 0)
                        taken, given = (nought, given) if ins.condition_code == ix.ConditionCode.E else (given, nought)
                    if to is not None:
                        if self._entry(to) and self._variadic(to):
                            read |= self._call(to, None, live, taken, on)
                        else:
                            todo.append((to, live, taken))
                    elif name is None and (ways := self._ways(ins.ip)) is not None:
                        todo += [(t, live, given) for t in ways]
                    else:
                        read |= self._call(None, name, live, given, on)
                        if name is None and any(self._somewhere(ins.ip, r) & m for r, m in live):
                            self._lost(ins.ip)
                    if flow != _F.CONDITIONAL_BRANCH:
                        break
                at = ins.next_ip
        self.went = done
        return read, back, on

    def _text(self, at: int) -> str | None:
        """The text at an address, when it can only be a constant and printf would understand it."""
        if at not in self.texts:
            sec = self.b.section_for(at)
            fixed = sec is not None and not sec.exec and not sec.nobits and "w" not in (sec.flags or "").lower()
            raw, end, _ = (self.b.read(at, min(4096, sec.end - at)) if fixed else b"").partition(b"\0")
            self.texts[at] = text if end and libsigs.plain(text := raw.decode("latin-1")) else None
        return self.texts[at]

    def _entry(self, at: int) -> bool:
        by = function_at(self.b, at)
        return by is not None and at == by.lo

    def _room(self, at: int) -> bool:
        """Whether a push here only makes room on the stack: in the first instructions of a function that is called, reached from one that
        ended in a jump to it. (What a compiler puts aside of a function, for ways seldom taken, is jumped to and never called.)"""
        by = function_at(self.b, at)
        if by is None or at - by.lo > 16 or any(ins.flow_control != _F.NEXT for ins in ix.Decoder(64, self.b.read(by.lo, at - by.lo), ip=by.lo)):
            return False
        return any(s.target == by.lo and s.flow == "call" for s in self.index.get(by.lo, ())) or by.lo in self.b.pointed_at()

    def _lost(self, at: int) -> None:
        self.why.setdefault(f"what a caller does with the result after {at:#x} could not be followed")

    def _somewhere(self, at: int, reg: int) -> int:
        """What the function that at is in reads of reg, anywhere in it: where a jump goes that nobody can follow."""
        by = function_at(self.b, at)
        if by is None or by.hi - by.lo > 1 << 16:
            return _full(16)
        key = by.lo, by.hi, reg
        if key not in self.known:
            out, at = 0, by.lo
            while at < by.hi and (got := self._at(at)) is not None:
                for r, m in (*got[1].reads, *((r, m) for r, _, m in got[1].goes)):
                    out |= m if r == reg else 0
                at = got[0].next_ip
            self.known[key] = out if at >= by.hi else _full(16)
        return self.known[key]

    def _call(self, to: int | None, name: str | None, live: tuple, given: tuple, on: set) -> int:
        """What a call reads of registers left as they were. What a function of the program does with them is for later: on."""
        read = 0
        for reg, mask in live:
            more = to is not None and self._variadic(to)  # one that takes `...` saves every register that may hold an argument
            if reg == RAX and (to is None or more) or reg == RDX and _UNSET in given[:2]:  # nothing is handed over in rax, and a third argument comes after two others
                continue
            if to is None or more:
                read |= mask & 0xFF if self._passed(name, reg, given, more, to) else 0
            else:
                on.add((to, reg, mask))
        return read

    def _inside(self, on: set) -> int:
        """What functions, and those they call in turn, read of what registers hold when they are called: on, as _walk gives it."""
        read, todo, seen = 0, sorted(on), set(on)
        while todo and read & 0xFF != 0xFF:
            at, reg, mask = todo.pop()
            if reg in (XMM0, XMM1) and not self._floats(at, reg):
                continue
            here, _, further = self._entered(at, reg)
            read |= here & mask
            for to, r, m in further:
                if m & mask and (to, r, m & mask) not in seen:
                    seen.add((to, r, m & mask))
                    todo.append((to, r, m & mask))
        return read

    def _entered(self, at: int, reg: int) -> tuple[int, int, set]:
        """What _walk says of reg from the beginning of a function on. The second is what a caller may still find of it in there: its own
        value where the function leaves reg alone, or the function's result where that is its argument."""
        key = at, reg
        if key not in self.args:
            if self.deep > 60:
                return 0, _whole(reg), set()
            self.args[key], self.deep = (0, _whole(reg), set()), self.deep + 1  # while it is being found out, for one that calls itself
            try:
                self.args[key] = self._walk([at], reg, (_SET,) * 4)
            except BaseException:
                self.args.pop(key, None)
                raise
            finally:
                self.deep -= 1
        return self.args[key]

    def _floats(self, at: int, reg: int) -> bool:
        """Whether anything in the function at this address, or in what it calls, may take reg as an argument."""
        key = at, reg
        if key not in self.floats:
            by = function_at(self.b, at)
            self.floats[key] = by is None or any(b is None or reg in b.reads or any(self._takes_float(n) for n in b.imports) or b.wild and self._callbacks(reg)
                                                 for b in self._reach(by.lo, by.hi))
        return self.floats[key]

    @staticmethod
    def _reals(name: str) -> int | None:
        """How many floating-point numbers an import takes; None when that is not known or hangs on the call."""
        for n in (name, name[:-1] if name.endswith("f") else name):
            if n in _REALS:
                return _REALS[n]
        if name.endswith("l") and name[:-1] in _REALS or name.startswith(("pthread_", "sem_", "sig")):
            return 0  # (a long double goes on the stack)
        return 0 if libsigs.takes(name)[1] else None

    def _takes_float(self, name: str) -> bool:
        return self._reals(name) != 0

    def _callbacks(self, reg: int) -> bool:
        """Whether a call through a pointer may be given a floating-point number in reg: whether any function whose address is
        kept somewhere takes one there. Of a library, and of a program that is given functions by others, nobody knows."""
        kept = self.b.__dict__.setdefault("_float_callbacks", {})
        if reg not in kept:
            kept[reg] = False  # while it is being asked, so that callbacks that call others do not go round in circles
            kept[reg] = self._any_callback(reg)
            self.floats.clear()
            self.args.clear()
        return kept[reg]

    def _any_callback(self, reg: int) -> bool:
        b = self.b
        if not any(s.name == ".interp" for s in b.sections) or not _needed(b) <= _PLAIN_LIBRARIES or {"dlsym", "dlvsym"} & {n.split("@")[0] for n in b.imports}:
            return True
        called = set(self.stubs.values())
        if any(n not in called and self._takes_float(n) and n not in self.defined and n not in _VARIABLES and not n.startswith("_") for n in self.slots.values()):
            return True  # (its address is in a slot, and nothing jumps through that: it is kept for something)
        named = {r for insns in b.sweep().values() for ins in insns if ins.flow == "other" for r in ins.refs} | b.pointed_at()
        if any(a in named and self._takes_float(n) for a, n in self.stubs.items()):
            return True
        left, self.left = self.left, max(STEPS, 300_000)
        self.args.clear()  # (some may be half done)
        try:
            return bool(self._inside({(a, reg, 0xFF) for a in named if self._entry(a)}))
        except Exception:  # noqa: BLE001 - out of steps, or whatever a reader of a damaged file raises
            return True
        finally:
            self.left = left

    def _variadic(self, at: int) -> bool:
        """Whether the function at this address takes `...`: it begins by asking al how many of its arguments are floating point."""
        for _ in range(48):
            got = self._at(at)
            if got is None or got[0].flow_control != _F.NEXT:
                return False
            ins = got[0]
            if ins.mnemonic == ix.Mnemonic.TEST and ins.op_kind(1) == ix.OpKind.REGISTER and ins.op_register(0) == ins.op_register(1) == ix.Register.AL:
                return True
            if RAX in got[1].ends:
                return False
            at = ins.next_ip
        return False

    def _format(self, at: int) -> int | None:
        """Which argument of a function of the program that takes `...` says what the others are, as with printf: the last it has a
        name for, when all it does with the rest is to hand it on, to vfprintf and its like or to a function that looks for a `%`."""
        key = "format", at
        if key not in self.known:
            by, room, first, does, hands = function_at(self.b, at), {}, False, False, False
            for ins in ix.Decoder(64, self.b.read(by.lo, by.hi - by.lo), ip=by.lo) if by is not None and by.hi - by.lo < 1 << 14 else ():
                kinds = [ins.op_kind(i) for i in range(min(2, ins.op_count))]
                if ins.mnemonic == ix.Mnemonic.MOV and kinds == [ix.OpKind.MEMORY, ix.OpKind.REGISTER] and ins.op_register(1) in _INTS:
                    room.setdefault(ins.op_register(1), ins.memory_displacement if ins.memory_displacement < 1 << 63 else ins.memory_displacement - (1 << 64))
                elif len(kinds) == 2 and (n := self._number(ins)) is not None:
                    does |= ins.mnemonic == ix.Mnemonic.CMP and n in (0x2F, 0x28)  # it takes some itself
                    if len(room) >= 4 and n in (8, 16) and (kinds[0] == ix.OpKind.MEMORY or ins.op_kind(1) == ix.OpKind.IMMEDIATE64 and ins.immediate(1) >> 32 == 48):
                        first = first or n // 8  # gp_offset; clang puts fp_offset beside it
                if ins.flow_control in (_F.CALL, _F.UNCONDITIONAL_BRANCH, _F.INDIRECT_CALL):
                    to, name = self._target(ins)
                    hands |= name in _TAKE_A_LIST if name else to is not None and not by.lo <= to < by.hi and self._looks_for_formats(to)
            last = room.get(ix.Register.R9, 0)
            named = next((k for k in range(6) if all(x in room and room[x] - last == 8 * (j - 5) for j, x in enumerate(_INTS) if j >= k)), 6)
            self.known[key] = named - 1 if hands and not does and named == first else -1
        return self.known[key] if self.known[key] >= 0 else None

    @staticmethod
    def _number(ins) -> int | None:
        return ins.immediate(1) & 0xFFFF_FFFF if ix.OpKind.IMMEDIATE8 <= ins.op_kind(1) <= ix.OpKind.IMMEDIATE32TO64 else None

    def _looks_for_formats(self, at: int, deep: int = 0) -> bool:
        """Whether a function compares something with a `%`, has strchr look for one, or is only a step on the way to one that does."""
        by = function_at(self.b, at)
        if by is None or by.hi - by.lo > 1 << 14:
            return False
        for ins in ix.Decoder(64, self.b.read(by.lo, by.hi - by.lo), ip=by.lo):
            if ins.op_count == 2 and self._number(ins) == ord("%") and (
                    ins.mnemonic == ix.Mnemonic.CMP or ins.op_kind(0) == ix.OpKind.REGISTER and ins.op_register(0) == ix.Register.ESI):
                return True
        return not deep and any(self._looks_for_formats(to, 1) for to in sorted(self._body(by.lo, by.hi).calls)[:8])

    def _passed(self, name: str | None, reg: int, given: tuple, more: bool, to: int | None) -> bool:
        """Whether a call that is not looked into may take reg as an argument. more: it takes `...`, whatever its name."""
        def text(k: int) -> str | None:
            return self._text(given[k]) if k < 3 and given[k] > 0 else None

        n, exact = libsigs.takes(name, text) if name else (None, False)
        f = libsigs.format_at(name) if name else self._format(to) if more and to is not None else None
        t = text(f) if f is not None else None
        if reg == RDX:
            if not name and t is not None:  # (the format may be another of the arguments that have names)
                return f + 1 + max(libsigs.conversions(u)[0] for k in range(f + 1) if (u := text(k)) is not None) >= 3
            return n >= 3 or not exact if n is not None else name not in _REALS
        k = reg - ix.Register.ZMM0
        if name is None and not more:
            return k < given[3] or self._callbacks(reg)
        if name and (reals := self._reals(name)) is not None and f is None:
            return k < reals
        if t is not None and (name or given[3] < 0):
            return k < libsigs.conversions(t)[1]
        return n is None and not more or given[3] < 0 or k < given[3]

    # ------------------------------------------------------------------ all of them
    def _sites(self, lo: int, hi: int) -> list[tuple[object, bool]]:
        """(instruction, whether it is a call) of everything that goes to the function, or into the middle of it from outside."""
        out = []
        name = self.b.symbols.get(lo, ("",))[0].split("@")[0] or None
        ways = {a for a, n in (*self.stubs.items(), *self.slots.items()) if n == name or self.defined.get(n) == lo}
        for a in (lo, *sorted(ways)):
            for s in self.index.get(a, ()):
                if s.target == a and s.flow in ("call", "jump", "cjump") or a in self.slots and s.flow in ("icall", "ijump"):
                    if s.addr not in self.stubs:
                        out.append((s, s.flow in ("call", "icall")))
        for a in self.targets[bisect.bisect_right(self.targets, lo):bisect.bisect_left(self.targets, hi)]:
            out += [(s, False) for s in self.index[a] if s.target == a and s.flow in ("jump", "cjump") and not lo <= s.addr < hi]
        return out

    def uses(self) -> dict[str, tuple[int, int]]:
        """Register -> (the most bits of it that are used, the call it is after)."""
        out: dict[str, tuple[int, int]] = {}
        given = tuple(_UNSET if r in self.spoils else _SET for r in (ix.Register.RDI, ix.Register.RSI)) + (_UNSET, _SET)
        todo, seen = [(self.lo, self.hi, r) for r in sorted(self.sets)], {(self.lo, r) for r in self.sets}

        calm: dict[int, dict] = {r: {} for r in NAMES}

        def after(reg: int, sites: list) -> tuple[int, int]:
            read, back, on = self._walk([s.end for s in sites], reg, given, calm[reg])
            went = self.went
            read |= self._inside(on)
            for state, left in went.items() if not read else ():
                was = calm[reg].setdefault(state, [{}, 0])
                was[1] |= back
                for r, m in left.items():
                    was[0][r] = was[0].get(r, 0) | m
            return read, back

        try:
            while todo:
                lo, hi, reg = todo.pop()
                places: dict[int, tuple[object, list, list]] = {}  # by the function they are in
                for site, call in self._sites(lo, hi):
                    by = function_at(self.b, site.addr)
                    places.setdefault(by.lo if by else -site.addr, (by, [], []))[2 - call].append(site)
                for by, calls, jumps in places.values():
                    read, back = after(reg, calls) if calls else (0, 0)
                    if read:
                        bits = _bits(read if self.wide or reg in (RAX, RDX) else read & 0xFF)
                        site = calls[0] if len(calls) == 1 else next((s for s in calls if after(reg, [s])[0].bit_length() == read.bit_length()), calls[0])
                        out[NAMES[reg]] = max(out.get(NAMES[reg], (0, 0)), (bits, site.addr))
                    if not back and not jumps:
                        continue
                    if by is None:
                        self.why.setdefault(f"the function that holds the call at {(calls + jumps)[0].addr:#x} is not known, so neither is who uses the result there")
                    elif (by.lo, reg) not in seen:
                        seen.add((by.lo, reg))
                        todo.append((by.lo, by.hi, reg))
        except _Enough:
            self.why.setdefault("it has more callers than maid looks through for what they use of the result")
        return out


def reasons(binary, lo: int, hi: int, kind: str, have: int) -> list[str]:
    """Reasons not to give the mark that lie in how the function is used. kind, have: what the reconstruction returns ("nothing",
    "float" or another kind), and how many bits."""
    c = Callers(binary, lo, hi)
    out, puts = [], {NAMES[r] for r in c.puts}
    for reg, (bits, site) in sorted(c.uses().items()):
        where = f"the call at {site:#x} uses"
        if reg not in puts:
            if reg != "xmm0" or kind != "float" or bits > have:
                out.append(f"what {reg} holds after the call at {site:#x} is used, and the function leaves there what it was given: that may be its result")
        elif reg in ("rdx", "xmm1"):
            out.append(f"{where} a second result register, which the reconstruction does not return")
        elif reg == "xmm0" and kind != "float":
            out.append(f"{where} a floating-point result, and the reconstruction returns none")
        elif kind == "nothing" or reg == "rax" and kind == "float":
            out.append(f"{where} a result the reconstruction does not return")
        elif bits > have:
            out.append(f"{where} {bits} bits of the result, and the reconstruction returns {have}")
    if binary.sweep_cut:
        out.append("the program is larger than maid reads whole, so there may be callers it has not seen")
    return [*out, *c.why]


def unseen(binary, lo: int) -> str:
    """Calls to the function that reasons() does not look at, because they do not name it; "" when none are known of."""
    named = lo in binary.pointed_at() or any(lo in ins.refs for insns in binary.sweep().values() for ins in insns if ins.flow == "other")
    if named:
        return "the program keeps its address, and what a call through a pointer uses of the result was not looked at"
    if not any(s.name == ".interp" for s in binary.sections) and binary.symbols.get(lo, ("",))[0] in binary.exports:
        return "it can be called from outside this file, and what is used of the result there was not looked at"
    if lo not in binary.xref_index():
        return "no call to it was found, so what its callers use of the result is not known"
    return ""
