"""Control-flow view of one function: basic blocks, and every branch written as a condition.

Small models misread conditional jumps (which way `jne` goes after `cmp edi, 2`). This view does
that reading in code: each conditional branch is printed as `if (edi != 0x2) goto B3 ... else B1`,
each call with the strings loaded before it, so a claim about branch logic can quote one line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import iced_x86 as ix

from . import callees, operands
from .binary import Binary, Insn
from .glosses import CANARY_RE

# jcc mnemonic -> (operator used when the jump is taken after `cmp a, b`, signedness note)
JCC = {
    "je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
    "jl": "<", "jnge": "<", "jge": ">=", "jnl": ">=", "jle": "<=", "jng": "<=", "jg": ">", "jnle": ">",
    "jb": "<u", "jnae": "<u", "jc": "<u", "jae": ">=u", "jnb": ">=u", "jnc": ">=u",
    "jbe": "<=u", "jna": "<=u", "ja": ">u", "jnbe": ">u",
    "js": "<0", "jns": ">=0",
}
# Instructions whose zero and sign flags describe their own result, so "result of X == 0" is a true reading of
# je/jne/js/jns after them. Not imul or mul (ZF and SF are undefined), lzcnt or tzcnt (SF is), bsf or bsr (ZF is about the source),
# cmpxchg (ZF says whether it exchanged) or the rotates (they leave ZF and SF alone).
RESULT_FLAGS = {"sub", "and", "or", "xor", "add", "inc", "dec", "neg", "shl", "sal", "shr", "sar", "adc", "sbb",
                "popcnt", "andn", "blsi", "blsr", "blsmsk"}
# A scalar floating-point compare sets ZF, PF and CF as an unsigned compare would, and all three when either
# operand is NaN: the jump taken after it, in terms of its two operands.
FLOAT_CMP = {"ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd",
             "fcomi", "fcomip", "fucomi", "fucomip"}
FLOAT_JCC = {"ja": "{a} > {b}", "jnbe": "{a} > {b}", "jae": "{a} >= {b}", "jnb": "{a} >= {b}", "jnc": "{a} >= {b}",
             "jb": "{a} < {b} or either is NaN", "jc": "{a} < {b} or either is NaN", "jnae": "{a} < {b} or either is NaN",
             "jbe": "{a} <= {b} or either is NaN", "jna": "{a} <= {b} or either is NaN",
             "je": "{a} == {b} or either is NaN", "jz": "{a} == {b} or either is NaN",
             "jne": "{a} != {b} and neither is NaN", "jnz": "{a} != {b} and neither is NaN", "jp": "{a} or {b} is NaN", "jpe": "{a} or {b} is NaN",
             "jnp": "neither {a} nor {b} is NaN", "jpo": "neither {a} nor {b} is NaN"}
# jumps that go by rcx, not by the flags
BY_COUNT = {"loop": "rcx != 0 once this instruction has taken 1 from it", "jrcxz": "rcx == 0", "jecxz": "ecx == 0"}
_STATUS = ix.RflagsBits.ZF | ix.RflagsBits.SF | ix.RflagsBits.CF | ix.RflagsBits.OF | ix.RflagsBits.PF
NORETURN = {"exit", "_exit", "abort", "__stack_chk_fail", "_Exit", "ExitProcess", "__assert_fail", "err",
            "errx", "quick_exit", "longjmp", "__cxa_throw", "__fortify_fail", "pthread_exit", "ExitThread"}
MAX_BLOCKS = 200


@dataclass
class Block:
    start: int
    insns: list[Insn]
    succs: list[int] = field(default_factory=list)
    preds: list[int] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.insns[-1].end

    pad: bool = False  # alignment filler that nothing jumps to: no edges, not shown


def _split_operands(text: str) -> list[str]:
    ops = text.split(None, 1)[1] if " " in text else ""
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _strip_size(op: str) -> str:
    for p in ("xmmword ptr ", "qword ptr ", "dword ptr ", "word ptr ", "byte ptr "):
        op = op.replace(p, "")
    return op


_BITS = (("byte ptr", 8), ("dword ptr", 32), ("qword ptr", 64), ("word ptr", 16))
_REG_BITS = ((re.compile(r"r(?:\d+|[a-ds][ixp]|[sb]p)"), 64), (re.compile(r"e\w\w|r\d+d"), 32),
             (re.compile(r"[a-d]x|[sd]i|[sb]p|r\d+w"), 16), (re.compile(r"[a-d][lh]|[sd]il|[sb]pl|r\d+b"), 8))


def _negative(imm: str, first: str) -> str:
    """An immediate as a signed compare with the operand `first` takes it: 0xfc against a byte is -0x4."""
    bits = next((n for word, n in _BITS if first.startswith(word)), None) or \
        next((n for r, n in _REG_BITS if r.fullmatch(first)), None)
    if bits is None or not re.fullmatch(r"0x[0-9a-f]+|\d+", imm):
        return imm
    v = int(imm, 0)
    return f"-{(1 << bits) - v:#x}" if v >> bits - 1 == 1 else imm


def condition(setter: Insn | None, jcc: Insn) -> str:
    """The condition under which `jcc` is taken, in terms of the flag-setting instruction before it."""
    op = JCC.get(jcc.mnemonic)
    if setter is not None and setter.mnemonic in FLOAT_CMP and jcc.mnemonic in FLOAT_JCC:
        fops = [_strip_size(o) for o in _split_operands(setter.text)]
        if len(fops) == 2:
            return FLOAT_JCC[jcc.mnemonic].format(a=fops[0], b=fops[1]) + " (floating-point compare)"
    if jcc.mnemonic in BY_COUNT:
        return BY_COUNT[jcc.mnemonic]
    if op is None:
        return f"{jcc.mnemonic} taken"
    if setter is None:
        return f"flags ({jcc.mnemonic}) taken"
    ops = [_strip_size(o) for o in _split_operands(setter.text)]
    m = setter.mnemonic
    if CANARY_RE.search(setter.text) and op in ("==", "!="):  # the stack protector's epilogue check
        return "stack canary unchanged" if op == "==" else "stack canary changed (stack-protector check)"
    if m == "cmp" and len(ops) == 2:
        a, b = ops
        if op in ("<0", ">=0"):
            return f"({a} - {b}) {op[:-1]} 0"
        if op in ("<", "<=", ">", ">="):  # signed: 0xfffffffc is -4 there
            b = _negative(b, _split_operands(setter.text)[0])
        return f"{a} {op} {b}"
    if m == "test" and len(ops) == 2:
        a, b = ops
        expr = a if a == b else f"({a} & {b})"
        return {"==": f"{expr} == 0", "!=": f"{expr} != 0", "<0": f"{expr} < 0", ">=0": f"{expr} >= 0"}.get(
            op, f"{expr} {op} 0")
    if len(ops) >= 1 and op in ("==", "!=", "<0", ">=0") and m in RESULT_FLAGS and ops[1:] != ["cl"]:
        # not a shift by cl: when cl is 0 it leaves the flags of an earlier instruction
        word = {"==": "== 0", "!=": "!= 0", "<0": "< 0", ">=0": ">= 0"}[op]
        return f"result of {setter.text} {word}"
    return f"{jcc.mnemonic} after {setter.text}"


def _flags(b: Binary, ins: Insn) -> tuple[int, int]:
    """(status flags the instruction changes in any way, status flags it reads), from the decoder."""
    i = b.machine(ins.addr)
    return (0, 0) if i is None else (i.rflags_modified & _STATUS, i.rflags_read & _STATUS)


def setter_of(b: Binary, insns: list[Insn], k: int) -> Insn | None:
    """The instruction that set the flags the conditional jump insns[k] reads, looking back inside its block
    (insns is the block). None when a call lies between, when nothing in the block set them, or when two
    instructions each set part of them (`cmp` then `dec`, which leaves CF alone, then `jbe`): then no single
    instruction's operands state the condition.

    It used to be the last of eleven mnemonics. Shifts, multiplies and floating-point compares set flags too,
    so after `add rsi, rax; sar rsi, 1; je` the view said "result of add rsi, rax == 0" (gcc's
    register_tm_clones, so in every ELF), and after `xor eax, eax; comisd xmm6, [m]; jbe` it named the xor."""
    need = _flags(b, insns[k])[1]
    if not need:
        return None
    for j in range(k - 1, -1, -1):
        ins = insns[j]
        if ins.flow in ("call", "icall"):
            return None
        changed = _flags(b, ins)[0]
        if changed & need:
            return ins if not need & ~changed else None
    return None


def changed_since(b: Binary, insns: list[Insn], j: int, k: int) -> list[str]:
    """What the compare at insns[j] names that is, or may be, something else by the jump at insns[k]: after
    `cmp eax, 1; mov eax, ecx; jg` the condition is about the old eax, and after `cmp dword ptr [rdi], 5;
    mov dword ptr [rdi], 0; je` about the old [rdi]. Empty when nothing it names is changed in between."""
    regs, memory = operands.changed(b, insns, j, k)
    d = b.machine(insns[j].addr)
    if d is not None and d.fpu_stack_increment_info().increment:  # fcomip takes st away itself
        regs = [operands.name(d.op_register(n)) for n in range(d.op_count)]
    if memory:
        regs += [_strip_size(o) for o in _split_operands(insns[j].text) if "[" in o]
    return regs


def as_it_was(names: list[str], addr: int) -> str:
    if len(names) < 2:
        return f" ({names[0]} as it was at {addr:#x})" if names else ""
    return f" ({', '.join(names[:-1])} and {names[-1]} as they were at {addr:#x})"


def _switches(b: Binary) -> dict[int, tuple[int, list[int]]]:
    """Switch tables for the CFG: resolved ones, and candidates (no bound proven) so that the blocks
    they reach, and the calls there, are not hidden; flow_text says which is which."""
    out = getattr(b, "_cfg_switches", None)
    if out is None:
        out = {a: (t.table, list(t.targets)) for a, t in b.jump_table_details().items() if t.kind == "switch"}
        out.update(b.jump_tables())
        b._cfg_switches = out
    return out


def build(b: Binary, lo: int, hi: int, names=None, max_blocks: int | None = MAX_BLOCKS) -> list[Block]:
    names = names or (lambda a: None)
    insns = b.decode(lo, hi)
    if not insns:
        return []
    at = {i.addr for i in insns}
    leaders = {insns[0].addr}
    tables = _switches(b)
    for i, ins in enumerate(insns):
        if ins.flow in ("jump", "cjump") and goes_to(b, ins) in at:
            leaders.add(ins.target)
        if ins.flow == "ijump" and ins.addr in tables:
            leaders.update(t for t in tables[ins.addr][1] if t in at)
        if ins.flow in ("jump", "cjump", "ijump", "ret") or _noreturn_call(ins, names, b):
            if i + 1 < len(insns):
                leaders.add(insns[i + 1].addr)
    blocks: list[Block] = []
    for ins in insns:
        if ins.addr in leaders or not blocks:
            if max_blocks is not None and len(blocks) >= max_blocks:
                break
            blocks.append(Block(ins.addr, []))
        blocks[-1].insns.append(ins)
    jumped_to = {goes_to(b, i) for i in insns if i.flow in ("jump", "cjump")}
    jumped_to |= {t for i in insns if i.flow == "ijump" and i.addr in tables for t in tables[i.addr][1]}
    for bl in blocks:
        bl.pad = all(i.pad for i in bl.insns) and bl.start not in jumped_to and bl.start != insns[0].addr
    starts = {bl.start for bl in blocks}
    for n, bl in enumerate(blocks):
        if bl.pad:  # alignment filler between blocks: no edges, not shown
            continue
        last = bl.insns[-1]
        nxt = blocks[n + 1].start if n + 1 < len(blocks) else None
        if last.flow in ("jump", "cjump") and goes_to(b, last) in starts:
            bl.succs.append(last.target)
        if last.flow == "ijump" and last.addr in tables:
            bl.succs += [t for t in dict.fromkeys(tables[last.addr][1]) if t in starts]
        if last.flow not in ("jump", "ijump", "ret") and not _noreturn_call(last, names, b) and nxt is not None:
            if last.flow != "jump":
                bl.succs.append(nxt)
    index = {bl.start: bl for bl in blocks}
    real: dict[int, int | None] = {}  # falling into alignment filler goes on at the next real block (loop heads are aligned)
    after = None
    for bl in reversed(blocks):
        after = real[bl.start] = after if bl.pad else bl.start
    for bl in blocks:
        bl.succs = list(dict.fromkeys(r for r in (real[x] for x in bl.succs) if r))
        for x in bl.succs:
            index[x].preds.append(bl.start)
    return blocks


def goes_to(b: Binary, ins: Insn) -> int | None:
    """Where a direct jump goes; None for a far jump, and in an object file for one the linker fills in (the
    field then points at the next instruction)."""
    return ins.target if b.reloc_in(ins) is None else None


def _chk_fail_block(blocks: list[Block], start: int, names) -> Block | None:
    """The block at start, if all it does is call __stack_chk_fail."""
    bl = next((x for x in blocks if x.start == start), None)
    if bl is None:
        return None
    calls = [i for i in bl.insns if i.flow == "call"]
    if len(calls) == 1 and calls[0].target is not None and \
            (names(calls[0].target) or "").split("@")[0].lstrip("_") == "stack_chk_fail":
        return bl
    return None


def _callee(b: Binary, ins: Insn) -> callees.Callee | None:
    return callees.at(b, ins.addr) if ins.flow == "icall" else None


def _noreturn_call(ins: Insn, names, b: Binary) -> bool:
    if ins.flow == "icall":  # ExitProcess through its import slot
        c = _callee(b, ins)
        n = c.name if c else ""
    elif ins.flow != "call" or ins.target is None:
        return False
    else:
        n = names(ins.target) or ""
    return n.split("@")[0].lstrip("_") in {x.lstrip("_") for x in NORETURN}


def _elsewhere(b: Binary, ins: Insn) -> str:
    t = goes_to(b, ins)
    return f"{t:#x}" if t is not None else b.reloc_in(ins) or ins.text.split(None, 1)[-1]


def render(b: Binary, lo: int, hi: int, label: str, names, strings, render_ins,
           max_blocks: int | None = MAX_BLOCKS) -> list[str]:
    """names(addr) -> name or None; strings(ins) -> string literals the instruction references;
    render_ins(ins) -> the disassembly line (for calls)."""
    blocks = build(b, lo, hi, names, max_blocks)
    if not blocks:
        return []
    num = {bl.start: f"B{k}" for k, bl in enumerate(x for x in blocks if not x.pad)}
    out = [f"; cfg {label} [{lo:#x}, {hi:#x}): {len(num)} blocks"
           + (" (truncated)" if blocks[-1].end < hi and len(blocks) >= (max_blocks or len(blocks) + 1) else "")]
    for bl in blocks:
        if bl.pad:
            continue
        src = ", ".join(num[p] for p in bl.preds)
        head = f"; {num[bl.start]} at {bl.start:#x}" + (" (entry)" if bl.start == lo else "")
        out.append(head + (f" from {src}" if src else ("" if bl.start == lo else " (no direct predecessor)")))
        pending: list[tuple[int, str]] = []
        for k, ins in enumerate(bl.insns):
            pending += [(ins.addr, f'"{s}"') for s in strings(ins)]
            if ins.flow in ("call", "icall"):
                callee = names(ins.target) if ins.target is not None else None
                what = callee or (f"{ins.target:#x}" if ins.target is not None else ins.text.split(None, 1)[-1])
                c = _callee(b, ins)
                if c is not None:
                    what = c.label(b) if c.how != "looked up" else f"{what} {c.note()}"
                line = f"{ins.addr:#x}: call {what}"
                if pending:
                    line += " after loading " + ", ".join(dict.fromkeys(lit for _, lit in pending))
                if _noreturn_call(ins, names, b):
                    line += " (does not return)"
                out.append(line)
                pending = []
            elif ins.flow == "cjump":
                t = goes_to(b, ins)
                taken = f"{num[t]} at {t:#x}" if t in num else _elsewhere(b, ins) + " (outside the function)"
                fall = [x for x in bl.succs if x != t]
                other = f"{num[fall[0]]} at {fall[0]:#x}" if fall else "fall through"
                setter = setter_of(b, bl.insns, k)
                cond = condition(setter, ins)
                if ins.mnemonic == "loop" and b.bitness == 32:
                    cond = cond.replace("rcx", "ecx")
                rel = b.reloc_in(setter) if setter is not None else None
                if rel:  # an object file: the address the linker fills in is this symbol's
                    cond += f" <{rel}@reloc>"
                if setter is not None and (setter.mnemonic in ("cmp", "test") or setter.mnemonic in FLOAT_CMP):
                    # the operands as they were: a register or memory holds something else by the jump
                    cond += as_it_was(changed_since(b, bl.insns, bl.insns.index(setter), k), setter.addr)
                fail = _chk_fail_block(blocks, t, names)
                if fail is not None or (fall and _chk_fail_block(blocks, fall[0], names) is not None):
                    # whatever the compiler compares (clang: cmp rcx, [rsp+X]), a branch to
                    # __stack_chk_fail is the stack protector's check, not program logic
                    cond = "stack canary changed (stack-protector check)" if fail is not None else \
                        "stack canary unchanged (stack-protector check)"
                out.append(f"{ins.addr:#x}: if ({cond}) goto {taken} else {other}")
            elif ins.flow == "jump":
                t = goes_to(b, ins)
                tgt = f"{num[t]} at {t:#x}" if t in num else \
                    ((names(t) if t is not None else None) or _elsewhere(b, ins)) + " (tail jump)"
                out.append(f"{ins.addr:#x}: goto {tgt}")
            elif ins.flow == "ijump" and ins.addr in b.jump_table_details() and \
                    b.jump_table_details()[ins.addr].kind == "calls":
                t = b.jump_table_details()[ins.addr]
                fs = list(dict.fromkeys(t.targets))
                shown = ", ".join(names(x) or f"{x:#x}" for x in fs[:8]) + (f" and {len(fs) - 8} more" if len(fs) > 8 else "")
                out.append(f"{ins.addr:#x}: tail call through the function-pointer table at {t.table:#x} "
                           f"({len(t.targets)} entries): {shown}")
            elif ins.flow == "ijump" and ins.addr in _switches(b):
                table, targets = _switches(b)[ins.addr]
                proven = ins.addr in b.jump_tables()
                cases: dict[int, list[int]] = {}
                for k, t in enumerate(targets):
                    cases.setdefault(t, []).append(k)
                parts = [f"case{'s' if len(ks) > 1 else ''} {','.join(map(str, ks[:8]))}"
                         f"{'...' if len(ks) > 8 else ''} -> {num.get(t, hex(t))} at {t:#x}"
                         for t, ks in list(cases.items())[:16]]
                more = f"; {len(cases) - 16} more targets" if len(cases) > 16 else ""
                size = f"{len(targets)} cases" if proven else \
                    f"{len(targets)} entries read; no bound found, so the cases may be fewer or more"
                out.append(f"{ins.addr:#x}: switch through the table at {table:#x} ({size}): "
                           + "; ".join(parts) + more)
            elif ins.flow == "ijump":
                out.append(f"{ins.addr:#x}: indirect jump ({ins.text})")
            elif ins.flow == "ret":
                out.append(f"{ins.addr:#x}: return")
        for addr, lit in pending:  # strings loaded but not passed to a call in this block
            out.append(f"{addr:#x}: loads {lit}")
        if bl.succs and bl.insns[-1].flow not in ("jump", "cjump") and len(bl.succs) == 1:
            out.append(f"; falls through to {num[bl.succs[0]]}")
    return out
