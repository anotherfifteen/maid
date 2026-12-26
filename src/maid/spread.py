"""Local variables moved apart, in what a compiler writes without optimisation.

C says nothing of where one local variable lies from another, and a reconstruction that asks (`&a < &b`) gets an answer
from the compiler, not from its source. In code that was not optimised every variable has a place of its own, and its
address is always taken as that place, so the places can be changed: with room between them all, an address tells which
variable it is of, even one just past the end of an array.
"""

from __future__ import annotations

import re

from elftools.elf.elffile import ELFFile

ROOM = 32  # bytes between two of them
_LABEL = re.compile(r"^([\w.$]+):")
_FRAME = re.compile(r"(-?\d+)?\(%rbp([,)])")
_LOWER = re.compile(r"^(\tsubq\t\$|\taddq\t\$-)(\d+)(, %rsp\b.*)$")
_RAISE = re.compile(r"^(\taddq\t\$|\tsubq\t\$-)(\d+)(, %rsp\b.*)$")
Spans = list[tuple[int, int]]  # (offset from what the stack pointer was before the call, bytes)


def places(elf: ELFFile) -> dict[str, list[tuple[int, int, bool]]]:
    """Function -> where each of its local variables is, and whether it is an array, a struct or a union. A function has none here
    when one of them is not known."""
    out: dict[str, list[tuple[int, int, bool]]] = {}
    for cu in elf.get_dwarf_info().iter_CUs():
        dies = {d.offset: d for d in cu.iter_DIEs()}
        for d in dies.values():
            name, frame = d.attributes.get("DW_AT_name"), d.attributes.get("DW_AT_frame_base")
            if d.tag != "DW_TAG_subprogram" or name is None or frame is None or not isinstance(frame.value, list) or len(frame.value) != 1:
                continue
            # gcc counts from the frame's top, clang from rbp, which is 16 below that
            shift = {0x9C: 0, 0x56: -16}.get(frame.value[0])
            got: list[tuple[int, int, bool]] = []
            for v in _variables(d):
                where = v.attributes.get("DW_AT_location")
                if where is None:
                    continue  # it is never used, or not on the stack
                raw = bytes(where.value) if isinstance(where.value, list) else b""
                if raw[:1] == b"\x03":
                    continue  # static
                at, (size, parts) = _signed(raw[1:]) if raw[:1] == b"\x91" else None, _size(dies, v)
                if at is None or shift is None or size <= 0:
                    got = []
                    break
                if at + shift < 0:  # above are arguments the caller put there
                    got.append((at + shift, size, parts))
            got.sort()
            if any(a + n > b for (a, n, _), (b, *_) in zip(got, got[1:])):
                got = []
            out[name.value.decode("utf-8", "replace")] = got
    return out


def _variables(d):
    for k in d.iter_children():
        if k.tag in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
            yield k
        elif k.tag == "DW_TAG_lexical_block":
            yield from _variables(k)


def _size(dies: dict, d, deep: int = 0) -> tuple[int, bool]:
    """(bytes in what d is the type of, 0 when that is not known; whether it has parts)."""
    a = d.attributes.get("DW_AT_type")
    t = dies.get(a.value + (d.cu.cu_offset if a.form != "DW_FORM_ref_addr" else 0)) if a is not None and deep < 30 else None
    if t is None:
        return 0, False
    if (n := t.attributes.get("DW_AT_byte_size")) is not None:
        return n.value, t.tag in ("DW_TAG_array_type", "DW_TAG_structure_type", "DW_TAG_union_type")
    if t.tag == "DW_TAG_pointer_type":
        return 8, False  # clang does not write it down
    many = 1
    for k in t.iter_children() if t.tag == "DW_TAG_array_type" else ():
        top, count = (k.attributes.get(x) for x in ("DW_AT_upper_bound", "DW_AT_count"))
        many *= count.value if count is not None and isinstance(count.value, int) else top.value + 1 if top is not None and isinstance(top.value, int) else 0
    size, parts = _size(dies, t, deep + 1)
    return many * size, parts or t.tag == "DW_TAG_array_type"


def _signed(raw: bytes) -> int | None:
    """The one number that raw is, written as DWARF writes signed ones (LEB128)."""
    if not raw or raw[-1] & 0x80 or not all(b & 0x80 for b in raw[:-1]):
        return None
    v = sum((b & 0x7F) << 7 * k for k, b in enumerate(raw))
    return v - (1 << 7 * len(raw)) if raw[-1] & 0x40 else v


def apart(text: str, known: dict[str, list[tuple[int, int, bool]]], past: bool = False) -> tuple[str, dict[str, Spans]]:
    """The compiler's output with the variables of every function moved apart, and where they are now. A function whose code is not
    as expected stays as it was, and has none that is known. past: the compiler (clang) may write `(&a[9])[k]` as a place counted
    from the end of a, which is where another variable may begin."""
    lines = text.split("\n")
    starts = [(i, m[1]) for i, ln in enumerate(lines) if (m := _LABEL.match(ln)) and m[1] in known]
    out: dict[str, Spans] = {name: [] for name in known}
    for k, (i, name) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else len(lines)
        end = next((j for j in range(i, end) if lines[j].startswith(("\t.size\t" + name + ",", "\t.cfi_endproc"))), end)
        got = _function(lines[i:end], known[name], past)
        if got is not None and sum(n == name for _, n in starts) == 1:
            lines[i:end], out[name] = got
    return "\n".join(lines), out


class _Unknown(Exception):
    pass


def _added(lines: list[str], at: int, reg: str, there) -> bool:
    """What comes after `addq %rbp, %rax` from line at on (`subq $78, %rax`, or `-78(%rax)`), as gcc writes the place of an element
    whose size is none of 1, 2, 4 and 8: puts the new offsets in. False when that is not all there is to it."""
    names = {reg} | ({reg + x for x in "dwb"} if reg[1:].isdigit() else {"e" + reg[1:], reg[1:], reg[1] + "l", reg[1:] + "l"})
    named = re.compile("%(?:" + "|".join(sorted(names)) + r")\b")
    place = re.compile(rf"(-?\d+)?\(%{reg}([,)])")
    used = False
    for i in range(at, len(lines)):
        ln = lines[i]
        if ln[:1] == "\t" and ln[1:2] in (".", "#"):
            continue
        what = re.match(r"\t(\w+)\t(.*)$", ln)
        if not what or re.match(r"j|call", what[1]):
            return used  # nothing stays in a register for longer
        if re.match(r"rep|loop|[ui]?(mul|div)\w?$", what[1]) and not (what[1].startswith("imul") and ", " in what[2]):
            return False  # it may be used in a way that is not written there
        if step := re.match(rf"\t(addq|subq)\t\$(-?\d+), %{reg}$", ln):
            to = there(int(step[2]) * (1 if step[1] == "addq" else -1))
            if used or to is None:
                return False
            lines[i] = f"\t{step[1]}\t${to if step[1] == 'addq' else -to}, %{reg}"
            return True
        if re.match(rf"\taddq\t%r\w+, %{reg}$", ln) and not named.search(ln.split(",")[0]):
            if used:
                return False
            continue  # one more index
        if on := re.match(rf"\taddq\t%{reg}, %(r\w+)$", ln):
            if on[1] == reg or not _added(lines, i + 1, on[1], there):
                return False
            used = True
            continue
        for f in place.finditer(ln):
            if there(int(f[1] or 0)) is None:
                return False
            used = True
        lines[i] = place.sub(lambda f: f"{there(int(f[1] or 0))}(%{reg}{f[2]}", ln)
        rest = place.sub("(", ln)
        if named.search(rest):  # that must be where a new value goes
            return used and re.match(r"mov|lea", what[1]) is not None and len(named.findall(rest)) == 1 and named.search(rest.rsplit(", ", 1)[-1]) is not None \
                and not rest.endswith(")")
    return False


def _function(lines: list[str], spans: list[tuple[int, int, bool]], past: bool) -> tuple[list[str], Spans] | None:
    code = [j for j, ln in enumerate(lines) if ln[:1] == "\t" and ln[1:2] not in (".", "#")]
    if not spans or len(code) < 2 or not re.match(r"\tpushq\t%rbp\b", lines[code[0]]) or not re.match(r"\tmovq\t%rsp, %rbp\b", lines[code[1]]):
        return None
    pushed = 0
    for at in code[2:]:
        if not lines[at].startswith("\tpushq\t%"):
            break
        pushed += 8
    m = _LOWER.match(lines[at])
    room = int(m[2]) if m else 0
    if not m and any(re.match(r"\tcallq?\t", lines[j]) for j in code):
        return None
    here = [(a + 16, n) for a, n, _ in spans]  # from rbp
    whole = {a + 16 for a, _, parts in spans if parts}
    low = min([-pushed - room, *(int(f[1] or 0) for j in code for f in _FRAME.finditer(lines[j]))])
    cursor, moved = low, {}
    for a, n in here:
        cursor -= ROOM + n
        cursor -= (cursor - a) % 64
        moved[a, n] = cursor
    extra = (low - cursor + 15) // 16 * 16

    def there(d: int) -> int | None:
        return next((d - a + to for (a, n), to in moved.items() if a <= d < a + n), None)

    def other(f: re.Match) -> str:
        at = int(f[1] or 0)
        d = there(at)
        if f[2] == ",":
            ends = [to + n for (a, n), to in moved.items() if a + n == at and a in whole] if past else []
            if (d is None) != (len(ends) == 1):
                raise _Unknown  # a place in some variable, counted from outside of it: which one is not known
            d = ends[0] if ends else d
        return f[0] if d is None else f"{d}(%rbp{f[2]}"

    out = list(lines)
    for j, after in zip(code, [*code[1:], None]):
        if m and j == at:
            out[j] = f"\tsubq\t${room + extra}{m[3]}"
        elif m and (u := _RAISE.match(lines[j])) and int(u[2]) == room and after is not None and lines[after].startswith("\tpopq\t"):
            out[j] = f"\taddq\t${room + extra}{u[3]}"
        elif not re.search(r", %rsp\b", lines[j]):
            try:
                out[j] = _FRAME.sub(other, out[j])
            except _Unknown:
                return None
            if j not in code[:2] and "%rbp" in _FRAME.sub("", lines[j]) and not re.match(r"\t(popq|pushq)\t%rbp$", lines[j]):
                raw = re.match(r"\taddq\t%rbp, %(r\w+)$", lines[j])
                if not raw or not _added(out, j + 1, raw[1], there):
                    return None
    return out, sorted((to - 16, n) for (_, n), to in moved.items())
