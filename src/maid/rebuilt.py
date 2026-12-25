"""A reconstruction in C, compiled and laid beside the program it was written from (for compare.py).

The C may come from a model, so it is not trusted: it is never run on the processor, only interpreted like
the sample's own code, and the compiler is given a language without a preprocessor, without includes and
without assembler. clean() passes on only what it knows to be plain C, _assembler() looks at what the compiler
wrote before it is assembled, and _place() takes nothing unusual from the object file. Inside, `sub_401000`
and `data_404040` are the program's own function and data at those addresses, and any import keeps its name,
so that one function can be checked with the rest left as it is.
"""

from __future__ import annotations

import io
import os
import re
import tempfile
import time
from dataclasses import dataclass, field

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from . import libcalls, libsigs, lockstep, procs, spread
from .binary import Section
from .names import one_line, safe_name

MAX_SOURCE = 256 << 10
MAX_OBJECT = 4 << 20  # the object file, and all it asks for in memory
MAX_NAME = 200
MAX_LAYOUT = 4096  # bytes in a struct whose gaps are looked for
_FLAGS = ["-x", "cpp-output", "-std=gnu11", "-g", "-w", "-fwrapv", "-fno-strict-aliasing",
          "-fno-delete-null-pointer-checks", "-fno-builtin", "-fno-stack-protector", "-fcf-protection=none",
          "-fno-asynchronous-unwind-tables", "-fno-jump-tables", "-fno-math-errno", "-ffp-contract=off", "-fPIC",
          "-march=x86-64", "-fdata-sections", "-ffunction-sections"]
# gcc's own additions to -O1 that would turn a loop into a library call or into vector instructions
COMPILERS = {"gcc": ["-fno-tree-vectorize", "-fno-tree-loop-distribute-patterns", "-fmax-errors=5", "-fno-diagnostics-show-caret"],
             "clang": ["-fno-vectorize", "-fno-slp-vectorize", "-ferror-limit=5", "-fno-caret-diagnostics"]}
# Stop where C gives what the source does no meaning: past the largest int, a shift by 32 or more, a bool of 2, an index
# past the end of an array, an address its type does not allow. Only compare.py asks for it, of an input that shows a
# difference: there the program's compiler was free to do anything. What the C should have asked about first (whether a
# pointer is NULL, whether it divides by zero) is not among them: such a crash is a difference.
_UNDEFINED = "-fsanitize=signed-integer-overflow,shift-exponent,bool,float-cast-overflow,bounds,unreachable,pointer-overflow,alignment,builtin"
TRAPS = {"gcc": [_UNDEFINED, "-fsanitize-undefined-trap-on-error"], "clang": [_UNDEFINED, "-fsanitize-trap=all"]}
_TARGET = {"gcc": [], "clang": ["--target=x86_64-linux-gnu"]}
PRELUDE = " ".join("""typedef signed char int8_t; typedef short int16_t; typedef int int32_t; typedef long int64_t;
typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long uint64_t;
typedef unsigned long size_t; typedef long ssize_t; typedef long ptrdiff_t; typedef long intptr_t; typedef unsigned long uintptr_t;
typedef _Bool bool; enum { false, true };""".split())
_ESCAPE = r"""\\[abefnrtv0-7x'"?\\uU]"""
_TOKEN = re.compile(rf"""(?P<blank>[ \t\n\f\v]++|//[^\n]*+|/\*[\s\S]*?\*/)|(?P<word>[A-Za-z_][A-Za-z0-9_]*+)
|(?P<number>\.?[0-9](?:[eEpP][+-]|[A-Za-z0-9_.])*+)
|(?P<text>"(?:[^"\\\x00-\x1f\x7f]|{_ESCAPE})*+"|'(?:[^'\\\x00-\x1f\x7f]|{_ESCAPE})++')
|(?!/\*|<:|:>|<%|%>|%:|\?\?)(?P<sign>[][{{}}()<>;:,.+*/%&|^!~?=-])""".replace("\n", ""))
_NOT_ASCII = re.compile(r"[^\x00-\x7f]")
_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include[ \t]*<(stdint|stddef|stdbool|inttypes|sys/types)\.h>[ \t]*$", re.M)
_GOT = (9, 41, 42)  # GOTPCREL and its relaxable forms
_REFUSED = {**dict.fromkeys(("asm", "__asm", "__asm__"), "assembler"), "_Pragma": "a pragma", "__pragma": "a pragma",
            "__declspec": "__declspec",
            **dict.fromkeys(("__FILE__", "__LINE__", "__DATE__", "__TIME__", "__TIMESTAMP__", "__COUNTER__"), "a name for where or when it is compiled")}
# What a compiler knows by itself that says the same whoever compiles it, and wherever. Not among them is what asks the compiler
# something: the line or file, what it can work out (constant_p, object_size), which processor there is, where the frame is.
_BUILTIN = {f"__builtin_{n}" for n in """va_list va_start va_arg va_end va_copy ms_va_list expect expect_with_probability unreachable trap alloca offsetof
types_compatible_p choose_expr shuffle shufflevector convertvector bswap16 bswap32 bswap64 clz clzl clzll ctz ctzl ctzll clrsb clrsbl clrsbll ffs ffsl ffsll
popcount popcountl popcountll parity parityl parityll bitreverse8 bitreverse16 bitreverse32 bitreverse64 rotateleft8 rotateleft16 rotateleft32
rotateleft64 rotateright8 rotateright16 rotateright32 rotateright64 add_overflow sub_overflow mul_overflow add_overflow_p sub_overflow_p mul_overflow_p
sadd_overflow saddl_overflow saddll_overflow uadd_overflow uaddl_overflow uaddll_overflow ssub_overflow ssubl_overflow ssubll_overflow usub_overflow
usubl_overflow usubll_overflow smul_overflow smull_overflow smulll_overflow umul_overflow umull_overflow umulll_overflow abs labs llabs memcpy memmove
memset memcmp bcmp memchr strlen strcmp strncmp strchr strrchr strcpy strncpy strcat strncat strstr strdup puts putchar printf fprintf sprintf snprintf
malloc calloc realloc free exit abort fabs fabsf sqrt sqrtf floor floorf ceil ceilf round roundf trunc truncf rint rintf fmin fminf fmax fmaxf copysign copysignf
inf inff huge_val huge_valf nan nanf isnan isinf isfinite isnormal isinf_sign signbit signbitf isgreater isgreaterequal isless islessequal islessgreater
isunordered fpclassify complex""".split()}
_ATTRIBUTE = {"__attribute__", "__attribute"}
# attribute text without strings, comments or a second level of brackets
_ARGUMENTS = re.compile(r"[ \t\n]*+\([ \t\n]*+\(((?:[A-Za-z0-9_, \t\n]|\([A-Za-z0-9_, \t\n+-]*+\))*+)\)[ \t\n]*+\)")
_HARMLESS = set("""noreturn packed aligned unused used noinline cold hot const pure malloc nonnull returns_nonnull warn_unused_result
may_alias fallthrough vector_size format""".split())
_QUOTED = re.compile(r'"(?:[^"\\\n]|\\.)*+"')
_DIRECTIVE = re.compile(r"[ \t]*+(?:[\w.$]++:[ \t]*+)*+\.(\w++)")
_WRITTEN = set("""file text data bss section p2align align balign globl global local weak type size loc string ascii asciz base64 byte value
word short long int quad octa zero skip space comm lcomm uleb128 sleb128 2byte 4byte 8byte set ident hidden internal protected
addrsig addrsig_sym popsection pushsection previous float double cfi_sections cfi_startproc cfi_endproc cfi_def_cfa_offset
cfi_def_cfa_register cfi_def_cfa cfi_offset cfi_restore cfi_remember_state cfi_restore_state cfi_escape cfi_adjust_cfa_offset""".split())
_AT = re.compile(r"^(?:sub|fcn|func|FUN|loc|data|dat|DAT|g|byte|word|dword|qword|unk|off|str|s|a|LAB|PTR)_(?:0x)?0*([0-9a-fA-F]+)$")


class Rejected(Exception):
    """The reconstruction cannot be used, with the reason in words."""


@dataclass
class Param:
    name: str
    kind: str  # pointer, signed, unsigned, bool, float, struct
    size: int
    of: str = ""  # what a pointer points to: "char" or ""


@dataclass
class Rebuilt:
    entry: int  # where the function was placed
    name: str
    params: list[Param]
    result: Param | None  # None: returns nothing
    variadic: bool
    sections: list[Section]
    blob: bytes
    externs: dict[int, str]  # address given to an import the program has no stub for -> its name
    calls: set[str] = field(default_factory=set)
    words: list[int] = field(default_factory=list)  # where the blob holds an address, 8 bytes each
    compiler: str = ""
    extra: dict[str, int] = field(default_factory=dict)  # functions of maid's own compiled with it -> where they are
    gaps: frozenset[int] = frozenset()  # how far a byte of a field may lie from one between two fields of its struct
    aligned: int = 0  # the most that a type of the source is said to be aligned to
    source: bytes = b""
    locals: dict[int, list[tuple[int, int]]] | None = None  # function -> its local variables, moved apart (spread.py); of code that was not optimised


def clean(text: str) -> str:
    """The source as the compiler gets it, or Rejected. Only what is known to be plain C passes: an attribute's text can
    reach the assembler, which reads files and can rewrite the instructions that follow."""
    if len(text) > MAX_SOURCE:
        raise Rejected(f"the source is larger than {MAX_SOURCE >> 10} KiB")
    text = _INCLUDE.sub("", text.replace("\r\n", "\n").replace("\\\n", ""))
    out: list[str] = []
    line, at, before = 1, 0, ""  # before: the token before this one, blanks and comments aside
    square = False  # whether it was a [
    while at < len(text):
        m = _TOKEN.match(text, at)
        if m is None:
            raise Rejected(f"line {line}: {_strange(text, at)}")
        t, kind, at = m[0], m.lastgroup, m.end()
        line += t.count("\n")
        if kind == "blank":
            out.append("\n" * t.count("\n") or " ")
            continue
        if kind == "word":
            if len(t) > MAX_NAME:
                raise Rejected(f"line {line}: a name longer than {MAX_NAME} letters")
            if t in _REFUSED:
                raise Rejected(f"line {line}: the source uses {_REFUSED[t]}")
            if t.startswith("__builtin_") and t not in _BUILTIN:
                raise Rejected(f"line {line}: the source uses {one_line(t, 60)}, which may mean something else to another compiler")
            if t in _ATTRIBUTE:
                t, at = _attribute(text, at, line)
                line += t.count("\n")
        elif kind == "text":
            if before.isidentifier() and before not in ("L", "u", "U", "u8") and out[-1] == before:
                out.append(" ")  # R"..." would be a raw string, which ends elsewhere
            t = _NOT_ASCII.sub(lambda c: f"\\U{ord(c[0]):08x}", t)
        if t == "[" and square:
            raise Rejected(f"line {line}: the source uses [[attributes]]")
        square, before = t == "[", t
        out.append(t)
    return "".join("((void*)0)" if t == "NULL" else t for t in out)


def _strange(text: str, at: int) -> str:
    c = text[at]
    if c == "#" or text.startswith(("%:", "??="), at):
        return ("the source uses a preprocessor line: only #include <stdint.h>, <stddef.h> and <stdbool.h> are understood; "
                "write constants out and declare the functions you call")
    if c in "\"'":
        return "a string or a character that does not end on its line, or holds a control character"
    return f"{ascii(c)} is not part of plain C" if not text.startswith("/*", at) else "a comment that does not end"


def _attribute(text: str, at: int, line: int) -> tuple[str, int]:
    """__attribute__((...)) from after the word: its text again, and where it ends."""
    m = _ARGUMENTS.match(text, at)
    if m is None:
        raise Rejected(f"line {line}: the source uses an attribute maid does not pass on")
    for name in re.findall(r"[A-Za-z_]\w*", re.sub(r"\([^()]*\)", "", m[1])):
        if name.strip("_") not in _HARMLESS:
            raise Rejected(f"line {line}: the source uses the attribute {name[:40]}, which maid does not pass on")
    return "__attribute__" + m[0], m.end()


def compile_c(text: str, compilers=("gcc", "clang"), level: str = "-O1", extra: str = "", seconds: float = 30.0,
              trap: bool = False, spans: dict[str, spread.Spans] | None = None) -> tuple[bytes, str]:
    """(object file, compiler). extra: C of maid's own, compiled with it. trap: with TRAPS. spans: move the local variables
    apart, and say in it where they are."""
    src = f"{PRELUDE}\n{clean(text)}\n{extra}\n"
    end = time.monotonic() + seconds
    with tempfile.TemporaryDirectory(prefix="maid-c-") as tmp:
        with open(os.path.join(tmp, "f.i"), "w", encoding="ascii") as fh:
            fh.write(src)

        def run(*argv: str) -> int:
            nonlocal said
            rc, said = procs.compile_c([cc, *argv], tmp, max(1.0, end - time.monotonic()))
            return rc

        for cc in compilers:
            said = ""
            flags = [f for f in _FLAGS if f != "-fwrapv"] + TRAPS[cc] if trap else _FLAGS
            rc = run(*_TARGET[cc], *flags, level, *COMPILERS[cc], "-S", "f.i", "-o", "f.s")
            if rc == 127:
                continue
            if rc == 0:
                _assembler(os.path.join(tmp, "f.s"))
                rc = run(*_TARGET[cc], "-c", "f.s", "-o", "f.o")
            if rc != 0:
                errors = [re.sub(r"^f\.i:(\d+)(?::\d+)?: (?:fatal )?error", lambda m: f"line {int(m[1]) - 1}", ln)
                          for ln in said.splitlines() if "error" in ln]
                raise Rejected(one_line(f"{cc} does not accept the source: " + "; ".join(errors[:3] or said.splitlines()[-1:]), 500))
            path = os.path.join(tmp, "f.o")
            if os.path.getsize(path) > MAX_OBJECT:
                raise Rejected("the compiled source is too large")
            with open(path, "rb") as fh:
                obj = fh.read()
            if spans is not None:
                asm = os.path.join(tmp, "f.s")
                with open(asm, encoding="latin-1", newline="") as fh:
                    apart, there = spread.apart(fh.read(), spread.places(ELFFile(io.BytesIO(obj))), cc != "gcc")
                with open(asm, "w", encoding="latin-1", newline="") as fh:
                    fh.write(apart)
                if run(*_TARGET[cc], "-c", "f.s", "-o", "f.o") == 0:
                    spans.update(there)
                    with open(path, "rb") as fh:
                        obj = fh.read()
            return obj, cc
    raise Rejected("no C compiler here: gcc or clang is needed to check a reconstruction")


def _assembler(path: str) -> None:
    """The compiler's output holds what a compiler writes and nothing else: the second check behind clean()."""
    if os.path.getsize(path) > 8 * MAX_OBJECT:
        raise Rejected("the compiled source is too large")
    with open(path, encoding="latin-1", newline="\n") as fh:
        for ln in fh:
            for part in _QUOTED.sub('""', ln).split(";"):
                m = _DIRECTIVE.match(part)
                if m is not None and m[1] not in _WRITTEN:
                    raise Rejected(f"the compiler wrote something maid does not pass to the assembler: {ascii(m[1][:40])}")


def _type(dies: dict, d) -> Param | None:
    """The type a DWARF entry names; None for void."""
    pointer = False
    for _ in range(30):
        a = d.attributes.get("DW_AT_type")
        if a is None:
            return Param("", "pointer", 8) if pointer else None
        d = dies[a.value + (d.cu.cu_offset if a.form != "DW_FORM_ref_addr" else 0)]
        size = d.attributes["DW_AT_byte_size"].value if "DW_AT_byte_size" in d.attributes else 0
        if d.tag == "DW_TAG_pointer_type":
            if pointer:
                return Param("", "pointer", 8)
            pointer = True
        elif d.tag == "DW_TAG_base_type":
            enc = d.attributes["DW_AT_encoding"].value  # 2 bool, 4 float, 5/6 signed, 7/8 unsigned, 3 complex
            if pointer:
                return Param("", "pointer", 8, "char" if size == 1 and enc in (6, 8) else "")
            return Param("", {2: "bool", 3: "struct", 4: "float", 5: "signed", 6: "signed"}.get(enc, "unsigned"), size)
        elif d.tag == "DW_TAG_enumeration_type":
            return Param("", "pointer", 8) if pointer else Param("", "unsigned", size)
        elif d.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_array_type", "DW_TAG_subroutine_type"):
            return Param("", "pointer", 8) if pointer else Param("", "struct", size)
    raise Rejected("a type nested too deep")


def _prototype(elf: ELFFile, name: str) -> tuple[list[Param], Param | None, bool]:
    """What the function takes and returns, whether it takes more. The compiler wrote it down once, or it is not used."""
    out = []
    for cu in elf.get_dwarf_info().iter_CUs():
        dies = {d.offset: d for d in cu.iter_DIEs()}
        for d in dies.values():
            if d.tag != "DW_TAG_subprogram" or "DW_AT_name" not in d.attributes or "DW_AT_declaration" in d.attributes or \
                    d.attributes["DW_AT_name"].value.decode("utf-8", "replace") != name:
                continue
            kids = list(d.iter_children())
            ps = []
            for k in kids:
                if k.tag == "DW_TAG_formal_parameter":
                    p = _type(dies, k) or Param("", "struct", 0)
                    n = k.attributes.get("DW_AT_name")
                    ps.append(Param(safe_name(n.value) if n else "", p.kind, p.size, p.of))
            out.append((ps, _type(dies, d), any(k.tag == "DW_TAG_unspecified_parameters" for k in kids)))
    if len(out) != 1:
        raise Rejected(f"what {name} takes and returns is not known: the source describes it {len(out)} times")
    ps, result, _ = out[0]
    for p in [*ps, *([result] if result else [])]:
        if p.kind != "struct" and p.size not in ((4, 8) if p.kind == "float" else (1, 2, 4, 8)):
            raise Rejected(f"{name} takes or returns a number of {8 * p.size} bits, and maid follows 64")
    return out[0]


def _gaps(elf: ELFFile) -> frozenset[int]:
    """Some structs of the source have gaps between their fields, and C says nothing of what is in those. How far
    the bytes of a field lie from those of a gap of the same struct."""
    out: dict[tuple[int, int], None] = {}  # a bit for each byte of a field, and for each of a gap
    for cu in elf.get_dwarf_info().iter_CUs():
        dies = {d.offset: d for d in cu.iter_DIEs()}
        known: dict[int, tuple[int, int] | None] = {}

        def number(d, name: str) -> int | None:
            a = d.attributes.get(name)
            return a.value if a is not None and isinstance(a.value, int) else None

        def covers(d, deep: int = 0) -> tuple[int, int] | None:
            """(size, a bit for each byte that belongs to something) of what d is the type of."""
            a = d.attributes.get("DW_AT_type")
            t = dies.get(a.value + (d.cu.cu_offset if a.form != "DW_FORM_ref_addr" else 0)) if a is not None else None
            return None if t is None or deep > 20 else whole(t, deep + 1)

        def whole(t, deep: int) -> tuple[int, int] | None:
            if t.offset not in known:
                known[t.offset] = None
                known[t.offset] = _whole(t, deep)
            return known[t.offset]

        def _whole(t, deep: int) -> tuple[int, int] | None:
            size = number(t, "DW_AT_byte_size")
            if t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
                if size is None or not 0 < size <= MAX_LAYOUT:
                    return None
                got = 0
                for m in t.iter_children():
                    if m.tag != "DW_TAG_member":
                        continue
                    bit, bits = number(m, "DW_AT_data_bit_offset"), number(m, "DW_AT_bit_size")
                    at = number(m, "DW_AT_data_member_location") or 0
                    if bits is not None:
                        if bit is None:
                            return None  # an old way of writing bit-fields down
                        inner = 0, (1 << (bit + bits + 7) // 8) - (1 << bit // 8) if 0 <= bit <= size * 8 and 0 < bits <= 128 else 0
                        at = 0
                    else:
                        inner = covers(m, deep)
                    if inner is None or not 0 <= at <= size:
                        return None
                    got |= inner[1] << at
                return size, got
            if t.tag == "DW_TAG_array_type":
                one = covers(t, deep)
                n = 1
                for k in t.iter_children():
                    if k.tag == "DW_TAG_subrange_type":
                        top, count = number(k, "DW_AT_upper_bound"), number(k, "DW_AT_count")
                        n *= count if count is not None else top + 1 if top is not None else 0
                if one is None or not 0 <= n * one[0] <= MAX_LAYOUT:
                    return None
                return n * one[0], sum(one[1] << i * one[0] for i in range(n if one[0] else 0))
            if size is not None and t.tag in ("DW_TAG_base_type", "DW_TAG_pointer_type", "DW_TAG_enumeration_type"):
                return size, (1 << min(size, 64)) - 1
            return covers(t, deep)

        for d in dies.values():
            if d.tag == "DW_TAG_structure_type" and len(out) < 200 and (got := whole(d, 0)) is not None and got[1]:
                gaps = (1 << got[0]) - 1 & ~got[1]
                if gaps:
                    out[got[1], gaps] = None
    return frozenset(d for fields, gaps in out for d in range(1 - gaps.bit_length(), fields.bit_length())
                     if (gaps << d & fields if d >= 0 else fields << -d & gaps))


_SIXTEEN = frozenset("__int128 __int128_t __uint128_t __float128 _Float128 _Float64x _Decimal128 max_align_t".split())
_BESIDE = frozenset("const volatile restrict __restrict __restrict__ unsigned signed int double long _Complex __complex__".split())  # in the same type


def _wide(text: str) -> int:
    """16 when the source has a pointer to one of the types that lie at a multiple of that by themselves (`long double`), or a
    struct or union with one inside; else 0. As the value of a variable of its own such a type asks nothing of the caller."""
    if re.search(r"\b(__)?(vector_size|mode)(__)?\s*\(", text):
        return 16
    text = re.sub(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)", " ", text)
    t = re.findall(r"[A-Za-z_]\w*|[*{}();,=\[]", re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', "0", text))
    named, inside, start = set(_SIXTEEN), [], 0
    for i, x in enumerate(t):
        if x == "{":
            inside.append(any(w in ("struct", "union") for w in t[max(0, i - 2):i]))
        elif x == "}" and inside:
            inside.pop()
        if x in "{};":
            start = i + 1
        if x not in named and not (x == "long" and "double" in t[i + 1:i + 3] and t[i + 1] in _BESIDE or x == "double" and t[i + 1:i + 2] == ["long"]):
            continue
        j = i + 1
        while j < len(t) and t[j] in _BESIDE:
            j += 1
        end = next((k for k in range(j, len(t)) if t[k] in ";{=" or t[k] == ")"), len(t))
        if t[j:j + 1] == ["*"] or True in inside or any(t[k:k + 2] == [",", "*"] for k in range(j, end)):
            return 16
        if t[start:start + 1] == ["typedef"]:
            named |= {w for w in t[j:next((k for k in range(j, len(t)) if t[k] == ";"), len(t))] if w.isidentifier()} - _BESIDE
    return 0


def _aligned(elf: ELFFile) -> int:
    return max((d.attributes["DW_AT_alignment"].value for cu in elf.get_dwarf_info().iter_CUs() for d in cu.iter_DIEs()
                if "DW_AT_alignment" in d.attributes and d.tag not in ("DW_TAG_variable", "DW_TAG_subprogram")), default=0)


def address_in(name: str) -> int | None:
    """The address a name such as sub_401000 or data_404040 stands for."""
    m = _AT.match(name)
    return int(m[1], 16) if m else None


def load(binary, target: int, text: str, name: str | None = None, compilers=("gcc", "clang"), level: str = "-O1",
         models: bool = False, seconds: float = 30.0, trap: bool = False) -> Rebuilt:
    """Compile text and place it after the program's last section. target: the function it rebuilds. models:
    put maid's own strlen and the like beside it (libcalls.models)."""
    spans: dict[str, spread.Spans] | None = {} if level == "-O0" and not trap else None
    obj, cc = compile_c(text, compilers, level, libcalls.models() if models else "", seconds, trap, spans)
    try:
        out = _place(binary, target, obj, name, cc, spans)
        out.source = text.encode("utf-8", "surrogatepass")
        out.aligned = max(out.aligned, _wide(clean(text)))
        return out
    except Rejected:
        raise
    except Exception as e:  # noqa: BLE001 - whatever a reader of object files raises on one it does not understand
        raise Rejected(one_line(f"the compiled source could not be read: {type(e).__name__}: {e}", 200)) from e


def _place(binary, target: int, obj: bytes, name: str | None, cc: str, spans: dict[str, spread.Spans] | None = None) -> Rebuilt:
    elf = ELFFile(io.BytesIO(obj))
    top = max(s.end for s in binary.sections)
    cursor = (top + 0x1FFFFF) & ~0xFFFFF
    blob, base, sections = bytearray(), {}, []
    for idx, s in enumerate(elf.iter_sections()):
        flags = s["sh_flags"]
        if not flags & 2 or s["sh_size"] == 0 or s.name.startswith((".note", ".eh_frame")):
            continue
        if flags & 0x800:
            raise Rejected("the compiled source holds a compressed section")
        if len(blob) + s["sh_size"] > MAX_OBJECT:
            raise Rejected("the source reserves too much memory")
        if flags & 1 and not s.name.startswith(".data.rel.ro"):
            raise Rejected("the source keeps variables of its own between calls: name the program's own data instead, "
                           "as in `extern int data_404040;`")
        align = max(int(s["sh_addralign"] or 1), 16)
        cursor = (cursor + align - 1) // align * align
        blob += bytes(-len(blob) % 16)
        base[idx] = cursor
        code = bool(flags & 4)
        sections.append((Section(".rebuilt" + s.name, cursor, s["sh_size"], len(blob), "AX" if code else "AS" if flags & 0x20 and s["sh_entsize"] == 1 else "A", code,
                                 False), s))
        blob += s.data() if s["sh_type"] != "SHT_NOBITS" else bytes(s["sh_size"])
        cursor += s["sh_size"] + 64  # an address just past the end of one is in no other
    table = elf.get_section_by_name(".symtab")
    if table is None:
        raise Rejected("the source defines nothing")
    if any(s["st_info"]["type"] not in ("STT_NOTYPE", "STT_OBJECT", "STT_FUNC", "STT_SECTION", "STT_FILE") for s in table.iter_symbols()):
        raise Rejected("the source defines a function or a variable of a kind maid does not place")
    funcs = {s.name: base[s["st_shndx"]] + s["st_value"] for s in table.iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] in base}
    own = {n[len(libcalls.MODEL_PREFIX):]: funcs.pop(n) for n in list(funcs) if n.startswith(libcalls.MODEL_PREFIX)}
    entry_name = _which(binary, target, funcs, name, {s.name for s in table.iter_symbols() if s["st_info"]["bind"] == "STB_GLOBAL"})
    plt = {n.split("@")[0]: a for a, n in sorted(binary.plt_names().items(), reverse=True)}
    known: dict[str, set[int]] = {}  # two static functions may share a name
    for a, (n, _) in [*binary.symbols.items(), *getattr(binary, "data_symbols", {}).items()]:
        known.setdefault(n, set()).add(a)
    copied = getattr(binary, "copied", ())  # stdout and its like, which the program has at a place of its own
    for a in copied:
        known.setdefault(binary.got_names[a].split("@")[0], set()).add(a)
    externs: dict[int, str] = {}
    called: set[str] = set()

    def outside(n: str) -> int:
        """Where a name the source does not define lives."""
        called.add(n)
        a = plt.get(n)
        if a is None and len(known.get(n, ())) > 1:
            raise Rejected(f"the program has {len(known[n])} things named {n}: say which with sub_<address> or data_<address>")
        if a is None:
            a = next(iter(known.get(n, ())), None)
        if a is None and (at := address_in(n)) is not None and binary.section_for(at) is not None:
            a = at
        if a is None and (n in binary.imports or libsigs.takes(n)[0] is not None or n in lockstep.FLOATS):
            a = next((k for k, v in externs.items() if v == n), None)
            if a is None:
                a = cursor + 0x1000 + 16 * len(externs)
                externs[a] = n
        if a is None:
            raise Rejected(f"the source uses {n}, which the program neither defines nor imports: call the program's functions "
                           "sub_<address> and its data data_<address>")
        if a == target:
            raise Rejected(f"the source calls {n}, the function it is meant to rebuild: that would compare it with itself")
        return a

    got: dict[int, int] = {}  # address -> slot
    slots = bytearray()
    slot_base = cursor + 0x800 & ~0xF
    theirs = {n.split("@")[0]: a for a, n in binary.got_names.items() if a not in copied}  # the program's own slots for what it imports
    fixes = []
    for rs in elf.iter_sections():
        if not isinstance(rs, RelocationSection) or rs["sh_info"] not in base:
            continue
        sec = next(p for p, s in sections if p.addr == base[rs["sh_info"]])
        for r in rs.iter_relocations():
            sym = table.get_symbol(r["r_info_sym"])
            shndx = sym["st_shndx"]
            if shndx == "SHN_UNDEF" and r["r_info_type"] in _GOT and sym.name in theirs:
                fixes.append((sec.offset + r["r_offset"], sec.addr + r["r_offset"], 2, theirs[sym.name], r["r_addend"]))
                called.add(sym.name)
                continue
            if shndx == "SHN_UNDEF":
                at = outside(sym.name)
            elif shndx in base:
                at = base[shndx] + sym["st_value"]
            else:
                raise Rejected(f"the source needs {sym.name or shndx}, which maid does not place")
            fixes.append((sec.offset + r["r_offset"], sec.addr + r["r_offset"], r["r_info_type"], at, r["r_addend"]))
    for off, place, kind, at, add in fixes:
        n = 4
        if kind in (2, 4):  # PC32, PLT32
            v = at + add - place
        elif kind in _GOT:
            slot = got.get(at)
            if slot is None:
                slot = got[at] = slot_base + len(slots)
                slots += at.to_bytes(8, "little")
            v = slot + add - place
        elif kind == 1:  # 64
            v, n = at + add, 8
        elif kind in (10, 11):  # 32, 32S
            if binary.sections[0].addr < 0x10000:
                raise Rejected("the compiler uses fixed addresses in a program that has none")
            v = at + add
        else:
            raise Rejected(f"the compiler asks for relocation type {kind}, which maid does not place")
        if n == 4 and not -(1 << 31) <= v < 1 << 32:
            raise Rejected("the program is too large for its reconstruction to be placed near it")
        blob[off:off + n] = (v & ((1 << 8 * n) - 1)).to_bytes(n, "little")
    placed = [p for p, _ in sections]
    words = [off for off, _, kind, _, _ in fixes if kind == 1] + [len(blob) + k for k in range(0, len(slots), 8)]
    if slots:
        if len(slots) > 0x700:
            raise Rejected("the source uses too many of the program's names")
        placed.append(Section(".rebuilt.got", slot_base, len(slots), len(blob), "A", False, False))
        blob += slots
    params, result, variadic = _prototype(elf, entry_name)
    where = {s["st_value"] + base[s["st_shndx"]]: s.name for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] in base}
    return Rebuilt(funcs[entry_name], entry_name, params, result, variadic, placed, bytes(blob), externs, called, words, cc, own,
                   _gaps(elf), _aligned(elf), locals=None if spans is None else {a: spans.get(n, []) for a, n in where.items()})


def _which(binary, target: int, funcs: dict[str, int], name: str | None, exported: set[str]) -> str:
    """The function of the source that rebuilds the one at target."""
    own = binary.symbols.get(target, ("", 0))[0]
    if name:
        if name not in funcs:
            raise Rejected(f"the source defines no function {name}")
        return name
    at = [n for n in funcs if n == own or address_in(n) == target]
    out = at or [n for n in funcs if n in exported]
    others = {n for a, (n, _) in binary.symbols.items() if a != target}
    if len(out) == 1 and not at and (out[0] in others or address_in(out[0]) is not None):
        raise Rejected(f"the source defines {out[0]}, which is another function of the program: say with --name that it rebuilds "
                       f"{target:#x}")
    if len(out) != 1:
        raise Rejected("the source defines " + (f"{len(out)} functions" if out else "no function") + f": name the one that rebuilds "
                       f"{target:#x} sub_{target:x}, or say which it is with --name")
    return out[0]
