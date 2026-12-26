"""The model of x86 behind compare.py, held against the processor: small assembler functions, each around one
instruction, are run here and interpreted on the same numbers. The two readings inside maid check each other; this
checks both."""

import ctypes
import math
import random
import struct
import subprocess

import pytest

from conftest import CC
from maid import compare, lockstep, rebuilt
from maid.binary import open_binary

pytestmark = pytest.mark.skipif(__import__("platform").machine() not in ("x86_64", "AMD64"), reason="runs x86 code")

REG = {8: ("al", "sil", "dl", "cl", "dil"), 16: ("ax", "si", "dx", "cx", "di"), 32: ("eax", "esi", "edx", "ecx", "edi"),
       64: ("rax", "rsi", "rdx", "rcx", "rdi")}
SPECIAL = [0, 1, 2, 3, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 1 << 32, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
FLOATS = [0.0, -0.0, 1.0, -1.0, 1.5, -2.25, 0.1, 1e10, -1e10, 2147483647.5, -2147483649.0, 1e300, 1e-300, 3e38, 1e-40, math.inf, -math.inf, 16777217.0]


def whole() -> dict[str, tuple[str, str]]:
    """name -> (assembler, the flags it leaves defined). The number is left in rax; rcx is the third argument."""
    out = {}
    for w, (a, b, _, c, d) in REG.items():
        for op in ("add", "sub", "and", "or", "xor", "cmp", "test"):
            out[f"{op}{w}"] = f"mov rax, rdi; {op} {a}, {b}", "cozs"
        for op in ("adc", "sbb"):
            out[f"{op}{w}"] = f"mov rax, rdi; bt ecx, 0; {op} {a}, {b}", "cozs"
        for op in ("inc", "dec"):
            out[f"{op}{w}"] = f"mov rax, rdi; {op} {a}", "ozs"
        out[f"neg{w}"], out[f"not{w}"] = (f"mov rax, rdi; neg {a}", "cozs"), (f"mov rax, rdi; not {a}", "")
        for op in ("shl", "shr", "sar"):
            out[f"{op}{w}"] = f"mov rax, rdi; and ecx, {w - 1}; or ecx, 1; {op} {a}, cl", "czs"
            out[f"{op}{w}by0"] = f"mov rax, rdi; xor ecx, ecx; cmp edi, esi; {op} {a}, cl", "czs"
            out[f"{op}{w}one"] = f"mov rax, rdi; {op} {a}, 1", "cozs"
        for op in ("rol", "ror"):
            out[f"{op}{w}"] = f"mov rax, rdi; {op} {a}, cl", ""
            out[f"{op}{w}five"] = f"mov rax, rdi; {op} {a}, 5", ""
        out[f"xchg{w}"] = f"mov rax, rdi; xchg {a}, {b}; shl rsi, 1; add rax, rsi", ""
        if w == 8:
            out["mul8"], out["imul8"] = ("mov rax, rdi; mul sil", ""), ("mov rax, rdi; imul sil", "")
            continue
        for op in ("bt", "bts", "btr", "btc"):
            out[f"{op}{w}"] = f"mov rax, rdi; {op} {a}, {b}", "c"
            out[f"{op}{w}nine"] = f"mov rax, rdi; {op} {a}, 9", "c"
        out[f"imul{w}"] = f"mov rax, rdi; imul {a}, {b}", "co"
        out[f"imul{w}k"] = f"mov rax, rdi; imul {a}, {b}, 100", "co"
        for k, half in (("low", ""), ("high", "; mov rax, rdx")):
            out[f"mul{w}{k}"] = f"mov rax, rdi; xor edx, edx; mul {b}{half}", ""
            out[f"onemul{w}{k}"] = f"mov rax, rdi; xor edx, edx; imul {b}{half}", ""
        for cc in "o no b ae e ne be a s ns l ge le g".split():
            out[f"cmov{cc}{w}"] = f"mov rax, rdi; cmp {d}, {b}; cmov{cc} {a}, {c}", ""
        if w < 32:
            continue
        for op in ("bsf", "bsr"):
            out[f"{op}{w}"] = f"xor eax, eax; or {d}, 8; {op} {a}, {d}", ""
        for op, flag in (("tzcnt", "bmi1"), ("lzcnt", "abm"), ("popcnt", "popcnt")):
            if flag in CPU:
                out[f"{op}{w}"] = f"xor eax, eax; {op} {a}, {d}", "" if op == "popcnt" else "cz"
        out[f"bswap{w}"] = f"mov rax, rdi; bswap {a}", ""
        for op in ("shld", "shrd"):
            out[f"{op}{w}"] = f"mov rax, rdi; {op} {a}, {b}, cl", ""
            out[f"{op}{w}by7"] = f"mov rax, rdi; {op} {a}, {b}, 7", "czs"
        for k, half in (("quotient", ""), ("rest", "; mov rax, rdx")):
            out[f"div{w}{k}"] = f"mov rax, rdi; xor edx, edx; or {b}, 1; div {b}{half}", ""
            sign = "cdq" if w == 32 else "cqo"
            out[f"idiv{w}{k}"] = f"mov rax, rdi; and {b}, 0x7fffffff; or {b}, 1; {sign}; idiv {b}{half}", ""
    for n, s in {"cdqe": "mov rax, rdi; cdqe", "cwde": "mov rax, rdi; cwde", "cbw": "mov rax, rdi; cbw", "movsx": "movsx eax, dil",
                 "movsxw": "movsx rax, di", "movsxd": "movsxd rax, edi", "movzx": "movzx eax, dil", "high": "mov rax, rdi; mov ah, dl",
                 "high2": "mov rax, rdi; movzx eax, ah", "lea": "lea rax, [rdi + rsi * 4 + 0x1234]", "lea32": "lea eax, [rdi + rsi * 8 - 7]",
                 "clc": "mov rax, rdi; stc; cmc; adc rax, rsi", "push": "push rdi; push rsi; pop rax; pop rcx; xor rax, rcx",
                 "leave": "push rbp; mov rbp, rsp; sub rsp, 64; mov [rsp + 8], rdi; mov rax, [rbp - 56]; leave",
                 "stos": "sub rsp, 40; mov rdx, rdi; mov rdi, rsp; mov rax, rsi; mov ecx, 4; rep stosq; mov rax, [rsp + 24]; add rsp, 40",
                 "movs": "sub rsp, 40; mov [rsp], rdi; mov rdi, rsp; mov rsi, rsp; add rdi, 8; movsq; mov rax, [rsp + 8]; add rsp, 40",
                 }.items():
        out[n] = s, ""
    return out


def packed() -> dict[str, tuple[str, str]]:
    """The same for the 16-byte registers: xmm0 is made of the first two numbers, xmm1 of the third and the first."""
    ops = """paddb paddw paddd paddq psubb psubw psubd psubq pmullw pmuludq pcmpeqb pcmpeqw pcmpeqd pcmpgtb pcmpgtw pcmpgtd pminub pmaxub pminsw
             pmaxsw pand por pxor pandn andps andpd orps orpd xorps xorpd andnps andnpd punpcklbw punpcklwd punpckldq punpcklqdq punpckhbw punpckhwd
             punpckhdq punpckhqdq unpcklps unpckhps unpcklpd unpckhpd movhlps movlhps movaps movapd movdqa movups movupd movdqu movss movsd movq""".split()
    use = {op: f"{op} xmm0, xmm1" for op in ops}
    for op in "psllw pslld psllq psrlw psrld psrlq psraw psrad pslldq psrldq".split():
        use |= {f"{op}{k}": f"{op} xmm0, {k}" for k in (0, 3, 15, 40)}
    for op in ("pshufd", "pshuflw", "pshufhw", "shufps", "shufpd"):
        use |= {f"{op}{k}": f"{op} xmm0, xmm1, {k}" for k in (0x1B, 0xE4, 0x4E, 2)}
    for op in ("movhps", "movlps", "movhpd", "movlpd", "movsd", "movss", "movdqu", "paddd", "movq", "movd"):
        use[f"{op}_load"] = f"mov [rsp - 24], rdx; mov [rsp - 16], rdi; {op} xmm0, [rsp - 24]"
    for op in ("movhps", "movlps", "movhpd", "movlpd", "movsd", "movss", "movdqu", "movq", "movd"):
        use[f"{op}_store"] = f"mov [rsp - 24], rdx; mov [rsp - 16], rdi; {op} [rsp - 24], xmm0; movdqu xmm0, [rsp - 24]"
    first = "movq xmm0, rdi; movq xmm1, rsi; punpcklqdq xmm0, xmm1; movq xmm1, rdx; movq xmm2, rdi; punpcklqdq xmm1, xmm2"
    out = {}
    for n, s in use.items():
        out[f"{n}_low"] = f"{first}; {s}; movq rax, xmm0", ""
        out[f"{n}_high"] = f"{first}; {s}; punpckhqdq xmm0, xmm0; movq rax, xmm0", ""
    out |= {op: (f"{first}; {op} eax, xmm0", "") for op in ("pmovmskb", "movmskps", "movmskpd")}
    return out


def reals() -> dict[str, tuple[str, str]]:
    """Floating point; the numbers are the bits of a double or a float, or whole."""
    two = "movq xmm0, rdi; movq xmm1, rsi"
    out = {f"{op}{t}": (f"{two}; {op}{t} xmm0, xmm1; movq rax, xmm0", "") for op in "add sub mul div min max".split() for t in ("sd", "ss")}
    out |= {f"sqrt{t}": (f"{two}; and rdi, rsi; sqrt{t} xmm0, xmm1; movq rax, xmm0", "") for t in ("sd", "ss")}
    out |= {f"{op}{t}": (f"{two}; xor eax, eax; {op}{t} xmm0, xmm1", "cz") for op in ("ucomi", "comi") for t in ("sd", "ss")}
    for r, e in (("eax", "edi"), ("rax", "rdi")):
        for t in ("sd", "ss"):
            out[f"cvtt{t}2si_{r}"], out[f"cvt{t}2si_{r}"] = (f"{two}; cvtt{t}2si {r}, xmm0", ""), (f"{two}; cvt{t}2si {r}, xmm0", "")
            out[f"cvtsi2{t}_{e}"] = f"{two}; cvtsi2{t} xmm0, {e}; movq rax, xmm0", ""
    out["cvtss2sd"], out["cvtsd2ss"] = (f"{two}; cvtss2sd xmm0, xmm0; movq rax, xmm0", ""), (f"{two}; cvtsd2ss xmm0, xmm0; movq rax, xmm0", "")
    return out


try:
    CPU = set(next(ln for ln in open("/proc/cpuinfo") if ln.startswith("flags")).split())
except (OSError, StopIteration):
    CPU = set()
CASES = {"whole": whole, "packed": packed, "reals": reals}


class Both:
    """The functions as a library loaded here, and as a program maid interprets."""

    def __init__(self, folder, cases: dict[str, tuple[str, str]]):
        asm = [".intel_syntax noprefix", ".text"]
        self.names = []
        for n, (s, flags) in cases.items():
            for tail, end in [("", ""), *((f"_{f}f", f"; set{f} al; movzx eax, al") for f in flags)]:
                self.names.append(n + tail)
                asm += [f".globl t_{n}{tail}", f".type t_{n}{tail}, @function", f"t_{n}{tail}:", "mov rcx, rdx",
                        *(s + end).split("; "), "ret", f".size t_{n}{tail}, .-t_{n}{tail}"]
        (folder / "t.s").write_text("\n".join([*asm, '.section .note.GNU-stack,"",@progbits', ""]))
        subprocess.run([CC, "-shared", "-nostdlib", "-o", str(folder / "t.so"), str(folder / "t.s")], check=True)
        self.lib = ctypes.CDLL(str(folder / "t.so"))
        self.b = open_binary(str(folder / "t.so"))
        self.at = {n: (a, a + size) for a, (n, size) in self.b.symbols.items()}

    def here(self, name: str, args: list[int]) -> int:
        f = getattr(self.lib, "t_" + name)
        f.restype, f.argtypes = ctypes.c_uint64, [ctypes.c_uint64] * 3
        return f(*args)

    def ours(self, name: str):
        lo, hi = self.at["t_" + name]
        word = [rebuilt.Param("", "unsigned", 8) for _ in range(3)]
        c = compare.Comparison(self.b, lo, hi, rebuilt.Rebuilt(lo, name, word, word[0], False, [], b"", {}))

        def run(args: list[int]) -> int:
            w, a, _ = c.pair(lockstep.Input(0, dict(zip(("rdi0", "rsi0", "rdx0"), args))))
            assert a.how == "returned", (name, a.how, a.why)
            return w.ev(a.result)
        return run


@pytest.mark.parametrize("kind", CASES)
def test_each_instruction_does_what_the_processor_does(kind, tmp_path):
    both, rng = Both(tmp_path, CASES[kind]()), random.Random(kind)

    def number() -> int:
        if kind == "reals" and rng.random() < .8:
            x = rng.choice(FLOATS) if rng.random() < .7 else rng.uniform(-1e6, 1e6)
            single = struct.pack("<f", x) if abs(x) < 3.4e38 or math.isinf(x) else b"\0" * 4
            return int.from_bytes(struct.pack("<d", x) if rng.random() < .5 else single + bytes(4), "little")
        return rng.choice(SPECIAL) if rng.random() < .5 else rng.getrandbits(64)

    for name in both.names:
        run = both.ours(name)
        for _ in range(12):
            args = [number() for _ in range(3)]
            want, got = both.here(name, args), run(args)
            if kind == "reals" and want != got and _nan(want) and _nan(got):
                continue  # which NaN is not modelled, and a difference that hangs on one is not reported
            assert got == want, f"{name} of {[hex(a) for a in args]}: {got:#x}, and the processor says {want:#x}"


def _nan(v: int) -> bool:
    return v & (1 << 63) - 1 > 0x7FF << 52 or v & 0x7FFF_FFFF > 0xFF << 23


def test_two_readings_that_disagree_stop_the_run(tmp_path, monkeypatch):
    """A fault in either reading must not end in a verdict."""
    both = Both(tmp_path, {"add64": whole()["add64"]})
    real = lockstep.DO[lockstep.ix.Mnemonic.ADD]

    def wrong(r, ins):
        out = real(r, ins)
        full = lockstep.ix.Register.RAX
        r.regs["rax"] = lockstep.sx.add(r.regs["rax"], lockstep.C(1, 64))
        r.wrote.append((full, "rax"))
        return out
    monkeypatch.setitem(lockstep.DO, lockstep.ix.Mnemonic.ADD, wrong)
    with pytest.raises(AssertionError, match="the two readings of add"):
        both.ours("add64")([1, 2, 3])
