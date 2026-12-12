"""Name a function that hashes API names, and resolve its constants, by running it (emulation on only).

Loaders that resolve imports by hash (VX-API's GetProcAddressDjb2 and friends, Metasploit's block_api,
Lumma) carry a small function that turns a name into a 32-bit value. apihash.py recognises the values of
the common algorithms from a table; this module computes them from the program's own code instead, so
a variant with an unusual seed or step is covered and the identification is a computed fact rather
than a table match:

- `run_on` calls the function once in maid's confined interpreter (emulate.py: Python, on a copy of
  the file's bytes, no system calls or imports) with a name in the argument registers and on the stack,
  and reads the 32-bit return value;
- `identify` runs it on a few probe names and compares the results with every algorithm apihash.py
  knows (over the exact, lower- and upper-case name); all probes must agree;
- `resolve` runs it over the export names of data/winapi.json until the wanted constants are found or
  a time budget runs out.

Everything here needs `maid run --emulate`, as decode.emulate does.
"""

from __future__ import annotations

import time

import iced_x86 as ix

from . import apihash, emulate

M32 = 0xFFFFFFFF
PROBES = ("LoadLibraryA", "GetProcAddress", "VirtualAlloc", "NtProtectVirtualMemory")
LIMITS = emulate.Limits(insns=20_000, write_bytes=1 << 16, depth=3, seconds=0.5)


def run_on(binary, lo: int, name: str, wide: bool = False) -> int | None:
    """The 32-bit value the function at lo returns for name, or None when the run did not return."""
    m = emulate.Machine(binary, LIMITS)
    raw = name.encode("utf-16-le") + b"\0\0" if wide else name.encode() + b"\0"
    buf = m.sp0 + 0x10000  # above the run's frame: the callee's stack grows away from it
    m.write(buf, raw + b"\0" * 8)
    n = len(name)
    if binary.bitness == 64:  # Windows x64 (rcx, rdx) and System V (rdi, rsi) at once
        for r, v in ((ix.Register.RCX, buf), (ix.Register.RDI, buf), (ix.Register.RDX, n), (ix.Register.RSI, n)):
            m.set_reg(r, v)
    else:  # cdecl / stdcall on the stack, fastcall in ecx/edx
        m.write(m.sp0, buf.to_bytes(4, "little") + n.to_bytes(4, "little"))
        m.set_reg(ix.Register.ECX, buf)
        m.set_reg(ix.Register.EDX, n)
    r = m.run(lo, -1)
    if "returned" not in r.reason:
        return None
    return m.get_reg(ix.Register.EAX) & M32


def _forms(name: str) -> dict[str, bytes]:
    return {"exact": name.encode(), "lower": name.lower().encode(), "upper": name.upper().encode()}


def identify(binary, lo: int) -> tuple[str | None, bool, dict[str, int]]:
    """(algorithm or None, wide, {probe: value}). The algorithm names a form too ("djb2 (lower)") and is
    given only when every probe agrees; wide tells whether the names were passed as UTF-16."""
    for wide in (False, True):
        got = {p: run_on(binary, lo, p, wide) for p in PROBES}
        if any(v is None for v in got.values()) or len(set(got.values())) < len(PROBES):
            continue  # did not return, or not a hash of its input
        for alg, fn in apihash.HASHES.items():
            if alg == "ror13-utf16":
                continue
            for form in ("exact", "lower", "upper"):
                if all(fn(_forms(p)[form]) == v for p, v in got.items()):
                    return f"{alg} ({form})" if form != "exact" else alg, wide, got
        return None, wide, got
    return None, False, {}


def resolve(binary, lo: int, wanted: set[int], wide: bool = False, budget: float = 30.0) -> dict[int, str]:
    """Constant -> export name, by running the function over the export list until every wanted constant
    is found or the budget (seconds) runs out."""
    out: dict[int, str] = {}
    left = {v & M32 for v in wanted}
    stop = time.monotonic() + budget
    seen: set[str] = set()
    for _dll, names in sorted(apihash.export_names().items()):
        for name in names:
            if not left or time.monotonic() > stop:
                return out
            if name in seen:
                continue
            seen.add(name)
            v = run_on(binary, lo, name, wide)
            if v in left:
                out[v] = name
                left.discard(v)
    return out
