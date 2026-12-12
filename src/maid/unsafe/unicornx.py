"""Unicorn (QEMU's C) as a second engine for --emulate, with memory safety off (unsafe/__init__.py).

maid's interpreter (emulate.py) stops on instructions it does not model: most of SSE, x87, AVX,
and indirect jumps. Where it stops on one of those, tools.py runs the same span again here, under
the same rules as far as Unicorn lets maid state them:

- the same memory: the file's sections (file bytes, zeros past them), a 16 MiB stack at the same
  address, nothing else; any other address stops the run;
- no system: syscall, sysenter, int and every interrupt stop the run; so does reaching an
  import, a PLT stub or anything outside the file's executable sections;
- the same caps: instructions, bytes written, seconds; registers start at zero.

What differs: Unicorn executes the sample's instructions on QEMU's translated code in this
process, and its decoder and translator are C. That is the risk the switch names.
"""

from __future__ import annotations

import re
import time

PAGE = 4096
STOPS = ("is not modelled", "not followed", "operand kind", "cannot write operand", "segment address")


def wanted(reason: str) -> bool:
    """Did maid's interpreter stop on something Unicorn may get past?"""
    return any(s in reason for s in STOPS)


def run_from(binary, start: int, stop_at: int, limits=None):
    import unicorn as uc
    from unicorn import x86_const as x

    from ..emulate import Limits, Result

    lim = limits or Limits()
    bits = binary.bitness
    mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if bits == 64 else uc.UC_MODE_32)
    stack_top = 0x7FFF_0000_0000 if bits == 64 else 0x7FF0_0000
    stack_lo = stack_top - (16 << 20)
    sp0 = stack_top - (4 << 20)
    sentinel = stack_top + 0x1000

    # memory: every page a section touches, then the file bytes over zeros
    pages = set()
    for s in binary.sections:
        if s.size:
            pages.update(range(s.addr // PAGE, (s.addr + s.size - 1) // PAGE + 1))
    for pn in sorted(pages):
        mu.mem_map(pn * PAGE, PAGE)
    original: dict[int, bytes] = {}
    for s in binary.sections:
        if s.size and not s.nobits:
            data = binary.read(s.addr, s.size)
            mu.mem_write(s.addr, data)
    for pn in pages:
        original[pn] = bytes(mu.mem_read(pn * PAGE, PAGE))
    mu.mem_map(stack_lo, stack_top - stack_lo)
    word = bits // 8
    mu.mem_write(sp0, sentinel.to_bytes(word, "little"))
    sp = x.UC_X86_REG_RSP if bits == 64 else x.UC_X86_REG_ESP
    mu.reg_write(sp, sp0)
    # the start maid's interpreter gives: a zeroed thread block where reads through fs and gs land
    # (the stack canary reads 0), and for Go its stand-in goroutine g and the register that holds it
    from ..emulate import Machine
    m = Machine(binary)
    tls = stack_top + 0x10000 if not m.go else m.g_page
    if m.go:
        mu.mem_map(m.g_page, PAGE)
        mu.mem_write(m.g_page, bytes(m.pages[m.g_page // PAGE]))
        if bits == 64:
            mu.reg_write(x.UC_X86_REG_R14, m.g_addr)
    else:
        mu.mem_map(tls, PAGE)
    if bits == 64:
        base = m.g_addr if m.go else tls
        mu.reg_write(x.UC_X86_REG_FS_BASE, base)
        mu.reg_write(x.UC_X86_REG_GS_BASE, base)

    code = [(s.addr, s.addr + s.size) for s in binary.sections if s.exec and not s.nobits
            and not s.name.startswith((".plt", ".idata")) and not binary.is_stub_section(s)]
    extern = set(getattr(binary, "plt_names", lambda: {})() or {})
    state = {"n": 0, "reason": "", "reached": False, "written": 0, "dirty": set()}
    deadline = time.monotonic() + lim.seconds

    def stop(why):
        if not state["reason"]:
            state["reason"] = why
        mu.emu_stop()

    def on_code(_mu, addr, size, _):
        if addr == stop_at:
            state["reached"] = True
            return stop(f"reached {stop_at:#x}")
        if addr in extern or not any(lo <= addr < hi for lo, hi in code):
            return stop(f"left the file's own code at {addr:#x}: imports are not modelled")
        state["n"] += 1
        if state["n"] > lim.insns:
            return stop(f"ran {lim.insns} instructions without reaching {stop_at:#x}")
        if state["n"] & 4095 == 0 and time.monotonic() > deadline:
            return stop(f"took longer than {lim.seconds:g} s")

    def on_write(_mu, _access, addr, size, _value, _):
        state["written"] += size
        if state["written"] > lim.write_bytes:
            return stop(f"wrote more than {lim.write_bytes} bytes")
        state["dirty"].update(range(addr // PAGE, (addr + size - 1) // PAGE + 1))

    def on_bad(_mu, access, addr, *_):
        stop(f"touched memory outside the file's sections at {addr:#x}")
        return False

    def on_intr(_mu, intno, _):
        stop(f"interrupt {intno} would reach the system: not modelled")

    def on_syscall(_mu, _):
        stop("syscall would reach the system: not modelled")

    mu.hook_add(uc.UC_HOOK_CODE, on_code)
    mu.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)
    mu.hook_add(uc.UC_HOOK_MEM_UNMAPPED | uc.UC_HOOK_MEM_FETCH_PROT, on_bad)
    mu.hook_add(uc.UC_HOOK_INTR, on_intr)
    if bits == 64:
        mu.hook_add(uc.UC_HOOK_INSN, on_syscall, None, 1, 0, x.UC_X86_INS_SYSCALL)
    try:
        mu.emu_start(start, sentinel, timeout=int(lim.seconds * 1_000_000))
        if not state["reason"]:
            state["reason"] = "returned from the function it started in"
    except uc.UcError as e:
        if not state["reason"]:
            state["reason"] = f"Unicorn stopped: {e}"

    secs, stack = [], []
    for pn in sorted(state["dirty"]):
        if pn in original:
            back, dst = original[pn], secs
        elif stack_lo // PAGE <= pn < stack_top // PAGE:
            back, dst = bytes(PAGE), stack
        else:
            continue
        now = bytes(mu.mem_read(pn * PAGE, PAGE))
        diff = (int.from_bytes(now, "little") ^ int.from_bytes(back, "little")).to_bytes(PAGE, "little")
        for m in re.finditer(rb"[^\x00]+", diff):  # runs that differ from the file (or the zeroed stack)
            a = pn * PAGE + m.start()
            if dst and dst[-1][0] + len(dst[-1][1]) == a:
                dst[-1] = (dst[-1][0], dst[-1][1] + now[m.start():m.end()])
            else:
                dst.append((a, now[m.start():m.end()]))
    return Result(start, stop_at, "Unicorn: " + state["reason"], state["reached"], state["n"], secs, stack, [],
                  state["written"])
