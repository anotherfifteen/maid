"""Holds each computed contract (maid's contracts.py) against the function itself, run in an emulator.

    python bench/emucheck.py FILE [--shown [SPEC.json]] [--runs 12] [--only 0x1720] [-v] [--out FILE.json]

It ends with status 1 when a line was decided wrong. Meant for builds of source you trust: an emulator is no
sandbox, though nothing of the file runs on this machine's processor.

The contract's facts say, in maid's own terms: this call or write happens only on ways that passed these branch
conditions; it writes this value to this address; the call gets these arguments; the function returns one of
these values. Each term is something a run shows: a register at a block's start (?rax~0x1508), the value an
instruction loaded ([0x4fe8]@0x1008), a call's result (ret@0x1014), a register at the entry (rdi0). The
function is run in Unicorn on made-up arguments and memory, library functions answer with made-up results, and
every fact the run reaches is compared with what the run did. Nothing of the program runs on this machine's
processor; only the one function is emulated.

A fact counts as wrong only where the run decides it: a term the run does not show (a value maid itself calls
unknown) leaves the fact open. Kinds of disagreement:
  cond     the fact's instruction ran while a condition listed as needed was false, and it was false every time
           its branch ran (a condition the run cannot decide leaves the fact open)
  addr     a write went to another address than stated
  value    a write stored another value than stated
  arg      a call got another argument than stated
  result   the function returned a value that none of its listed results allows (contract says nothing is left out)
  option   an option line says "with -x" (or "not with -x") and the instruction ran in the other state
  def      a named value (v1 is 0, then each time round v1 + 1) came to its block from one way with a value
           that its line does not give for that way
  tally    a result said to be a count or a sum over the times round a loop was another number, or there were more or
           fewer times round than its line says
  first    a result said to be the first of its kind, and an earlier time round met the same conditions
"""
from __future__ import annotations

import argparse
import collections
import gc
import json
import os
import random
import re
import sys
import time
import zlib

import iced_x86 as ix
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_WRITE_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED, UC_MODE_64, UC_PROT_ALL, Uc, UcError)
from unicorn import x86_const as U

from maid import contracts, libsigs, outside
from maid import symex as sx
from maid.binary import open_binary
from maid.dataflow import In, Ways

PAGE = 0x1000
FAKE = 0x6F00_0000_0000  # made-up addresses of imported functions: a page of `ret`
MAGIC = 0x6E00_0000_0000  # where the function under test returns to
STACK = 0x7E00_0000_0000
ARENA = 0x5000_0000_0000
ARENA_SIZE = 0x40_0000
STACK_SIZE = 0x20_0000
REG = {n: getattr(U, "UC_X86_REG_" + n.upper()) for n in
       "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip".split()}
_kept = 0


def release(uc) -> None:
    """Gives an emulator's memory back now. Each one reserves about a gigabyte of address space, and the binding
    frees it only when the object is collected. The object is part of a cycle of the binding's own, so dropping
    the last name for it does not do that: some twenty runs later a process with a limit on its memory (maid's
    command line sets one, cli.py limit_memory) cannot reserve the next, and the emulator stops the process."""
    global _kept
    done = getattr(uc, "_Uc__finalizer", None)  # the binding's own weakref.finalize: it runs once, here or at collection
    if done is not None:
        done()
        return
    _kept += 1
    if _kept >= 4:  # a binding that frees another way: collect before many are kept
        _kept = 0
        gc.collect()
ARGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
SCRATCH = ["rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
NORETURN = set("""exit _exit _Exit abort __stack_chk_fail __assert_fail __assert err errx verr verrx longjmp siglongjmp
__longjmp_chk quick_exit pthread_exit __cxa_throw __cxa_rethrow _Unwind_Resume __cxa_bad_cast __cxa_bad_typeid
__cxa_throw_bad_array_new_length __cxa_pure_virtual __fortify_fail __chk_fail __libc_start_main _ZSt9terminatev
__cxa_call_unexpected execv execve execvp execl execlp __libc_fatal xalloc_die""".split())
ALLOC = set("malloc calloc realloc strdup strndup reallocarray _Znwm _Znam aligned_alloc xmalloc".split())
MASK = (1 << 64) - 1


def bare(name: str) -> str:
    return re.sub(r"@.*$", "", name or "")


class Image:
    """The file's loadable parts as a process would see them, imports pointed at a page of `ret`."""

    def __init__(self, path: str):
        self.segs, self.fake, self.exec, self.writable, self.got = [], {}, [], [], set()
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for s in elf.iter_segments():
                if s["p_type"] != "PT_LOAD":
                    continue
                lo = s["p_vaddr"] & ~(PAGE - 1)
                data = bytearray(((s["p_vaddr"] + s["p_memsz"] + PAGE - 1) & ~(PAGE - 1)) - lo)
                data[s["p_vaddr"] - lo:s["p_vaddr"] - lo + s["p_filesz"]] = s.data()
                self.segs.append([lo, data, (1 if s["p_flags"] & 4 else 0) | (2 if s["p_flags"] & 2 else 0) | (4 if s["p_flags"] & 1 else 0)])
                if s["p_flags"] & 1:
                    self.exec.append((s["p_vaddr"], s["p_vaddr"] + s["p_memsz"]))
                if s["p_flags"] & 2:
                    self.writable.append((s["p_vaddr"], s["p_vaddr"] + s["p_memsz"]))
            names: dict[str, int] = {}
            for sec in elf.iter_sections():
                if not isinstance(sec, RelocationSection):
                    continue
                symtab = elf.get_section(sec["sh_link"])
                for r in sec.iter_relocations():
                    t, off = r["r_info_type"], r["r_offset"]
                    add = r["r_addend"] if sec.is_RELA() else 0
                    if t == 8:  # R_X86_64_RELATIVE
                        self.poke(off, add & MASK)
                    elif t in (1, 6, 7):  # 64, GLOB_DAT, JUMP_SLOT
                        sym = symtab.get_symbol(r["r_info_sym"])
                        if sym["st_shndx"] == "SHN_UNDEF":
                            if sym["st_info"]["type"] != "STT_OBJECT":
                                a = names.setdefault(sym.name, FAKE + 16 * (len(names) + 1))
                                self.fake[a] = sym.name
                                self.poke(off, a)
                                self.got.add(off)
                        else:
                            self.poke(off, (sym["st_value"] + (add if t == 1 else 0)) & MASK)
        self.unknown = FAKE + 8  # where a call through a pointer that leads nowhere is sent

    def poke(self, a: int, v: int) -> None:
        for lo, data, _ in self.segs:
            if lo <= a and a + 8 <= lo + len(data):
                data[a - lo:a - lo + 8] = v.to_bytes(8, "little")

    def peek(self, a: int, n: int) -> bytes | None:
        for lo, data, _ in self.segs:
            if lo <= a and a + n <= lo + len(data):
                return bytes(data[a - lo:a - lo + n])
        return None

    def code(self, a: int) -> bool:
        return any(lo <= a < hi for lo, hi in self.exec)

    def data(self, a: int, n: int = 1) -> bool:
        return any(lo <= a and a + n <= hi for lo, hi in self.writable) and not any(g - 7 <= a + k <= g + 7 for g in self.got for k in (0, n - 1))


class Open(Exception):
    pass


class Obs(sx.Env):
    """Values for a contract's terms, from what the run has shown so far."""

    def __init__(self, seen: dict[str, int]):
        super().__init__(0)
        self.seen = seen

    def sym(self, name: str, w: int) -> int:
        v = self.seen.get(name.removeprefix("!"))
        if v is None:
            raise Open(name)
        return v & sx.mask(w)

    def load(self, addr: int, nbytes: int) -> int:
        raise Open("memory")


def value(x, seen: dict[str, int]) -> int:
    return sx.ev(x, Obs(seen))


def truth(q, seen: dict[str, int]) -> bool | None:
    """A single condition now: True, False, or None when the run does not show one of its terms."""
    try:
        v = value(q.value if isinstance(q, In) else q, seen)
    except (Open, ValueError):
        return None
    return q.holds(v) if isinstance(q, In) else bool(v)


class Plan:
    """What to watch while one function runs."""

    def __init__(self, img: Image, c, opts: dict[int, list] | None = None):
        w = c.words
        self.c, self.x, self.flow = c, w.x, w.flow
        self.owner = self.x.owner
        self.ins: dict[int, ix.Instruction] = {}
        for a in self.owner:
            raw = img.peek(a, 15) or img.peek(a, 1)
            if raw:
                self.ins[a] = ix.Decoder(64, raw, ip=a).decode()
        self.sites = {s.at: s for s, _ in self.x.calls}
        self.facts = collections.defaultdict(list)
        self.returns = []
        self.tests = collections.defaultdict(list)  # branch address -> conditions tested there
        self.loads = collections.defaultdict(list)  # instruction -> names of what it loads
        self.meets = collections.defaultdict(list)  # block start -> (name, register)
        self.opts = opts or {}

        def note_syms(q):
            x = q.value if isinstance(q, In) else q
            for n in x.syms():
                n = n.removeprefix("!")
                if n in self.flow.ex.loads:
                    at = self.flow.ex.loads[n][2]
                    if n not in self.loads[at]:
                        self.loads[at].append(n)
                elif n in self.flow.meet:
                    m = re.fullmatch(r"\?(\w+)~(0x[0-9a-f]+)", n)
                    if m and m[1] in REG and (n, m[1]) not in self.meets[int(m[2], 16)]:
                        self.meets[int(m[2], 16)].append((n, m[1]))

        def note_cond(q, at):
            if isinstance(q, Ways):
                for way in q.ways:
                    for k, a in way:
                        note_cond(k, a)
                return
            note_syms(q)
            # a line gives a condition that two branches test alike once, with the place of one of them
            for a in {at, *(b for k, b in c.words.flow.edge.values() if k == q and not isinstance(k, In))}:
                if a in self.owner and all(q is not k for k in self.tests[a]):
                    self.tests[a].append(q)

        for f in c.facts:
            for q, at in f.conds:
                note_cond(q, at)
            for v in (f.addr, f.value):
                if isinstance(v, sx.X):
                    note_syms(v)
            if f.site is not None:
                for v in f.site.args:
                    if isinstance(v, sx.X):
                        note_syms(v)
            (self.returns if f.kind == "return" else self.facts[f.at]).append(f)
        # numbers its conditions compare with: made-up arguments and text take some of them, so that a way that
        # needs arg1 == 35 or a line that begins with '#' is taken in some run
        nums: set[int] = set()

        def note_nums(q):
            if isinstance(q, Ways):
                for way in q.ways:
                    for k, _ in way:
                        note_nums(k)
                return
            pin = w._pin(q)
            nums.update(w.solved(pin[0], v)[1] for v in (pin[1] if pin else [])[:16])
            nums.update(k.a[0] for k in sx._walk(q.value if isinstance(q, In) else q) if k.op == "c" and k.w > 1)

        for f in c.facts:
            for q, _ in f.conds:
                note_nums(q)
        self.nums = sorted(v for v in nums if v < 1 << 16 or v >= sx.mask(64) - 0xFFFF)[:64]
        # loop heads that a result is a tally over, or the first match of, with what each time round adds and the conditions
        self.tallies = collections.defaultdict(list)
        self.firsts = collections.defaultdict(list)
        for f in c.facts:
            if f.tally is not None:
                self.tallies[f.tally.head].append(f)
                for v in (f.tally.start, f.tally.step, f.tally.times):
                    if v is not None:
                        note_syms(v)
            if f.first is not None:
                self.firsts[f.first[0]].append(f)
        self.heads = set(self.tallies) | set(self.firsts)
        self.defs = collections.defaultdict(list)  # block start -> (name, register, the line that says what it is)
        said = {ln.split(": ", 1)[1].split(" is ", 1)[0]: ln for ln in c.names if ": " in ln and " is " in ln}
        for num, n in w.meets.items():
            m = re.fullmatch(r"\?(\w+)~(0x[0-9a-f]+)", n)
            line = said.get(w.names.get(("v", num), ""))
            if m is None or m[1] not in REG or n not in self.flow.meet or line is None or "cannot put in words" in line:
                continue
            blk = int(m[2], 16)
            self.defs[blk].append((n, m[1], line))
            if (n, m[1]) not in self.meets[blk]:
                self.meets[blk].append((n, m[1]))
            for _, y in self.flow.meet[n]:
                note_syms(y)
        self.globals = []  # (address, bytes) of variables its facts read at fixed addresses
        for n, (a, size, _) in self.flow.ex.loads.items():
            if a.const is not None and size in (1, 2, 4, 8) and img.data(a.const, size):
                self.globals.append((a.const, size))
        for rows in self.opts.values():
            for o in rows:
                if img.data(o["var"], o["size"]):
                    self.globals.append((o["var"], o["size"]))


class Run:
    def __init__(self, img: Image, plan: Plan, seed: int, limit: int = 150_000):
        self.img, self.p, self.r = img, plan, random.Random(seed)
        self.seed, self.limit = seed, limit
        self.seen: dict[str, int] = {}
        self.passed: set[int] = set()  # id of conditions that held one time their branch ran
        self.failed: set[int] = set()  # those found false at their branch (and never true)
        self.ran: set[int] = set()  # branch addresses that ran
        self.unsure: set[int] = set()
        self.hit: set[int] = set()  # facts whose instruction ran
        self.cur = None  # the function's instruction now running (None inside a callee)
        self.pending = None  # (call address, where it comes back, rsp then)
        self.writes: list[tuple[int, int, int]] = []
        self.loaded = False
        self.bad: list[dict] = []
        self.checked = collections.Counter()
        self.pages = 0
        self.end = ""
        self.touched: set[int] = set()  # bytes of watched variables written in this run
        self.result = None
        self.arena = ARENA
        self.inputs: dict = {}
        self.trace: list[int] = []
        self.restore = None
        self.last_blk = self.last_at = None  # the block of the function's instruction that ran last, and that instruction
        self.hooks: list = []
        self.times: dict[int, int] = {}  # loop head -> how often it has run since the loop was last come into
        self.sums: dict[int, tuple] = {}  # id of a fact with a tally -> (what it began as, what the times round before this one added), None when not known
        self.held: set[int] = set()  # id of conditions that held since the last arrival at a loop's head
        self.again: set[int] = set()  # id of facts said to be the first match whose conditions an earlier time round met
        self.left: int | None = None  # what a library function that returns nothing left in rax

    # ------------------------------------------------------------ memory
    def fill(self, n: int, kind: str | None = None) -> bytes:
        r = self.r
        kind = kind or r.choice(["text", "text", "bytes", "small", "zero"])
        if kind == "zero":
            return bytes(n)
        if kind == "bytes":
            return r.randbytes(n)
        if kind == "small":
            return b"".join(r.choice([0, 1, 2, 3, 5, 8, 0xFF, 0x7F, 0x80, r.randrange(256)]).to_bytes(1, "little") + bytes(r.choice([0, 0, 3, 7]))
                            for _ in range(n))[:n]
        words = [b"-v", b"--help", b"a/../b/c", b"../x", b"/usr/lib", b"key=value", b"123", b"-7", b"0x1f", b"abc", b"", b"x", b"A,B;C", b"[sec]",
                 b"hello world", b"#c", b"%d", b"\n", b"3.5", b"tok tok"]
        words += [bytes([v]) + b"x" for v in self.p.nums if 32 < v < 127][:8]
        out = b""
        while len(out) < n:
            out += r.choice(words) + r.choice([b"\0", b"\0", b"\n", b" ", b"/"])
        return out[:n - 1] + b"\0"

    def alloc(self, n: int, kind: str | None = None) -> int:
        n = max(16, min(n, 0x4000))
        a = self.arena
        self.arena += (n + 31) & ~15
        if self.arena >= ARENA + ARENA_SIZE:
            self.arena = ARENA + 0x1000
        self.uc.mem_write(a, self.fill(n, kind))
        return a

    def struct(self) -> int:
        a = self.alloc(256, "zero")
        for k in range(0, 256, 8):
            v = self.r.choice([0, 1, 2, self.r.randrange(64), None, None])
            self.uc.mem_write(a + k, (self.alloc(64) if v is None else v).to_bytes(8, "little"))
        return a

    def number(self) -> int:
        r = self.r
        if self.p.nums and r.random() < 0.3:
            return (r.choice(self.p.nums) + r.choice([0, 0, 0, 1, -1])) & MASK
        return r.choice([0, 1, 2, 3, 5, 7, 8, 10, 47, 48, 57, 64, 100, 255, 256, 4096, -1, -2, -128, 2**31 - 1, -2**31, 2**32 - 1,
                         r.randrange(-20, 140), r.randrange(-20, 140), r.getrandbits(32), r.getrandbits(64)]) & MASK

    # ------------------------------------------------------------ the run
    def start(self) -> None:
        img, p, r = self.img, self.p, self.r
        uc = self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        for lo, data, prot in img.segs:  # as a process has them: code and constants cannot be written
            uc.mem_map(lo, len(data), prot)
            uc.mem_write(lo, bytes(data))
        for base, size, byte in ((FAKE, 0x10000, b"\xc3"), (MAGIC, PAGE, b"\x90"), (STACK, STACK_SIZE, None), (ARENA, ARENA_SIZE, b"\0")):
            uc.mem_map(base, size, UC_PROT_ALL)
            if byte is not None:
                uc.mem_write(base, byte * size)
        rsp = STACK + STACK_SIZE - 0x8000
        uc.mem_write(rsp - 0x4000, r.randbytes(0x8000))
        uc.mem_write(rsp, MAGIC.to_bytes(8, "little"))
        self.arena = ARENA + 0x1000
        mode = r.choice(["as is", "as is", "varied"])
        if mode == "varied":
            for a, n in p.globals:
                row = [o for rows in p.opts.values() for o in rows if o["var"] == a]
                if row:
                    v = r.choice([row[0]["given"], row[0]["first"]])
                else:
                    v = r.choice([0, 1, 2, r.randrange(256), self.number(), None])
                if v is not None:
                    uc.mem_write(a, (v & sx.mask(8 * n)).to_bytes(n, "little"))
        ptrs = {int(m[1]) for ln in p.c.inputs for m in [re.search(r"arg(\d+) is used as an address", ln)] if m}
        for k, reg in enumerate(ARGS):
            how = r.random()
            if (k + 1 in ptrs and how < 0.85) or how < 0.2:
                v = self.struct() if r.random() < 0.4 else self.alloc(256)
            else:
                v = self.number()
            uc.reg_write(REG[reg], v)
        for reg in ("rax", "rbx", "rbp", "r10", "r11", "r12", "r13", "r14", "r15"):
            uc.reg_write(REG[reg], r.getrandbits(64))
        uc.reg_write(REG["rsp"], rsp)
        for reg in sx.GPR64:
            if reg in REG:
                self.seen[reg + "0"] = uc.reg_read(REG[reg])
        self.inputs = {reg: uc.reg_read(REG[reg]) for reg in ARGS}
        self.rsp0 = rsp
        lo = min(p.owner)
        hi = max(p.owner) + 16
        self.hooks.append(uc.hook_add(UC_HOOK_CODE, self.on_code, begin=lo, end=hi))
        self.hooks.append(uc.hook_add(UC_HOOK_CODE, self.on_import, begin=FAKE, end=FAKE + 0x10000))
        self.hooks.append(uc.hook_add(UC_HOOK_MEM_WRITE, self.on_write))
        self.hooks.append(uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, self.on_unmapped))
        try:
            uc.emu_start(p.c.lo, MAGIC, timeout=60_000_000, count=self.limit)  # the count ends a run; the time is for one that hangs
            if uc.reg_read(REG["rip"]) == MAGIC and not self.end:
                self.end = "returned"
            elif not self.end:
                self.end = "limit"
        except UcError as e:
            self.end = self.end or f"fault: {e}"
        self.finish()
        for h in self.hooks:
            uc.hook_del(h)
        self.uc = self.hooks = None
        release(uc)

    def on_unmapped(self, uc, access, address, size, value, data) -> bool:
        if access == 21 or self.pages > 200 or address >= 1 << 47 or address < 0x1000:  # a fetch, or too wild
            self.end = "wild"
            return False
        base = address & ~(PAGE - 1)
        try:
            uc.mem_map(base, PAGE, UC_PROT_ALL)
            rr = random.Random(zlib.crc32(f"{base}/{self.seed}".encode()))
            uc.mem_write(base, rr.randbytes(PAGE) if rr.random() < 0.5 else bytes(PAGE))
            if base + PAGE == ((address + size - 1) & ~(PAGE - 1)):
                uc.mem_map(base + PAGE, PAGE, UC_PROT_ALL)
        except UcError:
            self.end = "wild"
            return False
        self.pages += 1
        return True

    def on_import(self, uc, address, size, data) -> None:
        name = bare(self.img.fake.get(address, ""))
        r = self.r
        if name in NORETURN or (name == "error" and uc.reg_read(REG["rdi"]) & 0xFFFFFFFF):
            self.end = f"no return: {name}"
            uc.emu_stop()
            return
        a0, a1 = uc.reg_read(REG["rdi"]), uc.reg_read(REG["rsi"])
        if name in ALLOC:
            n = a0 * a1 if name == "calloc" else a1 if name in ("realloc", "reallocarray") else a0 if name not in ("strdup", "strndup") else 64
            v = 0 if r.random() < 0.1 and not name.startswith("_Z") else self.alloc(n & 0xFFFF, "zero" if name == "calloc" else None)
        elif name == "strlen":
            v = 0
            try:
                while v < 4096 and uc.mem_read(a0 + v, 1)[0]:
                    v += 1
            except UcError:
                v = r.randrange(16)
        elif name in ("getopt", "getopt_long", "getopt_long_only"):
            v = 0xFFFFFFFF if r.random() < 0.12 else ord(r.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789?:"))
        elif address == self.img.unknown or not name:
            v = self.number()
        else:
            v = r.choice([0, 0, 1, 0xFFFFFFFF, 2, r.randrange(1, 128), r.randrange(256), self.number(), self.alloc(64)])
        uc.reg_write(REG["rax"], v)
        for reg in SCRATCH:
            uc.reg_write(REG[reg], r.getrandbits(64))

    def on_write(self, uc, access, address, size, value, data) -> None:
        for rows in self.p.opts.values():
            for o in rows:
                if address < o["var"] + o["size"] and o["var"] < address + size:
                    self.touched.add(o["var"])
        if self.cur is not None:
            self.writes.append((address, size, value & sx.mask(8 * size)))

    def address(self, uc, ins) -> int | None:
        """Where the instruction's memory operand is; None when it has none this can work out (a pop, a string move, fs:)."""
        if ins is None or ins.has_rep_prefix or ins.has_repne_prefix or ins.segment_prefix != ix.Register.NONE:
            return None
        if not any(ins.op_kind(k) == ix.OpKind.MEMORY for k in range(ins.op_count)):
            return None
        if ins.is_ip_rel_memory_operand:
            return ins.ip_rel_memory_address
        v = ins.memory_displacement
        for reg, scale in ((ins.memory_base, 1), (ins.memory_index, ins.memory_index_scale)):
            if reg == ix.Register.NONE:
                continue
            if reg not in _ICED_REG:
                return None
            v += uc.reg_read(_ICED_REG[reg]) * scale
        return v & MASK

    def settle(self) -> None:
        """Compare what the instruction just done wrote with what its facts say."""
        a, self.cur = self.cur, None
        if a is None:
            return
        rows = self.p.facts.get(a, ())
        self.one_of([f for f in rows if f.way], a)
        for f in rows:
            if f.kind not in ("write", "local") or f.addr is None or f.way:
                continue
            ins = self.p.ins.get(a)
            if ins is None or ins.has_rep_prefix or ins.has_repne_prefix or len(self.writes) != 1 or ins.mnemonic in (ix.Mnemonic.CALL, ix.Mnemonic.PUSH):
                continue
            addr, size, val = self.writes[0]
            try:
                want = value(f.addr, self.seen)
            except (Open, ValueError):
                continue
            if want >= 1 << 47 or addr >= 1 << 47:  # not an address a program can use: the emulator reports it cut short
                continue
            self.checked["write address"] += 1
            if want != addr:
                self.note("addr", f, f"wrote at {addr:#x}, contract's address is {want:#x}")
                continue
            if isinstance(f.value, sx.X):
                try:
                    v = value(f.value, self.seen)
                except (Open, ValueError):
                    continue
                m = sx.mask(min(f.value.w, 8 * size))
                self.checked["write value"] += 1
                if (v ^ val) & m:
                    self.note("value", f, f"wrote {val & m:#x} ({size} bytes), contract's value is {v & m:#x}")

    def one_of(self, ways: list, at: int) -> None:
        """An instruction that writes to one of several places, each on ways of its own: the place it wrote must be
        one of them, on ways whose conditions this run passed."""
        if not ways or len(self.writes) != 1:
            return
        addr, size, val = self.writes[0]
        here = [f for f in ways if f.addr.const == addr]
        self.checked["write address"] += 1
        if not here:
            self.note("addr", ways[0], f"wrote at {addr:#x}, which is none of its places")
            return
        if all(any(self.one(q, k) is False for q, k in f.conds) for f in here):
            self.note("cond", here[0], f"wrote at {addr:#x}, and no way listed for that place was passed")
        for f in here:
            if isinstance(f.value, sx.X) and not any(self.one(q, k) is False for q, k in f.conds):
                try:
                    v = value(f.value, self.seen)
                except (Open, ValueError):
                    continue
                m = sx.mask(min(f.value.w, 8 * size))
                self.checked["write value"] += 1
                if (v ^ val) & m:
                    self.note("value", f, f"wrote {val & m:#x} ({size} bytes), contract's value is {v & m:#x}")

    def note(self, kind: str, f, what: str) -> None:
        if TRACE:
            print(f"      ! {kind} at {f.at:#x}: {what} | last 12: " + " ".join(f"{a:x}" for a in self.trace[-12:]) + f" | pages {self.pages} | rdi {self.uc.reg_read(REG['rdi']):#x} rbx {self.uc.reg_read(REG['rbx']):#x}")
        if not any(b["kind"] == kind and b["at"] == f.at for b in self.bad):
            self.bad.append({"kind": kind, "at": f.at, "fact": f.kind, "text": self.p.c.words.fill(f.text)[:300], "what": what, "seed": self.seed})

    def holds(self, q) -> bool | None:
        """Whether a listed condition was passed: None when the run cannot say."""
        if isinstance(q, Ways):
            rows = [[self.holds(k) if isinstance(k, Ways) else self.one(k, a) for k, a in way] for way in q.ways]
            return True if any(all(k is True for k in w) for w in rows) else False if all(False in w for w in rows) else None
        return None

    def one(self, q, at: int) -> bool | None:
        if isinstance(q, Ways):
            return self.holds(q)
        if id(q) in self.passed:
            return True
        if at not in self.p.owner:
            return truth(q, self.seen)
        return False if id(q) in self.failed else None

    def on_code(self, uc, address, size, data) -> None:
        p = self.p
        if self.pending is not None:
            at, back, rsp = self.pending
            if address != back or uc.reg_read(REG["rsp"]) != rsp:
                return
            self.seen[f"ret@{at:#x}"] = uc.reg_read(REG["rax"])
            self.pending = None
            s = p.sites.get(at)
            self.left = uc.reg_read(REG["rax"]) if s is not None and s.name and bare(s.name) in libsigs.VOID and p.c.words.p.own(s.target) is None else None
            if self.restore is not None:
                if self.restore[0] not in (REG[r] for r in SCRATCH) and self.restore[0] != REG["rax"]:
                    uc.reg_write(*self.restore)
                self.restore = None
        if address not in p.owner:
            return
        self.settle()
        self.cur, self.writes, self.loaded = address, [], False
        if TRACE:
            self.trace.append(address)
        blk = p.owner[address]
        if address == blk and address != self.last_at:  # the emulator runs an instruction again once a page it needed is there
            self.arrive(uc, blk)
        self.last_blk, self.last_at = blk, address
        for n, reg in p.meets.get(address, ()):
            self.seen[n] = uc.reg_read(REG[reg])
        names = p.loads.get(address)
        if names:  # what this instruction is about to load: read at its address now, not through a hook (one can be skipped)
            at = self.address(uc, p.ins.get(address))
            for n in names:
                size = p.flow.ex.loads[n][1]
                try:
                    self.seen[n] = int.from_bytes(uc.mem_read(at, size), "little") if at is not None and size in (1, 2, 4, 8) else None
                except UcError:
                    self.seen[n] = None
                if self.seen[n] is None:
                    del self.seen[n]
        for q in p.tests.get(address, ()):
            self.ran.add(address)
            t = truth(q, self.seen)
            if t is True:
                self.held.add(id(q))
                self.passed.add(id(q))
                self.failed.discard(id(q))
            elif t is None:  # this time the run does not show it: it may have held
                self.unsure.add(id(q))
                self.failed.discard(id(q))
            elif id(q) not in self.passed and id(q) not in self.unsure:
                self.failed.add(id(q))
        ins = p.ins.get(address)
        # a conditional jump into another function runs whether or not it is taken: what its lines say is not decided here
        open_ = ins is not None and ins.mnemonic != ix.Mnemonic.JMP and any(f.site is not None and f.site.tail for f in p.facts.get(address, ()))
        for o in () if open_ else p.opts.get(address, ()):
            if o["var"] in self.touched:
                continue
            try:
                now = int.from_bytes(uc.mem_read(o["var"], o["size"]), "little")
            except UcError:
                continue
            self.checked["option line"] += 1
            wrong = now == o["first"] != o["given"] if o["how"] == "with" else now == o["given"] != o["first"] if o["how"] == "not with" else False
            if wrong and not any(b["kind"] == "option" and b["at"] == address and b["text"] == o["line"] for b in self.bad):
                self.bad.append({"kind": "option", "at": address, "fact": "option", "text": o["line"][:300], "seed": self.seed,
                                 "what": f"ran with {o['name']} = {now:#x}; the option writes {o['given']:#x}, it starts as {o['first']:#x}"})
        for f in p.facts.get(address, ()):
            if f.site is not None and f.site.tail and not (ins is not None and ins.mnemonic == ix.Mnemonic.JMP):
                continue  # a conditional jump into another function: taken or not is not known here
            self.checked["reached"] += 1
            self.hit.add(id(f))
            if f.way:
                continue  # one of several places this instruction writes to: which one is seen when it has (one_of)
            for q, at in f.conds:
                t = self.one(q, at)
                if t is False and not isinstance(q, Ways) and truth(q, self.seen) is not False:
                    continue  # false at its own branch earlier, not false now: another branch tests the same thing on this way
                if t is False:
                    self.note("cond", f, f"a listed condition was false when tested at {at:#x}: {sx.show(q.value if isinstance(q, In) else q)[:160] if not isinstance(q, Ways) else 'no listed way was passed'}")
            if f.kind == "call" and f.site is not None:
                for k, x in enumerate(f.site.args[:6]):
                    if not isinstance(x, sx.X):
                        continue
                    try:
                        want = value(x, self.seen)
                    except (Open, ValueError):
                        continue
                    got = uc.reg_read(REG[ARGS[k]])
                    self.checked["call argument"] += 1
                    if (want ^ got) & sx.mask(x.w):
                        self.note("arg", f, f"argument {k + 1} was {got & sx.mask(x.w):#x}, contract's is {want:#x}")
        if ins is None:
            return
        if ins.mnemonic == ix.Mnemonic.CALL:
            self.call(uc, address, ins)
        elif address in p.sites and p.sites[address].tail and ins.mnemonic == ix.Mnemonic.JMP:
            self.settle()
            self.pending = (address, MAGIC, self.rsp0 + 8)  # comes back, if it does, at the function's own return
            self.tail = address

    def arrive(self, uc, blk: int) -> None:
        """A block is reached: count the time round and what it added if it is a loop's head, and hold each named value
        that ways bring here against what its line says the way just taken brings (before it is taken as the new one)."""
        p, prev = self.p, self.last_blk
        if blk in p.heads:
            back = prev is not None and prev in p.x.body.loop and p.flow.dominates(blk, prev)
            self.times[blk] = self.times.get(blk, 0) + 1 if back else 1
            for f in p.tallies.get(blk, ()):
                old = self.sums.get(id(f)) if back else self.eval(f.tally.start)
                new = self.eval(f.tally.step) if back else 0
                self.sums[id(f)] = None if old is None or new is None else (old[0], old[1] + new) if back else (old, 0)
            for f in p.firsts.get(blk, ()):
                if back and all(id(q) in self.held for q, _ in f.first[1]):
                    self.again.add(id(f))
                elif not back:
                    self.again.discard(id(f))
                self.held -= {id(q) for q, _ in f.first[1]}
        for n, reg, line in p.defs.get(blk, ()):
            ways = [y for q, y in p.flow.meet[n] if q == prev]
            if not ways:
                continue
            now = uc.reg_read(REG[reg])
            m = sx.mask(p.c.words.bits(n, 64))
            try:
                vs = [value(y, self.seen) for y in ways]
            except (Open, ValueError):
                continue
            self.checked["value joined"] += 1
            if all((v ^ now) & m for v in vs) and not any(b["kind"] == "def" and b["at"] == blk and b["text"] == line.split(": ", 1)[1] for b in self.bad):
                self.bad.append({"kind": "def", "at": blk, "fact": "name", "text": line.split(": ", 1)[1][:300], "seed": self.seed,
                                 "what": f"came from {prev if prev is None else hex(prev)} with {now & m:#x}; its line gives {' or '.join(f'{v & m:#x}' for v in vs)} for that way"})

    def eval(self, x) -> int | None:
        try:
            return value(x, self.seen)
        except (Open, ValueError):
            return None

    def whole(self, f, rax: int) -> None:
        """A result said to be what a loop adds up, or the first of its kind: is it?"""
        def wrong(kind: str, what: str) -> None:
            self.bad.append({"kind": kind, "at": self.p.c.lo, "fact": "return", "text": self.p.c.words.fill(f.text)[:300], "seed": self.seed, "what": what})

        if f.first is not None and self.times.get(f.first[0]):
            self.checked["first"] += 1
            if id(f) in self.again:
                wrong("first", f"an earlier time round the loop at {f.first[0]:#x} met the same conditions")
        k, n = f.tally, self.times.get(f.tally.head) if f.tally is not None else None
        if n is None:
            return
        n -= not k.last
        got = self.sums.get(id(f))
        step = self.eval(k.step) if k.last else 0
        if got is not None and step is not None:
            m = sx.mask(min(k.step.w, 32))
            self.checked["tally"] += 1
            if (got[0] + got[1] + step ^ rax) & m:
                wrong("tally", f"returned {rax & m:#x}; {n} times round the loop at {k.head:#x} add up to {got[1] + step & m:#x}, beginning at {got[0] & m:#x}")
        if k.times is not None and (want := self.eval(k.times)) is not None:
            self.checked["times"] += 1
            if want != n:
                wrong("tally", f"{n} times round the loop at {k.head:#x}, its line says {want:#x}")

    def call(self, uc, address: int, ins) -> None:
        self.settle()
        rsp = uc.reg_read(REG["rsp"])
        self.pending = (address, ins.next_ip, rsp)
        site = self.p.sites.get(address)
        target = None
        if ins.op0_kind in (ix.OpKind.NEAR_BRANCH64, ix.OpKind.NEAR_BRANCH32):
            target = ins.near_branch_target
        elif ins.op0_kind == ix.OpKind.REGISTER:
            target = uc.reg_read(_ICED_REG[ins.op0_register]) if ins.op0_register in _ICED_REG else None
        if site is not None and site.noreturn and (target is None or not self.img.code(target)):
            self.end = "no return: said by the contract"
            uc.emu_stop()
            return
        if target is not None and not self.img.code(target) and not (FAKE <= target < FAKE + 0x10000) and ins.op0_kind == ix.OpKind.REGISTER:
            self.restore = (_ICED_REG[ins.op0_register], target)  # put back when the call is over: the function may use it again
            uc.reg_write(_ICED_REG[ins.op0_register], self.img.unknown)  # through a pointer that leads nowhere: an unknown function answers

    def finish(self) -> None:
        self.settle()
        p, c = self.p, self.p.c
        if self.end != "returned":
            return
        rax = self.uc.reg_read(REG["rax"])
        self.result = rax
        if self.pending is not None and self.pending[1] == MAGIC:
            self.seen[f"ret@{self.pending[0]:#x}"] = rax
        if not c.known.get("outputs") or not p.returns or rax == self.seen.get("rax0") or rax == self.left:
            return  # nothing is claimed, or eax is as it was at the entry or as a function that returns nothing left it: no result on this way
        self.checked["returned"] += 1
        fits, open_ = False, False
        for f in p.returns:
            ts = [self.one(q, at) for q, at in f.conds]
            if False in ts:
                continue
            if f.value is None:
                open_ = True
                continue
            try:
                v = value(f.value, self.seen)
            except (Open, ValueError):
                open_ = True
                continue
            if not (v ^ rax) & sx.mask(min(f.value.w, 32)):
                fits = True
                if None not in ts:
                    self.whole(f, rax)
        if not fits and not open_:
            self.checked["result decided"] += 1
            rows = "; ".join(c.words.fill(f.text)[:80] for f in p.returns)[:300]
            self.bad.append({"kind": "result", "at": c.lo, "fact": "return", "text": rows, "seed": self.seed,
                             "what": f"returned {rax & 0xFFFFFFFF:#x} (low 4 bytes), which no listed result allows"})
        elif fits:
            self.checked["result decided"] += 1


TRACE = False
_ICED_REG = {getattr(ix.Register, n.upper()): REG[n] for n in REG if n != "rip"}


def option_rows(p, cs, beh, img: Image) -> dict[int, dict[int, list]]:
    """function start -> instruction -> the option lines that speak of it, with the variable and its two values."""
    out: dict[int, dict[int, list]] = collections.defaultdict(lambda: collections.defaultdict(list))
    by_name = {c.name: c for c in cs}
    for o in getattr(beh, "options", []):
        for row in o.decides:
            m = re.match(r"(with|not with|depends on|after) \{\}, through (.*)$", row.how or "")
            if m is None or m[1] not in ("with", "not with") or "," in m[2] or row.text.startswith(("return", "leaves in")):
                continue  # a result's address is not where it happens: only calls and writes are watched
            c = by_name.get(row.func)
            if c is None:
                continue
            for place, (name, given) in o.sets.items():
                if name != m[2] or given is None or place[0][0] != "mem":
                    continue
                size = next((n for n in (1, 2, 4, 8) for q, (a, s, _) in c.words.flow.ex.loads.items() if a.const == place[1] and s == n), None)
                first = img.peek(place[1], size or 1)
                if size is None or first is None:
                    continue
                out[c.lo][row.at].append({"how": m[1], "name": name, "var": place[1], "size": size, "given": given & sx.mask(8 * size),
                                          "first": int.from_bytes(first, "little"),
                                          "line": f"{row.at:#x}: {row.how.format(o.names[0])}: {row.text}{row.when} [in {row.func}]"})
    return out


def check_file(path: str, shown: dict | None, runs: int, only: set[int], verbose: bool) -> dict:
    b = open_binary(path)
    img = Image(path)
    p, cs = contracts.compute(b)
    try:
        beh = outside.compute(b, p, [c for c in cs if c.words is not None])
    except Exception as e:  # the option lines are a second thing to check; a failure there is reported, not hidden
        beh, _ = None, print(f"outside.compute failed: {e}", file=sys.stderr)
    opts = option_rows(p, cs, beh, img) if beh is not None else {}
    lines = {f["lo"]: f["lines"] for f in (shown or {}).get("functions", [])}
    shown_opt = {ln for g in ((shown or {}).get("behaviour") or {}).get("groups", []) for ln in g[1]}
    from maid import bottomup
    main = bottomup.main_of(b)
    out = {"path": path, "per": [], "functions": 0, "ran": 0, "returned": 0, "checked": collections.Counter(), "bad": [], "ends": collections.Counter()}
    for c in cs:
        if c.words is None or c.part_of is not None or (only and c.lo not in only) or not c.facts:
            continue
        if shown is not None and c.lo not in lines:
            continue
        out["functions"] += 1
        try:
            plan = Plan(img, c, opts.get(c.lo))
        except Exception as e:
            out["ends"][f"plan failed: {type(e).__name__}"] += 1
            continue
        seen_bad = {}
        got = False
        hit, decided = set(), 0
        for k in range(runs * (5 if c.lo == main else 1)):
            run = Run(img, plan, seed=zlib.crc32(f"{os.path.basename(path)}/{c.lo}/{k}".encode()))
            try:
                run.start()
            except Exception as e:
                out["ends"][f"harness: {type(e).__name__}: {str(e)[:60]}"] += 1
                continue
            got = True
            out["ends"][run.end.split(":")[0]] += 1
            out["returned"] += run.end == "returned"
            out["checked"].update(run.checked)
            hit |= run.hit
            decided += run.checked.get("result decided", 0)
            if TRACE and run.bad:
                print(f"    seed {run.seed} end {run.end} result {run.result} trace " + " ".join(f"{a:x}" for a in run.trace[:400]))
                print("    seen " + ", ".join(f"{k}={v:#x}" for k, v in sorted(run.seen.items()) if not k.endswith("0") or k in ("rdi0", "rsi0", "rdx0", "rcx0", "r80", "r90", "rax0")))
            for bad in run.bad:
                key = (bad["kind"], bad["at"], bad["text"])
                if key not in seen_bad:
                    seen_bad[key] = bad | {"func": c.name, "lo": c.lo, "args": [f"{v:#x}" for v in run.inputs.values()][:c.nargs or 0], "n": 1}
                else:
                    seen_bad[key]["n"] += 1
        out["ran"] += got
        out["per"].append({"lo": c.lo, "name": c.name, "loops": bool(plan.x.body.loop), "facts": sum(1 for f in c.facts if f.kind != "return"),
                           "hit": len(hit), "decided": decided, "full": c.full, "main": c.lo == main,
                           "bad": sorted({b["kind"] for b in seen_bad.values() if b.get("shown") is not False})})
        for bad in seen_bad.values():
            if bad["kind"] == "option":
                bad["shown"] = bad["text"] in shown_opt if shown is not None else None
            elif shown is not None:
                head = f"{bad['at']:#x}: "
                bad["shown"] = any(ln.startswith(head) and bad["text"][:40] in ln for ln in lines.get(c.lo, [])) if bad["kind"] != "result" else \
                    any(re.match(r"0x[0-9a-f]+: (returns|leaves in eax)", ln) for ln in lines.get(c.lo, []))
                if bad["kind"] in ("tally", "first"):
                    bad["shown"] = any(re.match(r"0x[0-9a-f]+: (returns|leaves in eax)", ln) for ln in lines.get(c.lo, []))
            out["bad"].append(bad)
            if verbose:
                print(f"  {bad['kind']:8s} {c.name} {bad['at']:#x} x{bad['n']}: {bad['text'][:150]}\n           {bad['what'][:200]}  args={bad['args']}")
    out["checked"], out["ends"] = dict(out["checked"]), dict(out["ends"])
    return out


def shown_by_spec(path: str) -> dict:
    """What `maid spec` shows for a file: the lines that passed its own checks."""
    from maid import spec
    from maid.coordinator import native_library
    from maid.db import connect
    from maid.inventory import inventory

    b = open_binary(path)
    if not getattr(b, "go_library", None):
        b.library = native_library(b, [{"lo": f.lo, "hi": f.hi, "name": f.name, "kind": f.kind} for f in inventory(b)])
    con = connect(":memory:")
    spec.build(con, b, 120.0)
    return spec.load(con)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary")
    ap.add_argument("--shown", nargs="?", const="", metavar="SPEC.json",
                    help="count only lines a report shows: those `maid spec` gives for the file, computed here, or read from a "
                         "stored copy of them (the `spec` of a report.json)")
    ap.add_argument("--runs", type=int, default=12)
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--out")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args()
    global TRACE
    TRACE = a.trace
    shown = None if a.shown is None else json.load(open(a.shown)) if a.shown else shown_by_spec(a.binary)
    t0 = time.time()
    out = check_file(a.binary, shown, a.runs, {int(x, 16) for x in a.only}, a.verbose)
    out["seconds"] = round(time.time() - t0, 1)
    kinds = collections.Counter(b["kind"] for b in out["bad"] if b.get("shown") is not False)
    print(f"{a.binary.rsplit('/', 1)[-1]}: {out['functions']} functions, {out['ran']} run, {out['checked'].get('reached', 0)} fact reaches, "
          f"{out['checked'].get('result decided', 0)} results decided | wrong (shown): {dict(kinds)} | {out['seconds']}s")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f)
    return 1 if kinds else 0


if __name__ == "__main__":
    sys.exit(main())
