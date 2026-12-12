"""Anti-analysis checks and decryption loops, read from a function's disassembly.

Rules, not a model, spot the usual environment checks of loaders and stealers:

- timing: rdtsc / rdtscp, GetTickCount, QueryPerformanceCounter and friends, and long sleeps;
- locale and region: GetUserDefaultLangID, GetKeyboardLayoutList, GetLocaleInfo ..., and
  comparisons with the language IDs of CIS countries (malware that spares its home region);
- virtual machines and sandboxes: cpuid (hypervisor bit, vendor leaf 0x40000000), the VMware
  backdoor port, sidt/sgdt/sldt/str, and strings naming VM drivers, tools or sandboxes;
- debuggers: IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQueryInformationProcess,
  OutputDebugString, int 0x2d, and the PEB's BeingDebugged and NtGlobalFlag fields;
- other PEB reads by the field they touch: the loader's module list (hand-made import resolution),
  the OS version, the process parameters, the heap pointer (fs:[0x30], gs:[0x60], or via the TEB).

Decryption: a loop (a backward conditional jump) that XORs, adds or rotates memory or a register
with a key while a pointer or counter advances. maid then suggests where to put a breakpoint
(the first instruction after the loop) to read the decoded buffer in a debugger. maid itself
never runs the sample.
"""

from __future__ import annotations

import re

from .names import lookup, strip_decoration

IMPORT_RE = re.compile(r"<([\w.$?@]+?)@(?:iat|plt|stub|got)>|call ([\w.$?@]+?)@(?:iat|plt|stub|got)\b")
LINE_RE = re.compile(r"^(0x[0-9a-f]+): (.*?)(?:  ; (.*))?$")


def _base(name: str) -> str:
    """The rule-table spelling of an import (shared normalisation: _chk, A/W, @N, __imp_ ...)."""
    return lookup(name, _KNOWN) or strip_decoration(name)


TIMING = {"GetTickCount", "GetTickCount64", "QueryPerformanceCounter", "timeGetTime", "GetSystemTimeAsFileTime",
          "GetSystemTimePreciseAsFileTime", "GetLocalTime", "GetSystemTime", "NtQuerySystemTime",
          "clock_gettime", "gettimeofday"}
SLEEP = {"Sleep", "SleepEx", "NtDelayExecution", "ZwDelayExecution", "nanosleep", "usleep", "sleep"}
LOCALE = {"GetUserDefaultLangID", "GetSystemDefaultLangID", "GetUserDefaultLCID", "GetSystemDefaultLCID",
          "GetUserDefaultUILanguage", "GetSystemDefaultUILanguage", "GetKeyboardLayout", "GetKeyboardLayoutList",
          "GetLocaleInfo", "GetLocaleInfoEx", "GetUserGeoID", "GetTimeZoneInformation",
          "GetDynamicTimeZoneInformation", "GetUserDefaultLocaleName", "GetSystemDefaultLocaleName"}
DEBUGGER = {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "ZwQueryInformationProcess", "OutputDebugString", "NtSetInformationThread", "ZwSetInformationThread",
            "NtQueryObject", "ptrace"}
EXIT = {"ExitProcess", "TerminateProcess", "exit", "_exit", "abort", "NtTerminateProcess", "ZwTerminateProcess",
        "quick_exit", "_Exit"}
CIS_LANGS = {0x419: "Russian", 0x422: "Ukrainian", 0x423: "Belarusian", 0x43F: "Kazakh", 0x443: "Uzbek",
             0x42B: "Armenian", 0x428: "Tajik", 0x440: "Kyrgyz", 0x437: "Georgian", 0x42C: "Azerbaijani",
             0x444: "Tatar", 0x819: "Russian (Moldova)", 0x818: "Romanian (Moldova)", 0x442: "Turkmen"}
VM_STRINGS = ("vmware", "vbox", "virtualbox", "qemu", "xen", "vmtools", "vmci", "vmmouse", "vmhgfs", "sbiedll",
              "sandboxie", "cuckoo", "wine_get_unix_file_name", "wireshark", "procmon", "processhacker",
              "x64dbg", "x32dbg", "ollydbg", "idaq", "windbg", "fiddler", "hyper-v", "parallels",
              "virtual machine", "vboxguest", "vboxservice", "joebox", "anubis", "any.run")


def lines_of(recs: list[dict], tools=("disasm.range",)):
    for r in recs:
        if r["tool"] in tools:
            for line in r["text"].splitlines():
                m = LINE_RE.match(line)
                if m:
                    yield r, line, m


_KNOWN = TIMING | SLEEP | LOCALE | DEBUGGER | EXIT
CLOCK_MIN = 2  # one clock read is ordinary (logging, timeouts); a check reads the clock twice and compares
SLEEP_MIN = {"Sleep": 30000, "SleepEx": 30000, "sleep": 30, "usleep": 30_000_000}  # 30 s, in each API's unit
HV_BIT = re.compile(r"(?:bt|shr|test|and) (\w+), (?:0x1f|0x80000000)$")


def _hv_test(insns, k):
    """The instruction after cpuid that isolates bit 31 of ecx (or of a register ecx was copied to)."""
    regs = {"ecx", "rcx"}
    for p in insns[k + 1:k + 8]:
        mv = re.match(r"mov (\w+), ([er]cx)$", p[2][2])
        if mv:
            regs.add(mv[1])
            continue
        t = HV_BIT.match(p[2][2])
        if t and t[1] in regs:
            return p
    return None


def _imm_before(insns, k, regs=("ecx", "edi", "rcx", "rdi")):
    """The immediate last moved into an argument register in the few instructions before insns[k]."""
    fams = {"ecx": ("ecx", "rcx", "cx", "cl", "ch"), "rcx": ("ecx", "rcx", "cx", "cl", "ch"),
            "edi": ("edi", "rdi", "di", "dil"), "rdi": ("edi", "rdi", "di", "dil")}
    later: list[str] = []  # the first operands written after the instruction under the loop
    for p in reversed(insns[max(0, k - 5):k]):
        text = p[2][2]
        m = re.match(r"mov (\w+), (0x[0-9a-f]+|\d+)$", text)
        if m and m[1] in regs:
            if any(r in fams[m[1]] for r in later):
                return None, None  # `mov edi, 0x1e; shl edi, cl`: the call gets 30 << n, not the immediate
            return p, int(m[2], 0)
        w = re.match(r"(\w+) (\w+)", text)
        if w and w[1] not in ("cmp", "test", "push", "call", "jmp"):
            later.append(w[2])
    return None, None


# What a program reads from the PEB says why it reads it (VX-API and Hell's Gate read it for many reasons;
# only two fields reveal a debugger). Offsets per bitness: gs:[0x60] is the 64-bit PEB, fs:[0x30] the 32-bit.
PEB_FIELDS = {
    64: {0x2: ("peb_debug", "its BeingDebugged flag"), 0xBC: ("peb_debug", "its NtGlobalFlag field"),
         0x18: ("peb_ldr", "its Ldr field (PEB_LDR_DATA, the list of modules in memory)"),
         0x10: ("peb_image", "its ImageBaseAddress"), 0x20: ("peb_params", "its ProcessParameters"),
         0x30: ("peb_heap", "its ProcessHeap"), 0x118: ("peb_os", "its OSMajorVersion"),
         0x11C: ("peb_os", "its OSMinorVersion"), 0x120: ("peb_os", "its OSBuildNumber")},
    32: {0x2: ("peb_debug", "its BeingDebugged flag"), 0x68: ("peb_debug", "its NtGlobalFlag field"),
         0xC: ("peb_ldr", "its Ldr field (PEB_LDR_DATA, the list of modules in memory)"),
         0x8: ("peb_image", "its ImageBaseAddress"), 0x10: ("peb_params", "its ProcessParameters"),
         0x18: ("peb_heap", "its ProcessHeap"), 0xA4: ("peb_os", "its OSMajorVersion"),
         0xA8: ("peb_os", "its OSMinorVersion"), 0xAC: ("peb_os", "its OSBuildNumber")},
}
_PEB_LOAD = re.compile(r"mov (\w+), (?:(?:qword|dword) ptr )?(fs:\[0x30\]|gs:\[0x60\])$")
_TEB_LOAD = re.compile(r"mov (\w+), (?:(?:qword|dword) ptr )?(fs:\[0x18\]|gs:\[0x30\])$")


def _deref(text: str, reg: str):
    """The offset of the first `[reg+off]` (or `[reg]`) operand in an instruction, else None."""
    m = re.search(r"\[" + reg + r"(?:\+(0x[0-9a-f]+|\d+))?\]", text)
    return None if m is None else int(m[1] or "0", 0)


def _peb_read(insns, k):
    """(category, sentence, cites) when insns[k] loads the PEB (directly or through the TEB's self pointer).

    The field read next names the reason: BeingDebugged and NtGlobalFlag are debugger checks, Ldr is the
    start of a hand-made GetProcAddress, the OS version fields fingerprint the system. When no field read
    follows within a few instructions the category is the neutral "peb".
    """
    r, line, m = insns[k]
    addr, insn = m[1], m[2]
    hit = _PEB_LOAD.match(insn)
    via = None
    if hit:
        reg, bits = hit[1], 32 if hit[2].startswith("fs") else 64
    else:
        t = _TEB_LOAD.match(insn)
        if not t:
            return None
        treg, bits = t[1], 32 if t[2].startswith("fs") else 64
        want = 0x30 if bits == 32 else 0x60
        for j in range(k + 1, min(k + 4, len(insns))):
            text = insns[j][2][2]
            mv = re.match(r"mov (\w+), (?:(?:qword|dword) ptr )?\[" + treg + r"\+" + hex(want) + r"\]$", text)
            if mv:
                via, reg, k = (r["ev_id"], line, addr), mv[1], j
                r, line, m = insns[j]
                addr = m[1]
                break
            if text.startswith(("call", "ret", "jmp")) or re.match(r"\w+ " + treg + r"\b", text):
                return None
        else:
            return None
    cites = ([via] if via else []) + [(r["ev_id"], line, addr)]
    where = f"at {via[2]} and {addr}" if via else f"at {addr}"
    for j in range(k + 1, min(k + 7, len(insns))):
        p = insns[j]
        text = p[2][2]
        off = _deref(text, reg)
        if off is not None:
            field = PEB_FIELDS[bits].get(off)
            if field is None:
                break
            cat, what = field
            return (cat, f"loads the process environment block {where} and reads {what} at {p[2][1]}",
                    cites + [(p[0]["ev_id"], p[1], p[2][1])])
        if text.startswith(("call", "ret", "jmp")) or re.match(r"\w+ " + reg + r"\b", text):
            break  # the register is overwritten (or control leaves) before a field is read
    return ("peb", f"loads the process environment block {where}; which field it reads is not shown", cites)


def checks(recs: list[dict], windows: bool = True) -> list[tuple[str, str, list[tuple[str, str, str]]]]:
    """(category, sentence, [(ev, quote, addr)]) for each check found, one per category.

    Each rule asks for the shape of a check, not the mere use of an API: two clock reads, a long sleep,
    a language ID compared after a locale call, cpuid's hypervisor leaf or bit. A program that only
    reads the time or the CPU features is not flagged.
    """
    found: dict[str, tuple[str, list]] = {}
    clocks: list[tuple] = []
    locale_call = None
    insns = list(lines_of(recs))
    for k, (r, line, m) in enumerate(insns):
        addr, insn, note = m[1], m[2], m[3] or ""
        cite = (r["ev_id"], line, addr)
        op = insn.split(" ", 1)[0]
        for im in IMPORT_RE.finditer(line):
            raw = im[1] or im[2]
            name = _base(raw)
            sym = im[0].strip("<>").removeprefix("call ")
            if name in TIMING:
                clocks.append((f"calls {sym} at {addr}", cite))
            elif name in SLEEP_MIN and "sleep" not in found:
                p, v = _imm_before(insns, k)
                if v is not None and v >= SLEEP_MIN[name]:
                    found["sleep"] = (f"calls {sym} at {addr} with {v:#x} set at {p[2][1]}",
                                      [cite, (p[0]["ev_id"], p[1], p[2][1])])
            elif name in LOCALE and locale_call is None:
                locale_call = (sym, cite)
            elif name in DEBUGGER and "debugger" not in found:
                found["debugger"] = (f"calls {sym} at {addr}", [cite])
        if op in ("rdtsc", "rdtscp"):
            clocks.append((f"reads the timestamp counter with {op} at {addr}", cite))
        if op == "cpuid" and "vm" not in found:
            near = insns[max(0, k - 4):k]
            leaf = next((p for p in near if re.match(r"mov eax, 0x40000000$", p[2][2])), None)
            bit = _hv_test(insns, k)
            if leaf:
                found["vm"] = (f"executes cpuid at {addr} with eax = 0x40000000 (the hypervisor vendor leaf)",
                               [cite, (leaf[0]["ev_id"], leaf[1], leaf[2][1])])
            elif bit:
                found["vm"] = (f"executes cpuid at {addr} and tests bit 31 of ecx (the hypervisor bit) at "
                               f"{bit[2][1]}", [cite, (bit[0]["ev_id"], bit[1], bit[2][1])])
        if op in ("sidt", "sgdt", "sldt", "str") and "vm" not in found:
            found["vm"] = (f"reads a descriptor table register with {op} at {addr}", [cite])
        if op == "in" and "vm" not in found and any("0x564d5868" in p[2][2] for p in insns[max(0, k - 6):k]):
            found["vm"] = (f"talks to the VMware backdoor port with in at {addr}", [cite])
        if re.search(r"\bint 0x2d\b", insn) and "debugger" not in found:
            found["debugger"] = (f"executes int 0x2d at {addr}, which a debugger swallows", [cite])
        if windows:
            peb = _peb_read(insns, k)
            if peb and peb[0] not in found:
                found[peb[0]] = peb[1:]
        if '"' in note and "vmstr" not in found:
            hit = next((s for s in VM_STRINGS if s in note.lower()), None)
            if hit:
                found["vmstr"] = (f"uses a string naming a VM, sandbox or analysis tool at {addr}", [cite])
        if locale_call is not None and "cis" not in found and op == "cmp":
            for v in re.findall(r"\b0x([0-9a-f]{3})\b", insn):
                if int(v, 16) in CIS_LANGS:
                    found["cis"] = (f"compares with 0x{v} ({CIS_LANGS[int(v, 16)]}) at {addr} after "
                                    f"{locale_call[0]} at {locale_call[1][2]}", [cite, locale_call[1]])
    if len(clocks) >= CLOCK_MIN:
        api = not any("timestamp counter" in c[0] for c in clocks[:2])
        found["timing_api" if api else "timing"] = (f"{clocks[0][0]} and {clocks[1][0]}", [clocks[0][1], clocks[1][1]])
    return [(cat, text, cites) for cat, (text, cites) in found.items()]


CONFIDENCE = {"timing_api": "low", "peb": "low"}  # programs time themselves; rdtsc pairs and the rest are rarer in honest code


HEADLINE = {
    "timing": "a timing check: it reads the clock twice, and a debugger or sandbox makes the gap longer",
    "timing_api": "a timing check, or an ordinary measurement of elapsed time: it reads the clock twice",
    "sleep": "a long delay: sandboxes give up after a few minutes, so a long sleep can outwait them",
    "cis": "a language check that spares CIS countries, typical of Russian-speaking crime groups",
    "vm": "a virtual-machine check",
    "vmstr": "a check for a VM, sandbox or analysis tool",
    "debugger": "a debugger check",
    "peb": "a read of the PEB, whose purpose the following instructions do not show",
    "peb_debug": "a debugger check through the PEB",
    "peb_ldr": "a walk of the module list, the usual first step of finding a DLL's exports without "
               "the import table",
    "peb_os": "a read of the Windows version from the PEB instead of an API (fingerprinting)",
    "peb_params": "a read of the process parameters (command line, image path) straight from the PEB",
    "peb_heap": "a read of the process heap pointer from the PEB",
    "peb_image": "a read of the program's own base address from the PEB",
}


STACK = re.compile(r"\b(rsp|esp|rbp|ebp)\b")
REG8 = r"(?:[abcd]l|[sd]il|[sb]pl|r\d+b)"
MEM = r"(?:byte ptr )?\[([^\]]+)\]"


def _fam(r: str) -> str:
    from .vm import _fam as fam
    return fam(r)


def decrypt_loops(recs: list[dict]) -> list[tuple[str, list, str]]:
    """Short loops that XOR a buffer in place, byte by byte, with an index that moves through it.

    Either `xor [p], k` on memory, or a byte loaded, XORed in a register and stored back. The index
    register stepped by the loop must address that memory, the loop holds no call, and the stack is not
    the buffer. Hashes and checksums XOR into a register and store nothing back, so they do not match.
    Returns (sentence, cites, breakpoint address).
    """
    insns = list(lines_of(recs))
    out = []
    for k, (r, line, m) in enumerate(insns):
        jm = re.match(r"(j[a-z]+|loop[a-z]*) (?:short )?(0x[0-9a-f]+)$", m[2])
        if not jm or jm[1] == "jmp":
            continue
        target, here = int(jm[2], 16), int(m[1], 16)
        if not target < here <= target + 0x40:
            continue  # a short backward conditional jump: a tight loop
        body = [(rr, ln, mm) for rr, ln, mm in insns[:k] if target <= int(mm[1], 16) < here]
        if not body or len(body) > 16 or any(mm[2].startswith("call") for _, _, mm in body):
            continue
        hit = mem = None
        for rr, ln, mm in body:
            x = re.match(rf"xor {MEM}, (?:{REG8}|0x[0-9a-f]+|\d+)$", mm[2])
            if x and not STACK.search(x[1]):
                hit, mem = (rr, ln, mm), x[1]
                break
        if hit is None:  # load, xor in a register, store back
            load = next((b for b in body if re.match(rf"(?:movzx|mov) \w+, {MEM}$", b[2][2])
                         and "byte" in b[2][2]), None)
            st = next((b for b in body if re.match(rf"mov {MEM}, {REG8}$", b[2][2])), None)
            # the XOR must change the byte that was loaded and is stored back, not an index or a
            # counter (`xor r10, -2` in an unrolled string reverse is arithmetic on the index)
            fam = _fam(re.match(r"(?:movzx|mov) (\w+)", load[2][2])[1]) if load else None
            out_fam = _fam(re.search(rf", ({REG8})$", st[2][2])[1]) if st else None

            # registers holding the loaded byte: the load's, and copies of it (`mov eax, r8d`
            # when the loop also uses the original byte)
            held = {fam}
            for b in body:
                cp = re.match(r"(?:mov|movzx|movsx) (\w+), (\w+)$", b[2][2])
                if cp and _fam(cp[2]) in held:
                    held.add(_fam(cp[1]))

            def flows(b):  # xor D, S where D is what is stored and the loaded byte is D or S
                x = re.match(r"xor (\w+), (\S+)$", b[2][2])
                return _fam(x[1]) == out_fam and bool(held & {_fam(x[1]), _fam(x[2])})
            xr = next((b for b in body if re.match(r"xor (\w+), (\w+|-?0x[0-9a-f]+)$", b[2][2])
                       and len(set(re.match(r"xor (\w+), (\S+)$", b[2][2]).groups())) == 2 and flows(b)), None)
            if load and xr and st and not STACK.search(st[2][2]):
                hit, mem = xr, re.match(rf"mov {MEM}", st[2][2])[1]
        if hit is None:
            continue
        step = next((b for b in body if (re.match(r"(?:inc|add) (\w+)(?:, (?:0x)?[0-9a-f]+)?$", b[2][2])
                                         and re.match(r"(?:inc|add) (\w+)", b[2][2])[1] in mem)), None)
        nxt = insns[k + 1] if k + 1 < len(insns) else None
        if step is None or nxt is None:
            continue
        after = nxt[2][1]
        op = hit[2][2].split(" ", 1)[0]
        out.append((f"has a loop from {jm[2]} to {m[1]} that XORs a buffer in place while stepping its index "
                    f"at {step[2][1]}; it may decode a string or payload. A breakpoint at {after}, right after "
                    "the loop, would show the decoded bytes in a debugger",
                    [(hit[0]["ev_id"], hit[1], hit[2][1]), (r["ev_id"], line, m[1]),
                     (step[0]["ev_id"], step[1], step[2][1]), (nxt[0]["ev_id"], nxt[1], after)], after))
        if len(out) >= 2:
            break
    return out
