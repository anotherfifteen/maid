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

# reloc: an external call in a COFF object (coff.py), e.g. <__imp_IsDebuggerPresent@reloc>
IMPORT_RE = re.compile(r"<([\w.$?@]+?)@(?:iat|plt|stub|got|reloc)>|call ([\w.$?@]+?)@(?:iat|plt|stub|got)\b")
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
VM_STRINGS = ("windbgframeclass", "zeta debugger", "rock debugger", "obsidiangui", "vmware", "vbox", "virtualbox", "qemu", "xen", "vmtools", "vmci", "vmmouse", "vmhgfs", "sbiedll",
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
         0x11C: ("peb_os", "its OSMinorVersion"), 0x120: ("peb_os", "its OSBuildNumber"),
         0x124: ("peb_os", "its OSPlatformId")},
    32: {0x2: ("peb_debug", "its BeingDebugged flag"), 0x68: ("peb_debug", "its NtGlobalFlag field"),
         0xC: ("peb_ldr", "its Ldr field (PEB_LDR_DATA, the list of modules in memory)"),
         0x8: ("peb_image", "its ImageBaseAddress"), 0x10: ("peb_params", "its ProcessParameters"),
         0x18: ("peb_heap", "its ProcessHeap"), 0xA4: ("peb_os", "its OSMajorVersion"),
         0xA8: ("peb_os", "its OSMinorVersion"), 0xAC: ("peb_os", "its OSBuildNumber"),
         0xB0: ("peb_os", "its OSPlatformId")},
}
# the process heap's Flags and ForceFlags (Vista and later), set differently under a debugger
HEAP_FLAGS = {64: {0x70: "Flags", 0x74: "ForceFlags"}, 32: {0x40: "Flags", 0x44: "ForceFlags"}}
# fields of RTL_USER_PROCESS_PARAMETERS, each UNICODE_STRING also by its Buffer
PARAM_FIELDS = {
    64: {0x38: "CurrentDirectory", 0x40: "CurrentDirectory", 0x60: "ImagePathName", 0x68: "ImagePathName",
         0x70: "CommandLine", 0x78: "CommandLine", 0x80: "Environment"},
    32: {0x24: "CurrentDirectory", 0x28: "CurrentDirectory", 0x38: "ImagePathName", 0x3C: "ImagePathName",
         0x40: "CommandLine", 0x44: "CommandLine", 0x48: "Environment"},
}
# information classes that reveal a debugger; other classes of the same call are ordinary queries
DEBUG_CLASSES = {
    "NtQueryInformationProcess": {7: "ProcessDebugPort", 0x1E: "ProcessDebugObjectHandle", 0x1F: "ProcessDebugFlags"},
    "ZwQueryInformationProcess": {7: "ProcessDebugPort", 0x1E: "ProcessDebugObjectHandle", 0x1F: "ProcessDebugFlags"},
    "NtSetInformationThread": {0x11: "ThreadHideFromDebugger"},
    "ZwSetInformationThread": {0x11: "ThreadHideFromDebugger"},
    "NtQuerySystemInformation": {0x23: "SystemKernelDebuggerInformation"},
    "ZwQuerySystemInformation": {0x23: "SystemKernelDebuggerInformation"},
    "NtQueryObject": {3: "ObjectAllTypesInformation"},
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
    getter = re.search(r"\{returns the (64|32)-bit PEB\}|<(?:__imp_)?(?:RtlGetCurrentPeb|NtCurrentPeb)@", m[3] or "")
    if insn.startswith("call") and getter:
        bits = int(getter[1]) if getter[1] else (64 if re.search(r"\br(?:[a-d]x|[sd]i|[sb]p|\d+)\b",
                                                                  "\n".join(p[2][2] for p in insns)) else 32)
        reg = "rax" if bits == 64 else "eax"
    elif hit:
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
            cites = cites + [(p[0]["ev_id"], p[1], p[2][1])]
            if cat == "peb_heap":  # the heap's Flags / ForceFlags reveal a debugger (Check Point anti-debug)
                dst = re.match(r"mov (\w+), ", text)
                flags = HEAP_FLAGS[bits]
                for q in insns[j + 1:j + 7] if dst else ():
                    off2 = _deref(q[2][2], dst[1])
                    if off2 is not None:
                        if off2 in flags:
                            return ("peb_debug", f"loads the process environment block {where}, reads its "
                                    f"ProcessHeap at {p[2][1]} and the heap's {flags[off2]} field at {q[2][1]}",
                                    cites + [(q[0]["ev_id"], q[1], q[2][1])])
                        break
                    if re.match(r"\w+ " + dst[1] + r"\b", q[2][2]) or q[2][2].startswith(("call", "ret", "jmp")):
                        break
            if cat == "peb_params":
                dst = re.match(r"mov (\w+), ", text)
                for q in insns[j + 1:j + 7] if dst else ():
                    name = PARAM_FIELDS[bits].get(_deref(q[2][2], dst[1]))
                    if name:
                        return (cat, f"loads the process environment block {where}, reads {what} at {p[2][1]} and the "
                                f"{name} in them at {q[2][1]}", cites + [(q[0]["ev_id"], q[1], q[2][1])])
                    if re.match(r"\w+ " + dst[1] + r"\b", q[2][2]) or q[2][2].startswith(("call", "ret", "jmp")):
                        break
            return (cat, f"loads the process environment block {where} and reads {what} at {p[2][1]}", cites)
        if text.startswith(("call", "ret", "jmp")) or re.match(r"\w+ " + reg + r"\b", text):
            break  # the register is overwritten (or control leaves) before a field is read
    return ("peb", f"loads the process environment block {where}; which field it reads is not shown", cites)


def peb_notes(rows: list[tuple[int, str, str]], bits: int) -> dict[int, str]:
    """Instruction address -> what it reads from the PEB, for the disassembly the writer sees. rows: (address,
    text, note) of a function's instructions. Any PEB read used to look alike to the model, and most are the
    module list a hand-made GetProcAddress walks, not a debugger check."""
    insns = [({"ev_id": ""}, "", ("", f"{a:#x}", text, note)) for a, text, note in rows]
    out: dict[int, str] = {}
    for k, (_, _, m) in enumerate(insns):
        if not (_PEB_LOAD.match(m[2]) or _TEB_LOAD.match(m[2]) or "-bit PEB}" in m[3]):
            continue
        hit = _peb_read(insns, k)
        if hit is None:
            continue
        fields = re.findall(r"(?:reads|and) (its [^,]*?(?:\([^)]*\))?|the [\w' ]+?) at (0x[0-9a-f]+)", hit[1])
        for what, at in fields:
            out[int(at, 16)] = "{PEB: reads " + what + "}"
    return out


def _class_before(insns, k):
    """The information class of the call at insns[k], its second argument: in edx/rdx (Windows x64) or,
    in 32-bit stdcall code, the second push back from the call (arguments go right to left)."""
    pushed = []
    for p in reversed(insns[max(0, k - 10):k]):
        text = p[2][2]
        if text.startswith(("call", "ret", "jmp")):
            break
        m = re.match(r"mov (?:edx|rdx), (0x[0-9a-f]+|\d+)$", text)
        if m:
            return p, int(m[1], 0)
        if re.match(r"xor (edx|rdx), \1$", text):
            return p, 0
        if text.startswith("push "):
            pushed.append(p)
    if len(pushed) >= 2:
        m = re.match(r"push (0x[0-9a-f]+|\d+)$", pushed[1][2][2])
        if m:
            return pushed[1], int(m[1], 0)
    return None, None


# names a function calls (imports) or resolves by name (quoted strings), for checks built from several
# APIs that call back into a function the caller gives, and which argument (1-based) is the callback.
# Shellcode runners pass a pointer to a buffer there instead of one of their functions (VX-API's 40
# MpfSceVia* functions, after alfarom256 and aahmad097).
CALLBACK_ARG = {
    "EnumSystemLocalesA": 1, "EnumSystemLocalesW": 1, "EnumSystemLocalesEx": 1, "EnumSystemCodePagesA": 1,
    "EnumSystemCodePagesW": 1, "EnumSystemLanguageGroupsA": 1, "EnumSystemLanguageGroupsW": 1,
    "EnumUILanguagesA": 1, "EnumUILanguagesW": 1, "EnumDateFormatsA": 1, "EnumDateFormatsW": 1,
    "EnumTimeFormatsA": 1, "EnumTimeFormatsW": 1, "EnumTimeFormatsEx": 1, "EnumWindows": 1,
    "EnumWindowStationsA": 1, "EnumWindowStationsW": 1, "EnumPwrSchemes": 1, "EnumLanguageGroupLocalesW": 1,
    "K32EnumPageFilesW": 1, "SymEnumProcesses": 1, "CreateThreadpoolWait": 1, "CreateThreadpoolWork": 1,
    "FlsAlloc": 1, "EnumChildWindows": 2, "EnumThreadWindows": 2, "EnumDesktopWindows": 2, "EnumDesktopsA": 2,
    "EnumDesktopsW": 2, "EnumResourceTypesA": 2, "EnumResourceTypesW": 2, "EnumResourceTypesExA": 2,
    "EnumResourceTypesExW": 2, "EnumerateLoadedModules": 2, "EnumerateLoadedModules64": 2,
    "EnumerateLoadedModulesW64": 2, "InitOnceExecuteOnce": 2, "ImmEnumInputContext": 2, "EnumPropsExW": 2,
    "DSA_EnumCallback": 2, "CreateTimerQueueTimer": 3, "EnumDisplayMonitors": 3, "EnumFontsA": 3, "EnumFontsW": 3,
    "EnumFontFamiliesExA": 3, "EnumFontFamiliesExW": 3, "EnumSystemGeoID": 3, "EnumObjects": 3, "CopyFileExW": 3,
    "CertEnumSystemStore": 4, "CertEnumSystemStoreLocation": 3, "CryptEnumOIDInfo": 4,
}
CALLBACK_APIS = set(CALLBACK_ARG)
_ARG_REGS = {1: ("rcx", "ecx"), 2: ("rdx", "edx"), 3: ("r8", "r8d"), 4: ("r9", "r9d")}


def _callback_source(insns, k, n):
    """How argument n of the call at insns[k] was set: ("function", p) when it is the address of code
    (lea or push of a named address), ("other", p) when a register or memory value, (None, None) when
    the few instructions before the call do not show it."""
    regs = _ARG_REGS.get(n, ())
    pushed = []
    for p in reversed(insns[max(0, k - 12):k]):
        text, note = p[2][2], p[2][3] or ""
        if text.startswith(("call", "ret", "jmp")):
            break
        if text.startswith("push "):
            pushed.append(p)
            continue
        m = re.match(r"(lea|mov|xor) (\w+), (.+)$", text)
        if m and m[2] in regs:
            if m[1] == "lea" and "<" in note and "@" not in note.split("<", 1)[1].split(">")[0]:
                return "function", p
            if m[1] == "xor" or re.fullmatch(r"0x[0-9a-f]+|\d+", m[3]):
                return "constant", p
            return "other", p
    if len(pushed) >= n:  # 32-bit stdcall: argument n is the n-th push back from the call
        p = pushed[n - 1]
        arg = p[2][2].split(" ", 1)[1]
        if "<" in (p[2][3] or ""):
            return "function", p
        if re.fullmatch(r"0x[0-9a-f]+|\d+", arg):
            return "constant", p
        return "other", p
    if not pushed and regs:
        return "other", None  # x64: never set here, so it is the function's own parameter
    return None, None
ALLOC_APIS = {"VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "NtAllocateVirtualMemory", "NtProtectVirtualMemory",
              "HeapCreate"}
TIMER_APIS = {"CreateTimerQueueTimer", "RtlCreateTimer", "TpAllocTimer", "CreateThreadpoolTimer", "TpSetTimer"}
PATCH_TARGETS = {"AmsiScanBuffer": "AMSI", "AmsiOpenSession": "AMSI", "AmsiInitialize": "AMSI",
                 "EtwEventWrite": "ETW", "EtwEventWriteFull": "ETW", "NtTraceEvent": "ETW",
                 "DbgUiRemoteBreakin": "debugger attach", "DbgBreakPoint": "debugger attach"}
_QUOTED = re.compile(r'"([A-Za-z_][\w]{3,})"')


def _names(insns) -> dict[str, tuple]:
    """Each API a function calls or names in a string -> the first (ev, line, addr) showing it."""
    out: dict[str, tuple] = {}
    for r, line, m in insns:
        for im in IMPORT_RE.finditer(line):
            out.setdefault(_base(im[1] or im[2]), (r["ev_id"], line, m[1]))
        for q in _QUOTED.findall(m[3] or ""):
            out.setdefault(_base(q), (r["ev_id"], line, m[1]))
    return out


def _combos(insns) -> dict[str, tuple[str, list]]:
    """Checks that need two or more names in one function (VX-API, Check Point anti-debug, unprotect.it)."""
    names = _names(insns)
    out = {}
    patch = [n for n in names if n in PATCH_TARGETS]
    writer = next((n for n in ("VirtualProtect", "NtProtectVirtualMemory", "WriteProcessMemory", "NtWriteVirtualMemory")
                   if n in names), None)
    if patch and writer:
        n = patch[0]
        out["patch"] = (f"names {n} at {names[n][2]} and calls {writer} at {names[writer][2]}",
                        [names[n], names[writer]])
    timer = next((n for n in TIMER_APIS if n in names), None)
    if timer and "NtContinue" in names and ({"SystemFunction032", "VirtualProtect", "SystemFunction033"} & names.keys()):
        third = next(n for n in ("SystemFunction032", "SystemFunction033", "VirtualProtect") if n in names)
        out["sleep_obf"] = (f"uses {timer} at {names[timer][2]}, NtContinue at {names['NtContinue'][2]} and {third} "
                            f"at {names[third][2]}", [names[timer], names["NtContinue"], names[third]])
    if "GetThreadContext" in names and not {"SetThreadContext", "NtSetContextThread"} & names.keys() and any(re.search(r"\b0x10001[0f]\b", m[2]) for _, _, m in insns):
        flag = next((r["ev_id"], line, m[1]) for r, line, m in insns if re.search(r"\b0x10001[0f]\b", m[2]))
        out["hwbp"] = (f"sets the CONTEXT_DEBUG_REGISTERS flags at {flag[2]} and calls GetThreadContext at "
                       f"{names['GetThreadContext'][2]}", [flag, names["GetThreadContext"]])
    if "CsrGetProcessId" in names:
        out["debugger"] = (f"calls CsrGetProcessId at {names['CsrGetProcessId'][2]}", [names["CsrGetProcessId"]])
    return out


def checks(recs: list[dict], windows: bool = True) -> list[tuple[str, str, list[tuple[str, str, str]]]]:
    """(category, sentence, [(ev, quote, addr)]) for each check found, one per category.

    Each rule asks for the shape of a check, not the mere use of an API: two clock reads, a long sleep,
    a language ID compared after a locale call, cpuid's hypervisor leaf or bit. A program that only
    reads the time or the CPU features is not flagged.
    """
    found: dict[str, tuple[str, list]] = {}
    clocks: list[tuple] = []
    locale_call = None
    resolved = None  # an API with information classes named in a string, to be called through a pointer
    insns = list(lines_of(recs))
    for k, (r, line, m) in enumerate(insns):
        addr, insn, note = m[1], m[2], m[3] or ""
        cite = (r["ev_id"], line, addr)
        op = insn.split(" ", 1)[0]
        # `mov rbx, [Sleep]` loads the pointer; the call through rbx carries the name too (callees.py)
        for im in IMPORT_RE.finditer(line) if op in ("call", "jmp") else ():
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
            if name in CALLBACK_ARG and op == "call" and "callback_exec" not in found:
                how, p = _callback_source(insns, k, CALLBACK_ARG[name])
                if how == "other":
                    src = f"set at {p[2][1]} from a value, not a function's address" if p else \
                        "never set in this function, so it is a pointer the function was given"
                    found["callback_exec"] = (f"calls {sym} at {addr} with its callback (argument "
                                              f"{CALLBACK_ARG[name]}) {src}",
                                              [cite] + ([(p[0]["ev_id"], p[1], p[2][1])] if p else []))
            if name in DEBUG_CLASSES and "debugger" not in found:
                p, v = _class_before(insns, k)
                if v is None and "debugger_maybe" not in found:
                    found["debugger_maybe"] = (f"calls {sym} at {addr}; the information class it asks for is not "
                                               "shown", [cite])
                elif v in DEBUG_CLASSES[name]:
                    found["debugger"] = (f"calls {sym} at {addr} with information class {v} "
                                         f"({DEBUG_CLASSES[name][v]}) set at {p[2][1]}",
                                         [cite, (p[0]["ev_id"], p[1], p[2][1])])
            elif name in DEBUGGER and name not in DEBUG_CLASSES and "debugger" not in found:
                found["debugger"] = (f"calls {sym} at {addr}", [cite])
        for q in _QUOTED.findall(note):
            if q in DEBUG_CLASSES:
                resolved = (q, cite)
        if op == "call" and not IMPORT_RE.search(line) and resolved and "debugger" not in found \
                and re.match(r"call (?:r\w+|e[a-d]x|e[sd]i|qword ptr \[|dword ptr \[)", insn):
            p, v = _class_before(insns, k)
            if v in DEBUG_CLASSES[resolved[0]]:
                found["debugger"] = (f"calls through a register at {addr} after naming {resolved[0]} at "
                                     f"{resolved[1][2]}, with information class {v} "
                                     f"({DEBUG_CLASSES[resolved[0]][v]}) set at {p[2][1]}",
                                     [cite, resolved[1], (p[0]["ev_id"], p[1], p[2][1])])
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
        if "0x7ffe02d4" in insn and "kuser_debug" not in found:
            found["kuser_debug"] = (f"reads KdDebuggerEnabled in KUSER_SHARED_DATA (0x7ffe02d4) at {addr}", [cite])
        if "0x7ffe0320" in insn:
            clocks.append((f"reads the tick count in KUSER_SHARED_DATA (0x7ffe0320) at {addr}", cite))
        if op == "int1" and "debugger" not in found:
            found["debugger"] = (f"executes int1 (ICEBP) at {addr}, which a debugger swallows", [cite])
        if op in ("pushfd", "pushfq", "pushf") and "trapflag" not in found:
            nxt = next((p for p in insns[k + 1:k + 4] if re.match(r"or (?:dword|qword|word) ptr \[[er]sp\], 0x100$",
                                                                    p[2][2])), None)
            if nxt:
                found["trapflag"] = (f"pushes the flags at {addr} and sets the trap flag (0x100) at {nxt[2][1]}",
                                     [cite, (nxt[0]["ev_id"], nxt[1], nxt[2][1])])
        if windows and op == "mov" and re.match(r"mov r10, rcx$", insn) and "syscall" not in found:
            sc = next((j for j in range(k + 1, min(k + 4, len(insns))) if insns[j][2][2] == "syscall"), None)
            num = next((p for p in insns[k + 1:k + 3] if re.match(r"mov eax, (0x[0-9a-f]+|\d+)$", p[2][2])), None)
            if sc is not None:
                q = insns[sc]
                found["syscall"] = (f"moves rcx to r10 at {addr}" + (f", sets eax at {num[2][1]}" if num else "")
                                    + f" and executes syscall at {q[2][1]}",
                                    [cite] + ([(num[0]["ev_id"], num[1], num[2][1])] if num else [])
                                    + [(q[0]["ev_id"], q[1], q[2][1])])
        if re.search(r"\b0xb8d18b4c\b", insn) and "syscall_scan" not in found:
            found["syscall_scan"] = (f"compares with 0xb8d18b4c at {addr}, the bytes 4c 8b d1 b8 (mov r10, rcx; "
                                     "mov eax, ...) that begin each system-call stub in ntdll", [cite])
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
    combo = _combos(insns)
    for cat, val in combo.items():
        found.setdefault(cat, val)
    if "sleep_obf" in found:  # the Ekko timers' callbacks are NtContinue, not a buffer to run
        found.pop("callback_exec", None)
    if len(clocks) >= CLOCK_MIN:
        api = not any("timestamp counter" in c[0] for c in clocks[:2])
        found["timing_api" if api else "timing"] = (f"{clocks[0][0]} and {clocks[1][0]}", [clocks[0][1], clocks[1][1]])
    return [(cat, text, cites) for cat, (text, cites) in found.items()]


CONFIDENCE = {"timing_api": "low", "peb": "low", "debugger_maybe": "low", "callback_exec": "low"}  # programs time themselves; rdtsc pairs and the rest are rarer in honest code


HEADLINE = {
    "timing": "a timing check: it reads the clock twice, and a debugger or sandbox makes the gap longer",
    "timing_api": "a timing check, or an ordinary measurement of elapsed time: it reads the clock twice",
    "sleep": "a long delay: sandboxes give up after a few minutes, so a long sleep can outwait them",
    "cis": "a language check that spares CIS countries, typical of Russian-speaking crime groups",
    "vm": "a virtual-machine check",
    "vmstr": "a check for a VM, sandbox or analysis tool",
    "debugger": "a debugger check",
    "kuser_debug": "a kernel-debugger check through the shared user data page",
    "trapflag": "a debugger check: setting the trap flag raises an exception a debugger swallows",
    "syscall": "a direct system call, made without ntdll so that user-mode API hooks do not see it",
    "syscall_scan": "a search of ntdll for system-call stubs to read their numbers (the Hell's Gate method)",
    "patch": "a patch of a security or debugging routine (AMSI, ETW or the debugger-attach routine) "
             "so that it stops reporting",
    "sleep_obf": "the Ekko sleep pattern: timer callbacks change its own memory's protection and contents "
                 "while it waits, to hide from memory scanners",
    "hwbp": "a debugger check: it reads the debug registers Dr0-Dr3 for hardware breakpoints",
    "callback_exec": "possible execution of a code buffer through an API that takes a callback: the "
                     "callback is a pointer from elsewhere, not one of the program's functions",
    "debugger_maybe": "a debugger check, or an ordinary process query: which, depends on the information class",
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
