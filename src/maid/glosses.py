"""Short notes the disassembly carries so a small model does not misread common code (docs/ACCURACY.md).

A hand-graded sample of a 4B model's accepted claims (2026-12-08) found three kinds of error that
code can head off, because the right reading is mechanical:

- the stack-protector canary (`mov rax, fs:[0x28]` ... `sub rax, fs:[0x28]; jne` to
  `__stack_chk_fail`) read as program logic: "compares the result against a threshold in
  fs:[0x28]", "reads a byte from fs:[0x28]" (10 of 40 false claims);
- a callee's purpose guessed from its neighbours ("a wrapper that prints a string" for a function
  that calls `system`), where the import's meaning was one lookup away;
- arithmetic idioms read wrongly: `shr eax, 0x1f` (the sign bit, not "non-zero"),
  `lea ecx, [rcx+rcx*2]` (times 3, not "doubles"), a multiply by 0x55555556 (division by 3).

Each note is a fact about the instruction, never about the program, so it cannot be wrong for a
particular binary: it says what the CPU or the C library does.
"""

from __future__ import annotations

import re

import iced_x86 as ix

from . import operands

# Thread-local stack-protector canary slots: x86-64 Linux/BSD (fs:0x28), i386 Linux (gs:0x14).
CANARY_RE = re.compile(r"\b(?:fs:\[0x28\]|fs:0x28|gs:\[0x14\]|gs:0x14)")
CANARY_NOTE = "{stack-protector canary: compiler-inserted, not program data}"

# What a C library or Windows API call does, with its arguments in System V x86-64 order
# (Windows x64 passes rcx, rdx, r8, r9; the names say which argument is which).
IMPORTS: dict[str, str] = {
    "system": "runs a shell command: system(command)",
    "popen": "runs a shell command and opens a pipe to it: popen(command, mode)",
    "execve": "replaces the process with a program: execve(path, argv, envp)",
    "execl": "replaces the process with a program: execl(path, arg0, ...)",
    "execvp": "replaces the process with a program found on PATH: execvp(file, argv)",
    "fork": "creates a child process",
    "read": "reads up to n bytes from a file descriptor: read(fd, buf, n), returns the count",
    "write": "writes n bytes to a file descriptor: write(fd, buf, n)",
    "recv": "reads from a socket: recv(fd, buf, n, flags)",
    "send": "writes to a socket: send(fd, buf, n, flags)",
    "fgets": "reads one line: fgets(buf, n, stream)",
    "fread": "reads items from a stream: fread(buf, size, count, stream)",
    "fopen": "opens a file: fopen(path, mode)",
    "open": "opens a file: open(path, flags, mode)",
    "getenv": "returns an environment variable's value: getenv(name)",
    "strcpy": "copies a string with no length limit: strcpy(dst, src)",
    "strncpy": "copies at most n bytes of a string: strncpy(dst, src, n)",
    "strcat": "appends a string with no length limit: strcat(dst, src)",
    "memcpy": "copies n bytes: memcpy(dst, src, n)",
    "memset": "fills n bytes with a value: memset(dst, value, n)",
    "strcmp": "compares two strings, returns 0 when equal: strcmp(a, b)",
    "strncmp": "compares at most n bytes of two strings, 0 when equal: strncmp(a, b, n)",
    "memcmp": "compares n bytes, returns 0 when equal: memcmp(a, b, n)",
    "strlen": "returns a string's length: strlen(s)",
    "printf": "prints formatted text to stdout: printf(format, ...)",
    "fprintf": "prints formatted text to a stream: fprintf(stream, format, ...)",
    "sprintf": "formats text into a buffer with no length limit: sprintf(buf, format, ...)",
    "snprintf": "formats at most n bytes into a buffer: snprintf(buf, n, format, ...)",
    "puts": "prints a string and a newline to stdout: puts(s)",
    "putchar": "prints one character: putchar(c)",
    "malloc": "allocates n bytes on the heap: malloc(n)",
    "calloc": "allocates zeroed memory: calloc(count, size)",
    "free": "frees heap memory: free(p)",
    "exit": "ends the process: exit(status)",
    "abort": "ends the process abnormally",
    "sleep": "waits a number of seconds: sleep(seconds)",
    "usleep": "waits a number of microseconds: usleep(us)",
    "ptrace": "process tracing; ptrace(PTRACE_TRACEME=0, ...) fails (-1) under a debugger",
    "clock_gettime": "reads a clock: clock_gettime(clock_id, timespec*)",
    "time": "returns the current time in seconds",
    "socket": "creates a socket: socket(domain, type, protocol)",
    "connect": "connects a socket to an address: connect(fd, addr, len)",
    "dlopen": "loads a shared library: dlopen(path, flags)",
    "dlsym": "looks up a symbol in a loaded library: dlsym(handle, name)",
    "mprotect": "changes memory protection: mprotect(addr, len, prot)",
    "mmap": "maps memory: mmap(addr, len, prot, flags, fd, offset)",
    "__stack_chk_fail": "stack-protector failure: the canary changed; aborts, never returns",
    "__libc_start_main": "C runtime start-up: calls main(argc, argv, envp)",
    "__cxa_finalize": "C++ runtime: runs destructors when a shared object unloads",
    "CreateProcessA": "starts a program: CreateProcessA(app, cmdline, ...)",
    "CreateProcessW": "starts a program: CreateProcessW(app, cmdline, ...)",
    "WinExec": "runs a command line: WinExec(cmdline, show)",
    "ShellExecuteA": "opens or runs a file: ShellExecuteA(hwnd, verb, file, params, dir, show)",
    "ShellExecuteW": "opens or runs a file: ShellExecuteW(hwnd, verb, file, params, dir, show)",
    "VirtualAlloc": "allocates memory: VirtualAlloc(addr, size, type, protect)",
    "VirtualProtect": "changes memory protection: VirtualProtect(addr, size, protect, old*)",
    "LoadLibraryA": "loads a DLL: LoadLibraryA(name)",
    "LoadLibraryW": "loads a DLL: LoadLibraryW(name)",
    "GetProcAddress": "looks up an exported function: GetProcAddress(module, name)",
    "IsDebuggerPresent": "returns non-zero under a debugger",
    "CheckRemoteDebuggerPresent": "sets *flag non-zero under a debugger: (process, flag*)",
    "CreateRemoteThread": "starts a thread in another process: (process, ..., start, param, ...)",
    "WriteProcessMemory": "writes into another process: (process, addr, buf, size, written*)",
    "ReadFile": "reads from a file or pipe: ReadFile(handle, buf, n, read*, overlapped)",
    "WriteFile": "writes to a file or pipe: WriteFile(handle, buf, n, written*, overlapped)",
    "CreateFileA": "opens or creates a file: CreateFileA(path, access, share, sa, disposition, ...)",
    "CreateFileW": "opens or creates a file: CreateFileW(path, access, share, sa, disposition, ...)",
    "Sleep": "waits a number of milliseconds: Sleep(ms)",
    "ExitProcess": "ends the process: ExitProcess(code)",
    "MultiByteToWideChar": "converts 8-bit text to UTF-16: "
                           "MultiByteToWideChar(codepage, flags, from, from_len, to, to_len)",
    "WideCharToMultiByte": "converts UTF-16 text to 8-bit text: "
                           "WideCharToMultiByte(codepage, flags, from, from_len, to, to_len, default, used*)",
    "CreateMutexA": "creates or opens a named mutex: CreateMutexA(sa, owner, name)",
    "CreateMutexW": "creates or opens a named mutex: CreateMutexW(sa, owner, name)",
    "OpenMutexA": "opens an existing mutex: OpenMutexA(access, inherit, name)",
    "OpenMutexW": "opens an existing mutex: OpenMutexW(access, inherit, name)",
    "GetModuleHandleA": "returns the base of a DLL that is already loaded: GetModuleHandleA(name)",
    "GetModuleHandleW": "returns the base of a DLL that is already loaded: GetModuleHandleW(name)",
    "GetModuleFileNameA": "writes a module's path to buf: GetModuleFileNameA(module, buf, n)",
    "GetModuleFileNameW": "writes a module's path to buf: GetModuleFileNameW(module, buf, n)",
    "CloseHandle": "closes a handle: CloseHandle(handle)",
    "GetLastError": "returns the last error code",
    "OpenProcess": "opens another process: OpenProcess(access, inherit, pid)",
    "VirtualAllocEx": "allocates memory in another process: VirtualAllocEx(process, addr, size, type, protect)",
    "CreateThread": "starts a thread in this process: CreateThread(sa, stack, start, param, flags, id*)",
    "DeleteFileA": "deletes a file: DeleteFileA(path)",
    "DeleteFileW": "deletes a file: DeleteFileW(path)",
    "CopyFileA": "copies a file: CopyFileA(from, to, fail_if_exists)",
    "CopyFileW": "copies a file: CopyFileW(from, to, fail_if_exists)",
    "NtDelayExecution": "waits; the interval counts 100 ns units, negative for a relative time: "
                        "NtDelayExecution(alertable, interval*)",
    "NtClose": "closes a handle: NtClose(handle)",
}

# exports that differ only in the text they take: the A form 8-bit text in the ANSI code page, the W form UTF-16
_TEXT_FORM = re.compile(r"[A-Za-z]\w*[a-z0-9](?:Ex)?([AW])\Z")


def text_form(name: str) -> str | None:
    """"A" or "W" when name is one of a pair of Windows exports that differ in that letter, else None."""
    m = _TEXT_FORM.match(name)
    if not m:
        return None
    from .apihash import export_names
    global _EXPORTS
    if _EXPORTS is None:
        _EXPORTS = frozenset(n for names in export_names().values() for n in names)
    return m[1] if name[:-1] + "A" in _EXPORTS and name[:-1] + "W" in _EXPORTS else None


_EXPORTS: frozenset[str] | None = None
_FORM_NOTE = {"A": "its text arguments are 8-bit (ANSI)", "W": "its text arguments are UTF-16"}

_SUFFIX_RE = re.compile(r"@(?:plt|got|iat|stub|reloc)$")

# Multiply-by-reciprocal constants compilers use for division by a small constant.
MAGIC_DIV = {0x55555556: "signed division by 3", 0xAAAAAAAB: "unsigned division by 3",
             0x66666667: "signed division by 5 (with a shift)", 0xCCCCCCCD: "unsigned division by 5 (with a shift)",
             0x92492493: "signed division by 7 (with a shift)", 0x38E38E39: "division by 9 (with a shift)",
             0x2AAAAAAB: "signed division by 6", 0x51EB851F: "division by 100 (with a shift)",
             0x10624DD3: "division by 1000 (with a shift)"}

_SHR_SIGN = re.compile(r"^shr (\w+), (0x1f|0x3f|31|63)$")
_SAR_SIGN = re.compile(r"^sar (\w+), (0x1f|0x3f|31|63)$")
_REG32 = re.compile(r"^(?:e[a-z]{2}|r\d+d)$")  # eax, esi, r8d
_REG64 = re.compile(r"^(?:r[a-z]{2}|r\d+)$")  # rax, rsi, r8
_LEA_MUL = re.compile(r"^lea (\w+), \[(\w+)\+(\w+)\*([248])\]$")
_LEA_SUM = re.compile(r"^lea (\w+), \[(\w+)\+(\w+)(?:\*([248]))?\]$")
_SETCC = {"sete": "1 if equal (or zero), else 0", "setz": "1 if zero (or equal), else 0",
          "setne": "1 if not equal (non-zero), else 0", "setnz": "1 if non-zero (not equal), else 0",
          "setg": "1 if greater (signed), else 0", "setge": "1 if greater or equal (signed), else 0",
          "setl": "1 if less (signed), else 0", "setle": "1 if less or equal (signed), else 0",
          "seta": "1 if above (unsigned), else 0", "setae": "1 if above or equal (unsigned), else 0",
          "setb": "1 if below (unsigned), else 0", "setbe": "1 if below or equal (unsigned), else 0"}
_SETCC_RE = re.compile(r"^(set[a-z]+) (\w+)$")
# an immediate written to an argument register or compared: its decimal value, so "0x258" is not read
# as 400 (the graded 4B run kept "sleep(0x258) (400 seconds)")
_IMM_RE = re.compile(r"^(?:mov (?:[re]?(?:di|si|dx|cx)|r[89]d?|e?ax|ax)|cmp \S+|push), (0x[0-9a-f]+)$|^push (0x[0-9a-f]+)$")


def import_note(name: str) -> str | None:
    """What an import does, for a call line: {runs a shell command: system(command)}. Only for a name
    the loader resolved to an import (system@plt, CreateFileW@iat): a function of the binary that is
    merely called `system` may do anything."""
    if not _SUFFIX_RE.search(name):
        return None
    bare = _SUFFIX_RE.sub("", name)
    text = IMPORTS.get(bare) or IMPORTS.get(bare.lstrip("_"))
    if not text and bare.startswith("_Z"):  # a C++ import: the model read _ZdlPvm as malloc (2026-12-20)
        from .demangle import demangle
        d = demangle(bare)
        if d:
            what = CXX_IMPORTS.get(d.split("(")[0])
            text = f"C++ {d[:160]}" + (f": {what}" if what else "")
    form = text_form(bare) if name.endswith("@iat") else None
    if form:
        text = f"{text}; {_FORM_NOTE[form]}" if text else _FORM_NOTE[form]
    return f"{{{text}}}" if text else None


CXX_IMPORTS = {"operator new": "allocates memory", "operator new[]": "allocates memory",
               "operator delete": "frees memory allocated by operator new",
               "operator delete[]": "frees memory allocated by operator new[]",
               "__cxa_throw": "throws a C++ exception"}


def syscall_note(insns: list, k: int) -> str | None:
    """Which part of Windows a direct system call asks, from the number put in eax just before it: bits 12-13
    pick the table, 0 for ntoskrnl (what ntdll's stubs call), 1 for win32k (what win32u's call). The number
    of one service changes between Windows builds, so no service is named."""
    for ins in reversed(insns[max(0, k - 6):k]):
        m = re.match(r"mov eax, (0x[0-9a-f]+|\d+)$", ins.text)
        if m:
            n = int(m[1], 0)
            if n < 0x1000:
                return f"{{system call {n:#x}: a kernel service, as ntdll.dll's stubs call}}"
            if n < 0x2000:
                return f"{{system call {n:#x}: a win32k (window and graphics) service, as win32u.dll's stubs call, not ntdll.dll's}}"
            return None
        # a short list of what may stand between: anything else could write rax in a way its text does not show
        d = re.match(r"(?:mov|lea|test|cmp|nop)\b ?([^,]*)", ins.text)
        if ins.flow != "other" or not d or not ins.text.startswith(("test", "cmp")) and _family(d[1]) == "a":
            return None
    return None


def idiom_note(text: str, imms: tuple[int, ...] = ()) -> str | None:
    """What an arithmetic idiom computes, or None."""
    if CANARY_RE.search(text):
        return CANARY_NOTE
    for rx, what in ((_SHR_SIGN, "its sign bit: 1 if it was negative, else 0"),
                     (_SAR_SIGN, "-1 if it was negative, else 0")):
        m = rx.match(text)
        # the shift must be the operand's width minus one: shr rax, 31 leaves 33 bits, not the sign
        if m and ((_REG32.match(m[1]) and int(m[2], 0) == 31) or (_REG64.match(m[1]) and int(m[2], 0) == 63)):
            return f"{{{m[1]} = {what}}}"
    m = _LEA_MUL.match(text)
    if m and m[2] == m[3]:
        return f"{{{m[1]} = {m[2]} * {int(m[4]) + 1}}}"
    m = _LEA_SUM.match(text)  # lea computes a sum; it reads no memory (the 4B judge said it loads an address)
    if m and m[2] != m[3] and m[2] not in ("rip", "eip") and m[3][0].isalpha():
        return f"{{{m[1]} = {m[2]} + {m[3]}{' * ' + m[4] if m[4] else ''}, no memory read}}"
    m = _SETCC_RE.match(text)
    if m and m[1] in _SETCC:
        return f"{{{m[2]} = {_SETCC[m[1]]}}}"
    m = _IMM_RE.match(text)
    if m:
        v = int(m[1] or m[2], 16)
        if 10 <= v < 1_000_000_000:
            return f"{{{v:#x} = {v}}}"
    if text.startswith(("imul", "mov")):
        for v in imms:  # the exact 32-bit constant, never the low half of a wider one
            hit = MAGIC_DIV.get(v) if 0 <= v <= 0xFFFFFFFF else None
            if hit:  # the constant, not a proven division: the multiply-high and shift must follow
                return f"{{{v:#x} is the multiplier compilers use for {hit}, if a multiply-high follows}}"
    return None


# Argument registers, in order: System V x86-64 (ELF, Mach-O) and Windows x64 (PE32+).
_ARGS_SYSV = (("rdi", "edi", "di", "dil"), ("rsi", "esi", "si", "sil"), ("rdx", "edx", "dx", "dl"),
              ("rcx", "ecx", "cx", "cl"), ("r8", "r8d", "r8w", "r8b"), ("r9", "r9d", "r9w", "r9b"))
_ARGS_WIN64 = (_ARGS_SYSV[3], _ARGS_SYSV[2], _ARGS_SYSV[4], _ARGS_SYSV[5])
_ORDINALS = ("1st", "2nd", "3rd", "4th", "5th", "6th")
_BACK = 12  # instructions to look back from a call


def _family(reg: str) -> str:
    m = re.fullmatch(r"r(\d+)[dwb]?", reg)
    return m[0].rstrip("dwb") if m else reg.lstrip("re")[:2].rstrip("lhx")


_M = ix.Mnemonic
_COPIES = (_M.MOV, _M.MOVZX, _M.MOVSX, _M.MOVSXD)  # the destination becomes the source, nothing else


def call_args(b, insns: list, k: int, takes=None) -> str | None:
    """Which value each argument register gets before the call at insns[k] of binary b, read back to the
    previous call or jump: {args: 1st edi = 3, 2nd rsi = rdi}. The graded 4B run swapped argument order
    ("passes the pointer as the first argument (rsi)") and read an int as a pointer; System V passes
    rdi, rsi, rdx, rcx, r8, r9 and Windows x64 rcx, rdx, r8, r9, which a small model does not keep
    straight. Only registers set in that window are named: one not listed is passed through unchanged
    or set before an earlier branch, and the note says nothing about it.

    The window ends where a jump lands (Binary.landings): after `lea rdi, [A]; jmp L; lea rdi, [B]; L: call f`
    the first argument is B only when control falls through, so nothing is said about it. An indirect jump whose
    targets were not found is the one way in that this does not see.

    What an instruction writes is the decoder's word. A value is stated only for a plain copy, an address or a
    zeroing: `sub edx, esi` and `cmove rdx, rax` are "computed at" their address, and so is a register an
    instruction writes without naming it (`cdq`, `rep stosq`) or in part (`or dh, 8`). When what the value was
    made from has changed since, or may have, the note says as of when it holds.

    takes: the argument positions the callee can read (argregs.at_call), when that is known. A register
    set in the window that the callee never reads is scratch, or set early for a later call, whatever the
    caller left in it: not an argument of this one. 32-bit code has a note of its own (stackargs.py)."""
    if insns[k].flow not in ("call", "icall"):
        return None
    if b.bitness == 32:
        from . import stackargs
        return stackargs.call_args(b, insns, k)
    order = _ARGS_WIN64 if b.format in ("PE32+", "COFF") else _ARGS_SYSV
    lands = b.landings()
    full = {_REGS[regs[0]]: n for n, regs in enumerate(order)}
    found: dict[int, str] = {}
    for j in range(k - 1, max(-1, k - 1 - _BACK), -1):
        if insns[j + 1].addr in lands:
            break  # another path joins after insns[j], with values this window does not see
        ins = insns[j]
        d = b.machine(ins.addr)
        if d is None or ins.flow in ("call", "icall", "jump", "ijump", "cjump", "ret"):
            break
        for reg in operands.written(d):
            slot = full.get(reg)
            if slot is not None and slot not in found:
                found[slot] = _value(b, insns, j, k, d, reg, order[slot])
    if takes is not None:
        found = {n: v for n, v in found.items() if n in takes}
    if not found:
        return None
    return "{args: " + ", ".join(f"{_ORDINALS[n]} {found[n]}" for n in sorted(found)) + "}"


_REGS = {regs[0]: getattr(ix.Register, regs[0].upper()) for regs in _ARGS_SYSV}


def _value(b, insns: list, j: int, k: int, d, reg: int, names: tuple) -> str:
    """What insns[j] (d, as the decoder has it) puts into the argument register reg, as it stands at insns[k]."""
    ins = insns[j]
    dest = operands.name(d.op_register(0)) if d.op_count and d.op_kind(0) == ix.OpKind.REGISTER else ""
    if dest not in names:  # another operand, a part such as dh, or no operand at all
        return f"{names[0]} computed at {ins.addr:#x}"
    src = ins.text.split(", ", 1)[1] if ", " in ins.text else ""
    if d.mnemonic in (_M.XOR, _M.SUB) and d.op1_kind == ix.OpKind.REGISTER and d.op_register(1) == d.op_register(0):
        return f"{dest} = 0"
    lea = d.mnemonic == _M.LEA
    if not (lea or d.mnemonic in _COPIES) or b.reloc_in(ins):  # or the linker fills in what it is
        return f"{dest} computed at {ins.addr:#x}"
    if lea and d.memory_base in operands.PC and d.memory_index == ix.Register.NONE:
        return f"{dest} = address {ins.refs[0]:#x}" if ins.refs else f"{dest} = address {src.strip('[]')}"
    regs, memory = operands.changed(b, insns, j, k, True)
    # `mov rdi, [rdi+8]`: the rdi it was read through is gone
    old = f" as it was at {ins.addr:#x}" if regs or memory or reg in operands.named(d, True) else ""
    if lea and re.match(r"\[(?:rsp|rbp|esp|ebp)\b", src):
        return f"{dest} = address of stack {src.strip('[]')}{old}"
    if lea:  # arithmetic on registers, no memory read: [rdi+1] is rdi + 1
        return f"{dest} = {src.strip('[]')}{old}"
    if "[" in src:
        return f"{dest} = value at {src.split(' ptr ')[-1]}{old}"
    if src in ("rsp", "esp"):
        return f"{dest} = address of stack {src}{old}"
    return f"{dest} = {src}{old}"


_MORE_ARITY = {"open": 2, "fclose": 1, "fgetc": 1, "getc": 1, "ferror": 1, "feof": 1, "fflush": 1, "strerror": 1, "atoi": 1, "strdup": 1,
               "strchr": 2, "strrchr": 2, "strstr": 2, "strcasecmp": 2, "bcmp": 3, "memchr": 3, "memmove": 3, "strncat": 3,
               "strtol": 3, "strtoul": 3, "fseek": 3, "fwrite": 4, "fputs": 2, "fputc": 2, "putc": 2, "realloc": 2, "close": 1,
               "perror": 1, "remove": 1, "rename": 2, "unlink": 1, "tolower": 1, "toupper": 1}


def arity(name: str) -> int | None:
    """How many arguments a well-known import always takes; None when it is not known or takes any number.
    open takes a third only when it creates the file, so 2."""
    name = _SUFFIX_RE.sub("", name)
    if name in _MORE_ARITY:
        return _MORE_ARITY[name]
    m = re.search(rf"\b{re.escape(name)}\(([^()]*)\)", IMPORTS.get(name, ""))
    if not m or "..." in m[1]:
        return None
    return len([a for a in m[1].split(",") if a.strip()])
