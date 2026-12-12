"""Second set of anti-analysis rules (Check Point anti-debug, Hell's Gate, VX-API), on a labeled bank.

Each entry is a function body and the category it truly shows (None: nothing). The bank holds the
pattern and its look-alikes, so both missed checks and false ones count.
"""

import re

import pytest

from maid.anti import HEADLINE, checks

FUNC = "; function sub_1000 [0x1000, 0x1100) page 1/1\n"

BANK = [
    # NtQueryInformationProcess: only classes 7, 0x1e, 0x1f are debugger checks
    ("debugger", "0x1000: mov edx, 7\n0x1005: mov rcx, -1\n0x100c: call qword ptr [0x3000]  ; <NtQueryInformationProcess@iat>"),
    ("debugger", "0x1000: mov edx, 0x1f\n0x1005: call qword ptr [0x3000]  ; <NtQueryInformationProcess@iat>"),
    ("debugger", "0x1000: push 0\n0x1002: push 4\n0x1004: push eax\n0x1005: push 7\n0x1007: push -1\n"
                 "0x1009: call qword ptr [0x3000]  ; <NtQueryInformationProcess@iat>"),
    (None, "0x1000: xor edx, edx\n0x1002: mov rcx, -1\n0x1009: call qword ptr [0x3000]  ; <NtQueryInformationProcess@iat>"),  # basic info
    (None, "0x1000: mov edx, 0x1b\n0x1005: call qword ptr [0x3000]  ; <NtQueryInformationProcess@iat>"),  # image file name
    ("debugger_maybe", "0x1000: mov edx, r8d\n0x1003: call qword ptr [0x3000]  ; <NtQueryInformationProcess@iat>"),
    ("debugger", "0x1000: mov edx, 0x11\n0x1005: mov rcx, -2\n0x100c: call qword ptr [0x3000]  ; <NtSetInformationThread@iat>"),
    (None, "0x1000: mov edx, 0x1d\n0x1005: call qword ptr [0x3000]  ; <NtSetInformationThread@iat>"),
    ("debugger", '0x1000: lea rdx, [0x2000]  ; "NtQueryInformationProcess"\n0x1007: call 0x3000\n'
                 "0x100c: mov edx, 7\n0x1011: mov rcx, rbx\n0x1014: call rax"),
    (None, '0x1000: lea rdx, [0x2000]  ; "NtQueryInformationProcess"\n0x1007: call 0x3000\n'
           "0x100c: xor edx, edx\n0x100e: call rax"),
    # heap flags through the PEB
    ("peb_debug", "0x1000: mov rax, gs:[0x60]\n0x1009: mov rcx, [rax+0x30]\n0x100d: mov eax, [rcx+0x74]\n0x1010: ret"),
    ("peb_heap", "0x1000: mov rax, gs:[0x60]\n0x1009: mov rcx, [rax+0x30]\n0x100d: call 0x2000\n0x1012: ret"),
    # a helper that returns the PEB (VX-API's GetPeb), or ntdll's RtlGetCurrentPeb
    ("peb_debug", "0x1000: call 0x2000  ; {returns the 64-bit PEB}\n0x1005: movzx eax, byte ptr [rax+2]\n0x1009: ret"),
    (None, "0x1000: call 0x2000  ; {returns the 64-bit PEB}\n0x1005: mov eax, [rax+0x120]\n0x100b: ret"),  # OS build
    ("peb_debug", "0x1000: call qword ptr [0x3000]  ; <RtlGetCurrentPeb@iat>\n0x1006: mov eax, [rax+0xbc]"),
    # shared user data, trap flag, ICEBP
    ("kuser_debug", "0x1000: cmp byte ptr [0x7ffe02d4], 0\n0x1007: jne short 0x1010"),
    ("trapflag", "0x1000: pushfq\n0x1001: or qword ptr [rsp], 0x100\n0x1009: popfq"),
    (None, "0x1000: pushfq\n0x1001: pop rax\n0x1002: ret"),
    ("debugger", "0x1000: int1\n0x1001: ret"),
    # direct system calls and the Hell's Gate stub search
    ("syscall", "0x1000: mov r10, rcx\n0x1003: mov eax, 0x18\n0x1008: syscall\n0x100a: ret"),
    (None, "0x1000: mov r10, rcx\n0x1003: call 0x2000\n0x1008: ret"),
    ("syscall_scan", "0x1000: cmp dword ptr [rax], 0xb8d18b4c\n0x1006: jne short 0x1020"),
    # several names in one function
    ("patch", '0x1000: lea rdx, [rip+0x100]  ; "AmsiScanBuffer"\n0x1007: call qword ptr [0x3000]  ; <GetProcAddress@iat>\n'
              "0x100c: call qword ptr [0x3000]  ; <VirtualProtect@iat>"),
    (None, '0x1000: lea rdx, [rip+0x100]  ; "AmsiScanBuffer"\n0x1007: call qword ptr [0x3000]  ; <GetProcAddress@iat>\n0x100c: call rax'),
    ("sleep_obf", "0x1000: call qword ptr [0x3000]  ; <CreateTimerQueueTimer@iat>\n0x1005: call qword ptr [0x3000]  ; <NtContinue@iat>\n"
                  "0x100a: call qword ptr [0x3000]  ; <SystemFunction032@iat>"),
    ("hwbp", "0x1000: mov dword ptr [rsp+0x30], 0x100010\n0x1008: call qword ptr [0x3000]  ; <GetThreadContext@iat>"),
    (None, "0x1000: mov dword ptr [rsp+0x30], 0x10000b\n0x1008: call qword ptr [0x3000]  ; <GetThreadContext@iat>"),  # full context
    ("callback_exec", "0x1000: call qword ptr [0x3000]  ; <EnumWindows@iat>\n0x1005: ret"),  # rcx: a parameter
    (None, "0x1000: lea rcx, [0x2000]  ; <sub_2000>\n0x1007: call qword ptr [0x3000]  ; <EnumWindows@iat>"),
    ("callback_exec", "0x1000: mov rcx, rax\n0x1003: call qword ptr [0x3000]  ; <EnumSystemLocalesA@iat>"),
    (None, "0x1000: push 0\n0x1002: push 0x401000  ; <sub_401000>\n0x1007: call dword ptr [0x3000]  ; <EnumWindows@iat>"),
    ("callback_exec", "0x1000: push 0\n0x1002: push eax\n0x1003: call dword ptr [0x3000]  ; <EnumWindows@iat>"),
    ("debugger", "0x1000: call qword ptr [0x3000]  ; <CsrGetProcessId@iat>\n0x1005: call qword ptr [0x3000]  ; <OpenProcess@iat>"),
]
NEW = {"debugger", "debugger_maybe", "peb_debug", "peb_heap", "kuser_debug", "trapflag", "syscall", "syscall_scan",
       "patch", "sleep_obf", "hwbp", "callback_exec"}


def _cats(text):
    rec = {"tool": "disasm.range", "ev_id": "e1", "text": FUNC + text}
    return {c for c, _, _ in checks([rec], windows=True)} & NEW


@pytest.mark.parametrize("label,text", BANK)
def test_bank(label, text):
    assert _cats(text) == ({label} if label else set()), text


def test_old_rule_called_every_class_a_debugger_check():
    # the measurement: before, all 8 NtQueryInformationProcess / NtSetInformationThread entries said
    # "debugger"; 3 of them do not check for one and 1 cannot be told
    nt = [(lbl, t) for lbl, t in BANK if ("InformationProcess" in t or "InformationThread" in t) and "@iat>" in t]
    assert len(nt) == 8 and sum(lbl == "debugger" for lbl, _ in nt) == 4


def test_every_new_headline_passes_the_validator():
    from tests.test_fable_review import _rules_on
    for label, text in BANK:
        if not label:
            continue
        body = FUNC.replace("sub_1000", "sub_480f60").replace("0x1000, 0x1100", "0x480f60, 0x481060")
        body += re.sub(r"^0x1(0[0-9a-f]{2}):", lambda m: f"0x{0x480f60 + int(m[1], 16):x}:", text, flags=re.M)
        claims, bad = _rules_on(body, "PE32+")
        assert not bad, (label, bad)
        assert any(HEADLINE[label].split(":")[0][:30] in c["claim"] for c in claims), (label, [c["claim"] for c in claims])


def test_a_peb_getter_is_noted_in_the_disassembly(tmp_path):
    import shutil
    import subprocess

    from maid.binary import open_binary
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.tools import Tools
    from tests.conftest import CC
    if shutil.which(CC) is None:
        pytest.skip("no compiler")
    src = tmp_path / "g.c"
    src.write_text("__attribute__((noinline)) void *get_peb(void) { void *p; __asm__ volatile(\"mov %%gs:0x60, %0\" : \"=r\"(p)); return p; }\n"
                   "int main(void) { return ((unsigned char *)get_peb())[2]; }\n")
    out = tmp_path / "g"
    subprocess.run([CC, "-O2", "-o", str(out), str(src)], check=True)
    b = open_binary(str(out))
    t = Tools(b, EvidenceStore(connect(":memory:"), b.sha256))
    main = next(a for a, (n, _) in b.symbols.items() if n == "main")
    from maid.inventory import function_at
    f = function_at(b, main)
    text = t.store.get(t.disasm_range(f.lo, f.hi)[0])["text"]
    assert "{returns the 64-bit PEB}" in text, text
    rec = t.store.get(t.disasm_range(f.lo, f.hi)[0])
    assert "peb_debug" in {c for c, _, _ in checks([rec], windows=True)}
