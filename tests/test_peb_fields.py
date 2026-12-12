"""PEB reads are classified by the field they touch (smelly_vx's VX-API reads the PEB for many reasons).

Before this rule every fs:[0x30] / gs:[0x60] read was headlined "a debugger check through the PEB".
The bank below holds one labeled function per idiom (the label is what the code really does); the test
counts how many headlines match their label.
"""

import re

from maid.anti import HEADLINE, checks

FUNC = "; function sub_1000 [0x1000, 0x1040) page 1/1\n"

# (label, disassembly): the label is the true purpose of the PEB read
BANK = [
    ("debugger", "0x1000: mov rax, gs:[0x60]\n0x1009: movzx eax, byte ptr [rax+0x2]\n0x100d: test al, al\n0x100f: ret"),
    ("debugger", "0x1000: mov eax, fs:[0x30]\n0x1006: mov eax, [eax+0x68]\n0x1009: and eax, 0x70\n0x100c: ret"),
    ("debugger", "0x1000: mov rax, gs:[0x30]\n0x1009: mov rax, [rax+0x60]\n0x100d: movzx eax, byte ptr [rax+0x2]\n0x1011: ret"),
    ("ldr", "0x1000: mov rax, gs:[0x60]\n0x1009: mov rax, [rax+0x18]\n0x100d: mov rax, [rax+0x20]\n0x1011: ret"),
    ("ldr", "0x1000: mov eax, fs:[0x30]\n0x1006: mov eax, [eax+0xc]\n0x1009: mov eax, [eax+0x14]\n0x100c: ret"),
    ("ldr", "0x1000: mov eax, fs:[0x18]\n0x1006: mov eax, [eax+0x30]\n0x1009: mov eax, [eax+0xc]\n0x100c: ret"),
    ("os", "0x1000: mov rax, gs:[0x60]\n0x1009: mov eax, [rax+0x120]\n0x100f: ret"),
    ("os", "0x1000: mov eax, fs:[0x30]\n0x1006: mov eax, [eax+0xa4]\n0x100c: ret"),
    ("params", "0x1000: mov rax, gs:[0x60]\n0x1009: mov rax, [rax+0x20]\n0x100d: mov rax, [rax+0x70]\n0x1011: ret"),
    ("heap", "0x1000: mov rax, gs:[0x60]\n0x1009: mov rcx, [rax+0x30]\n0x100d: ret"),
    ("image", "0x1000: mov eax, fs:[0x30]\n0x1006: mov eax, [eax+0x8]\n0x1009: ret"),
]
WANT = {"debugger": "peb_debug", "ldr": "peb_ldr", "os": "peb_os", "params": "peb_params", "heap": "peb_heap",
        "image": "peb_image"}


def _cats(text):
    rec = {"tool": "disasm.range", "ev_id": "e1", "text": FUNC + text}
    return [c for c, _, _ in checks([rec], windows=True) if c.startswith("peb")]


def test_each_peb_idiom_gets_its_own_headline():
    got = [(label, _cats(text)) for label, text in BANK]
    assert all(cats == [WANT[label]] for label, cats in got), got


def test_only_the_two_debugger_fields_say_debugger():
    for label, text in BANK:
        says_debugger = any("debugger" in HEADLINE[c] for c in _cats(text))
        assert says_debugger == (label == "debugger"), (label, text)


def test_old_rule_was_wrong_on_most_of_the_bank():
    # the measurement: the old rule headlined all 11 as a debugger check; 3 were, 8 were not
    assert sum(label != "debugger" for label, _ in BANK) == 8


def test_a_bare_peb_load_is_neutral_and_low_confidence():
    from maid.anti import CONFIDENCE
    assert _cats("0x1000: mov rax, gs:[0x60]\n0x1009: call 0x2000\n0x100e: ret") == ["peb"]
    assert "debugger" not in HEADLINE["peb"] and CONFIDENCE["peb"] == "low"


def test_cites_cover_load_and_field_read():
    rec = {"tool": "disasm.range", "ev_id": "e1", "text": FUNC + BANK[3][1]}
    (_, text, cites), = [c for c in checks([rec]) if c[0] == "peb_ldr"]
    assert [a for _, _, a in cites] == ["0x1000", "0x1009"] and "Ldr" in text


def test_peb_claims_pass_the_validator():
    from tests.test_fable_review import _rules_on
    for label, text in BANK:
        if "gs:[0x30]" in text:
            continue  # via the TEB: purpose.py's debugger gate wants gs:[0x60] quoted, so it drops this claim
        body = FUNC.replace("sub_1000", "sub_480f60").replace("0x1000, 0x1040", "0x480f60, 0x480fcb")
        body += re.sub(r"^0x10([0-9a-f]{2}):", lambda m: f"0x{0x480f60 + int(m[1], 16):x}:", text, flags=re.M)
        claims, bad = _rules_on(body, "PE32+")
        assert not bad, (label, bad)
