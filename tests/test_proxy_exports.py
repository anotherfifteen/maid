"""Strings that name a system DLL export used to run programs or touch files by proxy (VX-API, LOLBAS)."""

from maid.capabilities import proxy_export
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.heuristic import HeuristicModel
from maid.validator import Validator

BANK = [  # (string, the export it names or None)
    ("rundll32.exe url.dll,FileProtocolHandler calc.exe", "FileProtocolHandler"),
    ("zipfldr.dll,RouteTheCall", "RouteTheCall"),
    ("shell32.dll,ShellExec_RunDLL", "ShellExec_RunDLL"),
    ("advpack.dll,LaunchINFSection", "LaunchINFSection"),
    ("C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump", "MiniDump"),
    ("setupapi.dll", None),
    ("OpenURLs are not allowed", None),
    ("MyFileProtocolHandlerFactory", None),
    ("Please open the url in a browser", None),
]


def test_bank():
    got = [(s, proxy_export(s)) for s, _ in BANK]
    assert got == BANK


def test_rule_claim_cites_the_string_and_validates():
    store = EvidenceStore(connect(":memory:"), "sha")
    text = "; strings in .rdata\n0x403010: rundll32.exe url.dll,FileProtocolHandler %s"
    ev = store.put("strings.find", "1", {"section": ".rdata"}, text, None, 0x403000, 0x404000)

    class Ctx:
        task = {"id": 1, "kind": "strings", "key": ".rdata", "lo": 0x403000, "hi": 0x404000, "payload": {}}
        evidence = [ev]
        heuristic_done = False
    Ctx.store = store
    claims = HeuristicModel().act([], {}, Ctx())["claims"]
    hits = [c for c in claims if "url.dll" in c["claim"]]
    assert hits and Validator(store, set()).check(hits[0]).ok, (hits, Validator(store, set()).check(hits[0]).errors)


def test_every_description_passes_the_role_gates():
    from maid.capabilities import PROXY_EXPORTS
    for name, (dll, does) in PROXY_EXPORTS.items():
        store = EvidenceStore(connect(":memory:"), "sha")
        line = f"0x403010: {dll.split(',')[0]},{name}"
        ev = store.put("strings.find", "1", {"section": ".rdata"}, "; strings in .rdata\n" + line, None, 0x403000, 0x404000)

        class Ctx:
            task = {"id": 1, "kind": "strings", "key": ".rdata", "lo": 0x403000, "hi": 0x404000, "payload": {}}
            evidence = [ev]
            heuristic_done = False
        Ctx.store = store
        hits = [c for c in HeuristicModel().act([], {}, Ctx())["claims"] if f"names {name}," in c["claim"]]
        assert hits, name
        v = Validator(store, set()).check(hits[0])
        assert v.ok, (name, v.errors)
