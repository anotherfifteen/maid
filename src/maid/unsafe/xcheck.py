"""`maid xcheck`: maid's own reading of a binary against capstone, LIEF, rizin and angr.

With memory safety off only (unsafe/__init__.py). Each installed backend reads the same bytes, and
the report lists where it disagrees with maid: a section or import maid's parser missed, an
instruction iced-x86 and Capstone decode differently, a function another tool finds and maid
does not. A disagreement is a lead to look at, not a verdict on either side. A backend that is
not installed, or fails, is reported as such and the others still run.
"""

from __future__ import annotations

import time

MAX_FUNCS = 400  # functions decoded twice, at most
MAX_LIST = 25  # examples shown per finding


def run(binary, only: list[str] | None = None) -> dict:
    from . import BACKENDS, installed, load

    out = {"file": binary.path, "sha256": binary.sha256, "backends": {}}
    for name, fn in (("lief", _lief), ("capstone", _capstone), ("rizin", _rizin), ("angr", _angr)):
        if only and name not in only:
            continue
        if not installed(name):
            out["backends"][name] = {"status": "not installed", "install": f"pip install {BACKENDS[name][1]}"}
            continue
        mod = load(name, binary)
        if mod is None:
            out["backends"][name] = {"status": "not used (memory safety on, or the sample is flagged)"}
            continue
        t = time.monotonic()
        try:
            res = fn(mod, binary)
            res["status"] = "ran"
        except Exception as e:  # noqa: BLE001  one backend failing must not stop the others
            res = {"status": f"failed: {type(e).__name__}: {e}"[:300]}
        res["seconds"] = round(time.monotonic() - t, 2)
        out["backends"][name] = res
    return out


def _ours(binary) -> set[int]:
    from ..inventory import inventory
    return {f.lo for f in inventory(binary) if f.kind == "func"}


def _diff_funcs(ours: set[int], theirs: set[int], binary) -> dict:
    code = [s for s in binary.sections if s.exec]
    theirs = {a for a in theirs if any(s.addr <= a < s.end for s in code)}  # same scope as maid's inventory
    only_them, only_us = sorted(theirs - ours), sorted(ours - theirs)
    return {"functions": len(theirs), "maid_functions": len(ours), "agree": len(ours & theirs),
            "only_theirs": len(only_them), "only_maid": len(only_us),
            "only_theirs_examples": [hex(a) for a in only_them[:MAX_LIST]],
            "only_maid_examples": [hex(a) for a in only_us[:MAX_LIST]]}


def _lief(lief, binary) -> dict:
    parsed = lief.parse(bytes(binary.data))
    if parsed is None:
        return {"note": "LIEF could not parse the file"}
    theirs = {}
    for s in parsed.sections:
        va = s.virtual_address
        if isinstance(parsed, lief.PE.Binary):  # an RVA
            va += parsed.optional_header.imagebase
        if s.name and (s.size or getattr(s, "virtual_size", 0)):
            theirs[s.name] = va
    ours = {s.name: s.addr for s in binary.sections}
    names_l = {str(n) for n in theirs}
    missing = sorted(names_l - set(ours))
    moved = sorted(n for n in names_l & set(ours) if theirs[n] != ours[n])
    imps = set()
    try:
        if isinstance(parsed, lief.PE.Binary):
            for lib in parsed.imports:
                for e in lib.entries:
                    if e.name:
                        imps.add(e.name)
        else:
            imps = {f.name for f in parsed.imported_functions if f.name}
    except Exception:  # noqa: BLE001
        pass
    our_imps = {i.split("@")[0] for i in binary.imports}
    imp_missing = sorted(i for i in imps if i.split("@")[0] not in our_imps)
    entry = getattr(parsed, "entrypoint", None)
    return {"sections": len(theirs), "sections_maid_lacks": missing[:MAX_LIST],
            "sections_at_other_addresses": [f"{n}: LIEF {theirs[n]:#x}, maid {ours[n]:#x}" for n in moved][:MAX_LIST],
            "imports": len(imps), "imports_maid_lacks": imp_missing[:MAX_LIST], "imports_maid_lacks_count": len(imp_missing),
            "entry": hex(entry) if entry is not None else None, "entry_agrees": entry == binary.entry}


def _capstone(cs, binary) -> dict:
    import iced_x86 as ix

    from ..inventory import inventory

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if binary.bitness == 64 else cs.CS_MODE_32)
    funcs = [f for f in inventory(binary) if f.kind == "func"][:MAX_FUNCS]
    total, diffs, examples = 0, 0, []
    fmt = ix.Formatter(ix.FormatterSyntax.INTEL)
    for f in funcs:
        code = binary.read(f.lo, min(f.hi - f.lo, 1 << 16))
        theirs = {i.address: (i.size, i.mnemonic) for i in md.disasm(code, f.lo)}
        for ins in ix.Decoder(binary.bitness, code, ip=f.lo):
            total += 1
            got = theirs.get(ins.ip)
            ours_mn = fmt.format_mnemonic(ins).split()[-1] if ins.code != ix.Code.INVALID else "(invalid)"
            if got is None or got[0] != ins.len or not _same_mnemonic(ours_mn, got[1]):
                diffs += 1
                if len(examples) < MAX_LIST:
                    examples.append(f"{ins.ip:#x}: iced-x86 {fmt.format(ins)!r} ({ins.len} bytes), capstone "
                                    + (f"{got[1]!r} ({got[0]} bytes)" if got else "no instruction here"))
    return {"functions_compared": len(funcs), "instructions": total, "disagreements": diffs, "examples": examples}


_ALIASES = [{"je", "jz"}, {"jne", "jnz"}, {"jb", "jc", "jnae"}, {"jae", "jnc", "jnb"}, {"sete", "setz"},
            {"setne", "setnz"}, {"cmove", "cmovz"}, {"cmovne", "cmovnz"}, {"ret", "retn"}, {"movsd", "movsl"},
            {"mov", "movabs"}, {"cwde", "cwtl"}, {"cdqe", "cltq"}, {"cdq", "cltd"}, {"cqo", "cqto"}]


def _same_mnemonic(a: str, b: str) -> bool:
    a, b = a.lower(), b.lower().split()[-1] if b else ""
    if a == b or a.rstrip("bwdq") == b.rstrip("bwdq"):
        return True
    return any(a in s and b in s for s in _ALIASES)


def _rizin(rzpipe, binary) -> dict:
    import json
    import os
    if not os.path.isfile(binary.path):
        return {"note": "rizin reads a file on disk; this sample is in memory only"}
    r = rzpipe.open(binary.path, flags=["-2"])
    try:
        r.cmd("aaa")
        funcs = json.loads(r.cmd("aflj") or "[]")
    finally:
        r.quit()
    return _diff_funcs(_ours(binary), {f["offset"] for f in funcs}, binary)


def _angr(angr, binary) -> dict:
    import io
    proj = angr.Project(io.BytesIO(binary.data), auto_load_libs=False,
                        main_opts={"base_addr": binary.image_base or 0})
    cfg = proj.analyses.CFGFast(normalize=True)
    return _diff_funcs(_ours(binary), {a for a, f in cfg.kb.functions.items() if not f.is_simprocedure
                                       and not f.is_plt}, binary)


def markdown(res: dict) -> str:
    lines = [f"# maid xcheck: {res['file']}", "", f"sha256 {res['sha256']}", "",
             "Each backend below is C or C++ that read the sample (memory safety was off). A disagreement "
             "is a lead to check, not a verdict on either side.", ""]
    for name, r in res["backends"].items():
        lines.append(f"## {name}: {r.get('status')}" + (f" ({r['seconds']} s)" if "seconds" in r else ""))
        for k, v in r.items():
            if k in ("status", "seconds"):
                continue
            if isinstance(v, list):
                if v:
                    lines.append(f"- {k.replace('_', ' ')}:")
                    lines += [f"  - {x}" for x in v]
            else:
                lines.append(f"- {k.replace('_', ' ')}: {v}")
        lines.append("")
    return "\n".join(lines)
