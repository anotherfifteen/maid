"""Decompiler output as evidence: maid reads a JSON export, it never runs the decompiler itself.

`integrations/ghidra/maid_export_decompiled.py` writes the file from Ghidra (headless or GUI):

    {"tool": "Ghidra 11.0.3", "sha256": "...", "functions": [{"rva": "0x1149", "name": "FUN_00101149",
     "c": "undefined8 FUN_00101149(int param_1) { ... }"}, ...]}

Addresses are RVAs (offsets from the image base) because Ghidra rebases position-independent
images (ELF PIE starts at 0x100000 there); maid adds its own image base. Each function that
matches one in maid's inventory becomes a `func.decompile` record over that function's range,
so a claim can quote the C and the validator checks the quote like any other.

Two things make the C line up with the rest of the evidence. The decompiler's own names carry its
rebased addresses (`FUN_00105c40`, `DAT_0010a161`); they are rewritten to maid's (`sub_5c40`,
`DAT_a161`), so a call in the C names the function the disassembly and the notes name. And when the
export gives each line's address (`lines`), a part of a long function (chunks.py) gets the lines
that belong to it (`part`), since the whole C of such a function does not fit beside its listing.
"""

from __future__ import annotations

import json
import re

from .binary import Binary
from .evidence import EvidenceStore
from .inventory import function_starting

MAX_C = 12000
MAX_FILE = 64 * 1024 * 1024
MAX_LINES = 20000
PART_C = 5000  # characters of C shown with one part of a long function
_LITERAL = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')""")  # split() puts the literals at odd places
_NAME = re.compile(r"\b([A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)*?_)([0-9a-f]{8,16})\b")


def _renamer(binary: Binary, their_base: int | None):
    """Rewrites the decompiler's address-bearing names to maid's addresses. Identity when the
    export does not say where the decompiler loaded the image."""
    if their_base is None:
        return lambda s: s
    shift = binary.image_base - their_base
    lo, hi = binary.image_base, max((s.end for s in binary.sections), default=binary.image_base)

    def one(m: re.Match) -> str:
        a = int(m.group(2), 16) + shift
        if not lo <= a < hi + 0x1000:
            return m.group(0)
        return ("sub_" if m.group(1) == "FUN_" else m.group(1)) + f"{a:x}"

    # names only: a string or character literal is the program's data and stays as the decompiler gave it
    return lambda s: "".join(seg if k % 2 else _NAME.sub(one, seg) for k, seg in enumerate(_LITERAL.split(s)))


def _their_base(doc: dict) -> int | None:
    try:
        return int(str(doc["image_base"]), 16)
    except (KeyError, ValueError):
        pass
    for f in doc["functions"]:  # an older export: FUN_<address> minus the function's RVA
        m = re.fullmatch(r"FUN_([0-9a-f]{8,16})", str(f.get("name") or "")) if isinstance(f, dict) else None
        if m:
            try:
                return int(m.group(1), 16) - int(str(f.get("rva")), 16)
            except ValueError:
                return None
    return None


class DecompiledError(Exception):
    pass


def import_file(store: EvidenceStore, binary: Binary, path: str) -> int:
    """Store each decompiled function as evidence. Returns how many matched maid's functions."""
    with open(path, "rb") as fh:
        raw = fh.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise DecompiledError("decompiled export is larger than 64 MiB")
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise DecompiledError(f"not JSON: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("functions"), list):
        raise DecompiledError("expected an object with a functions list")
    if not doc["functions"]:  # a failed decompiler run that still wrote a file: never analyse nothing
        raise DecompiledError("the export lists no functions: the decompiler run probably failed")
    sha = str(doc.get("sha256") or "").lower()
    if sha and sha != binary.sha256:
        raise DecompiledError("the export is for a different file (sha256 mismatch)")
    if binary.image_base is None:
        raise DecompiledError("this file type has no image base to map RVAs (object files are not supported)")
    tool = str(doc.get("tool") or "decompiler")[:64]
    rename = _renamer(binary, _their_base(doc))
    n = 0
    for f in doc["functions"]:
        if not isinstance(f, dict) or not isinstance(f.get("c"), str):
            continue
        try:
            rva = int(str(f.get("rva")), 16)
        except ValueError:
            continue
        item = function_starting(binary, binary.image_base + rva)
        if item is None:
            continue
        lines = _lines(f.get("lines"), binary, item, rename)
        c = "\n".join(t for _, t in lines).strip("\n") if lines else rename(f["c"])
        if len(c) > MAX_C:
            c = c[:MAX_C] + "\n/* ... truncated by maid */"
        text = f"; decompiled {item.name} [{item.lo:#x}, {item.hi:#x}) by {tool}\n{c}"
        store.put("func.decompile", tool, {"addr": f"{item.lo:#x}"}, text,
                  {"name": str(f.get("name") or "")[:128], "lines": lines}, item.lo, item.hi)
        n += 1
    if n == 0:
        raise DecompiledError("no exported function matches a function of this file: wrong file or image base")
    return n


def _lines(raw, binary: Binary, item, rename) -> list[list]:
    """[[address or None, text]] from the export's `lines`, addresses in maid's space and kept only
    inside the function. [] when the export has none or they are malformed."""
    if not isinstance(raw, list) or not raw or len(raw) > MAX_LINES:
        return []
    out = []
    for row in raw:
        if not (isinstance(row, list) and len(row) == 2 and isinstance(row[1], str)):
            return []
        addr = None
        if isinstance(row[0], str):
            try:
                addr = binary.image_base + int(row[0], 16)
            except ValueError:
                return []
            if not item.lo <= addr < item.hi:
                addr = None
        out.append([addr, rename(row[1])])
    return out


def part(store: EvidenceStore, func_lo: int, lo: int, hi: int, part_no: int, parts: int) -> str | None:
    """A func.decompile record for one part [lo, hi) of the long function at func_lo: the function's
    first line and the C lines whose code lies in the part, in the C's order, with `...` where lines
    of other parts were left out. None without an imported C with line addresses, or when no line
    belongs to the part."""
    ev = find(store, func_lo)
    rec = store.get(ev) if ev else None
    lines = (rec["result"] or {}).get("lines") if rec else None
    if not lines:
        return None
    mine = [k for k, (a, _) in enumerate(lines) if a is not None and lo <= a < hi]
    if not mine:
        return None
    keep = set(mine)
    for k in mine:  # a line with no code of its own (a brace, an else) stays with its neighbour
        for step in (-1, 1):
            j = k + step
            while 0 <= j < len(lines) and lines[j][0] is None and lines[j][1].strip() and j not in keep:
                if _is_declaration(lines[j][1]):
                    break
                keep.add(j)
                j += step
    for k in sorted(keep):  # and the conditions it sits under, which may belong to an earlier part
        keep.update(_guards(lines, k))
    head = next((t for _, t in lines if t.strip() and not t.lstrip().startswith(("/*", "//"))), "")
    body, size, last = [], 0, None
    for k in sorted(keep):
        t = lines[k][1]
        if t == head:
            continue
        if size + len(t) > PART_C:
            body.append("/* ... more lines of this part left out by maid */")
            break
        if last is not None and k != last + 1:
            body.append("  ...")
        body.append(t)
        size += len(t) + 1
        last = k
    name = rec["text"].split("\n", 1)[0].split(" [", 1)[0].removeprefix("; decompiled ")
    text = (f"; decompiled {name} part {part_no}/{parts} [{lo:#x}, {hi:#x}) by {rec['version']}: the C lines whose code "
            f"is in this part\n{head}\n  ...\n" + "\n".join(body))
    return store.put("func.decompile", rec["version"], {"addr": f"{func_lo:#x}", "part": f"{lo:#x}"}, text,
                     {"part": [lo, hi]}, lo, hi, derived_from=[ev])


def _indent(t: str) -> int:
    return len(t) - len(t.lstrip(" "))


_HEADER = ("if ", "if(", "else if", "while ", "while(", "for ", "for(", "switch", "do ", "do{")


def _header(lines: list, j: int) -> int:
    """The line a block's opening line j belongs to: j itself, or, when j is the last line of a
    condition the decompiler wrapped (`if ((a != 0) &&` / `(b != 0)) {`), the line the condition
    starts on."""
    body = lines[j][1].strip()
    if not body.endswith("{") or body == "{" or body.startswith(_HEADER + ("else", "case ", "default:")):
        return j
    for k in range(j - 1, max(j - 12, -1), -1):
        t = lines[k][1].strip()
        if t.startswith(_HEADER):
            return k
        if not t or t.endswith((";", "{", "}", ":")):
            break
    return j


def _guards(lines: list, k: int) -> list[int]:
    """The lines that open the blocks line k is nested in (`if (...) {`, `case 3:`, `do {`), innermost
    first; for an `else`, its `if` too; a condition wrapped over several lines whole. They say when
    the line runs."""
    out, depth, want_if = [], _indent(lines[k][1]), None
    j = k - 1
    while j >= 0:
        t = lines[j][1]
        body = t.strip()
        if not body or _indent(t) == 0:  # a label, or the function's own lines
            j -= 1
            continue
        top = _header(lines, j)
        head, ind = lines[top][1].strip(), _indent(lines[top][1])
        if want_if is not None and ind == want_if and head.startswith(("if ", "if(", "else if")):
            out.extend(range(j, top - 1, -1))
            want_if = ind if head.startswith("else") else None
        elif ind < depth and (body.endswith("{") or body.startswith(("case ", "default:"))):
            out.extend(range(j, top - 1, -1))
            depth = ind
            want_if = ind if head.startswith("else") else None
        if depth <= 2 and want_if is None:
            break
        j = top - 1
    return out


def _is_declaration(t: str) -> bool:
    """A local's declaration (`  int iVar4;`): no code, and a long function has dozens."""
    return bool(re.fullmatch(r"\s*[A-Za-z_][\w ]*[\s*]+\w+(?:\s*\[\w+\])*;", t))


def find(store: EvidenceStore, lo: int) -> str | None:
    row = store.con.execute(
        "SELECT ev_id FROM evidence WHERE sha=? AND tool='func.decompile' AND lo=? AND args NOT LIKE '%\"part\"%' "
        "ORDER BY created LIMIT 1",
        (store.sha, store_lo(lo))).fetchone()
    return row["ev_id"] if row else None


def store_lo(lo: int) -> int:
    from .db import to_db

    return to_db(lo)
