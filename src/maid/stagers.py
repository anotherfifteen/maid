"""Programs that carry another language inside them: what static analysis of the machine code misses.

smelly_vx (vx-underground, December 2026) points out that stealers now ship as multi-stage,
multi-language bundles (Python, Node, AppleScript, PowerShell) that defeat disassembly and emulation:
the native code is a stock interpreter and the behaviour is in the bundled script. This module
finds those bundles in the file's bytes and reports what the script is, so claims about the program
are not made from the interpreter alone. Nothing is run or unpickled; Python code objects are not
unmarshalled (only their zlib layer is undone and readable strings listed).

- PyInstaller: the CArchive cookie (MEI\\x0c\\x0b\\x0a\\x0b\\x0e) at the end of the package, its table of
  contents, the entry-point scripts (type 's') and readable strings of each script's code object;
- Node.js single executable applications: the NODE_SEA fuse and the bundled JavaScript;
- encoded scripts in strings: base64 (and PowerShell's UTF-16 base64) that decodes to AppleScript,
  shell, PowerShell or JavaScript text.
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass, field

PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
SEA_FUSE = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2"
MAX_TOC = 4096
MAX_SCRIPT = 4 << 20
_B64 = re.compile(rb"[A-Za-z0-9+/]{80,}={0,2}")
SCRIPT_MARKS = (
    ("AppleScript", re.compile(rb"(?i)\b(?:do shell script|tell application|osascript|display dialog)\b")),
    ("PowerShell", re.compile(rb"(?i)\b(?:Invoke-Expression|IEX|New-Object|DownloadString|Invoke-WebRequest|"
                              rb"FromBase64String|Start-Process)\b")),
    ("shell", re.compile(rb"(?:^#!/bin/(?:ba|z)?sh|\bcurl\s+-[a-zA-Z]*\s|\bchmod\s+\+x\b|\bwget\s+http)")),
    ("JavaScript", re.compile(rb"\b(?:require\(['\"]|child_process|process\.env|module\.exports)")),
)


@dataclass
class Bundle:
    kind: str
    offset: int
    facts: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)


def _printable(b: bytes) -> float:
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / max(len(b), 1)


def _runs(b: bytes, n: int = 6, limit: int = 12) -> list[str]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % n, b):
        out.append(m.group().decode())
        if len(out) >= limit:
            break
    return out


def pyinstaller(data: bytes) -> Bundle | None:
    at = data.rfind(PYI_MAGIC)
    if at < 0 or at + 24 > len(data):
        return None
    pkg_len, toc, toc_len, pyver = (int.from_bytes(data[at + 8 + 4 * k:at + 12 + 4 * k], "big") for k in range(4))
    cookie_end = at + 24 + (64 if at + 88 <= len(data) else 0)
    start = cookie_end - pkg_len
    if not (0 <= start < at and 0 < toc_len <= len(data) and start + toc + toc_len <= len(data)):
        return None
    lib = data[at + 24:at + 88].split(b"\0")[0].decode(errors="replace") if cookie_end > at + 24 else ""
    out = Bundle("PyInstaller", at, [f"PyInstaller archive cookie at offset {at:#x}: package starts at {start:#x}, "
                                     f"Python {pyver // 100}.{pyver % 100}" + (f", {lib}" if lib else "")])
    pos, end, scripts, count = start + toc, start + toc + toc_len, [], 0
    while pos + 18 <= end and count < MAX_TOC:
        elen = int.from_bytes(data[pos:pos + 4], "big")
        if elen < 18 or pos + elen > end:
            break
        epos, dlen, ulen = (int.from_bytes(data[pos + 4 + 4 * k:pos + 8 + 4 * k], "big") for k in range(3))
        cflag, tcode = data[pos + 16], chr(data[pos + 17])
        name = data[pos + 18:pos + elen].split(b"\0")[0].decode(errors="replace")
        count += 1
        if tcode == "s":
            scripts.append((name, start + epos, dlen, ulen, cflag))
        pos += elen
    out.facts.append(f"{count} entries in its table of contents; entry-point scripts: "
                     + (", ".join(n for n, *_ in scripts) or "none"))
    for name, off, dlen, ulen, cflag in scripts:
        if name.startswith("pyi") or off + dlen > len(data) or ulen > MAX_SCRIPT:
            continue  # PyInstaller's own bootstrap scripts
        raw = data[off:off + dlen]
        try:
            code = zlib.decompress(raw) if cflag else raw
        except zlib.error:
            out.facts.append(f'script "{name}" at offset {off:#x}: its zlib layer does not decompress')
            continue
        out.facts.append(f'script "{name}" at offset {off:#x}: {len(code)} bytes of Python code object (marshal), '
                         "not unmarshalled")
        out.strings += [f"{name}: {s}" for s in _runs(code)]
    return out


def node_sea(data: bytes) -> Bundle | None:
    at = data.find(SEA_FUSE)
    if at < 0:
        return None
    state = data[at + len(SEA_FUSE):at + len(SEA_FUSE) + 2]
    out = Bundle("Node SEA", at, [f"Node.js single-executable fuse at offset {at:#x}"
                                  + (" (set: a bundled script runs at start)" if state == b":1" else
                                     " (not set: plain Node.js)" if state == b":0" else "")])
    blob = data.find(b"NODE_SEA_BLOB")
    js = max((m for m in re.finditer(rb"[\x09\x0a\x0d\x20-\x7e]{200,}", data)
              if SCRIPT_MARKS[3][1].search(m.group())), key=lambda m: len(m.group()), default=None)
    if blob >= 0:
        out.facts.append(f"NODE_SEA_BLOB named at offset {blob:#x}")
    if js is not None and state == b":1":
        out.facts.append(f"JavaScript text of {len(js.group())} bytes at offset {js.start():#x}")
        out.strings += [ln.strip()[:160] for ln in js.group().decode().splitlines() if ln.strip()][:12]
    return out


def encoded_scripts(data: bytes, limit: int = 8) -> list[Bundle]:
    out = []
    for m in _B64.finditer(data):
        try:
            dec = base64.b64decode(m.group(), validate=True)
        except (binascii.Error, ValueError):
            continue
        text, how = dec, "base64"
        if len(dec) > 8 and dec[1:8:2] == b"\0\0\0\0":  # PowerShell -EncodedCommand: UTF-16LE
            text, how = dec.decode("utf-16-le", errors="replace").encode(), "base64 of UTF-16"
        if _printable(text[:2048]) < 0.9:
            continue
        lang = next((n for n, rx in SCRIPT_MARKS if rx.search(text)), None)
        if lang is None:
            continue
        b = Bundle(f"{lang} script", m.start(), [f"{how} text at offset {m.start():#x} ({len(m.group())} chars) "
                                                 f"decodes to {len(text)} bytes of {lang}"])
        b.strings = [ln.strip()[:160] for ln in text.decode(errors="replace").splitlines() if ln.strip()][:12]
        out.append(b)
        if len(out) >= limit:
            break
    return out


def scan(data: bytes) -> list[Bundle]:
    found = [x for x in (pyinstaller(data), node_sea(data)) if x]
    return found + encoded_scripts(data)
