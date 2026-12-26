"""How a program was built, read from its headers and from what compilers leave in a file: protections, toolchain, the
libraries linked into it, and the marks that identify the build. No code is looked at and nothing is guessed: each
line says what in the file it rests on, and what the file does not settle is "not known", not "no".

The headers are read the way the system that starts the program reads them (of two stack headers Linux uses the last),
and every table is read up to a limit, so a file made to be slow or to contradict itself gains nothing by it.

The list of what is worth reading is from REA's readers for the same things (CREDITS.md); no code is.
"""

from __future__ import annotations

import io
import json
import re
import sqlite3
import struct
import zlib
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timezone

import pefile
from elftools.elf.elffile import ELFFile

from .evidence import EvidenceStore
from .names import one_line

TOOL, VERSION = "file.origin", "1"
MOST = 200  # libraries listed; the rest is counted
COUNTED = 5000
SAME = 12  # rows of one kind
INFLATED = 8 << 20  # of the crate list a Rust program carries
YES, NO, PART, UNKNOWN = "yes", "no", "partly", "not known"

Fact = tuple[str, str, str, str]  # (group, what, value, what it rests on)
PROTECTIONS, TOOLCHAIN, LIBRARIES, BUILD = GROUPS = ("Protections", "Toolchain", "Libraries inside", "This build")
RANDOM, STACK, RELRO, GUARD = ("loaded at a random address", "stack that cannot run code", "import table made read-only",
                               "stack overwrites are noticed")


def facts(b) -> list[Fact]:
    """Everything found, in the order it is shown."""
    out: list[Fact] = []
    headers = {"ELF": _elf, "PE": _pe, "Mac": _macho}.get(re.match("ELF|PE|Mac|", b.format)[0])
    try:
        for f in headers(b) if headers else ():
            out.append(f)
    except Exception as e:  # noqa: BLE001 - a header maid opened the file without; the readers raise anything on a broken one
        out.append((BUILD, "headers", UNKNOWN, f"some could not be read: {type(e).__name__}"))
    seen: Counter = Counter()
    kept = [f for f in dict.fromkeys(out) if (seen.update([f[:2]]) or seen[f[:2]] <= SAME)]
    for own in (_known(b.data), _rust(b), _go(b)):
        named = [f for f in own if f[0] == LIBRARIES]
        kept += named[:MOST] + [f for f in own if f[0] != LIBRARIES]
        if len(named) > MOST:
            kept.append((LIBRARIES, "and", f"{'at least ' * (len(named) >= COUNTED)}{len(named) - MOST} more", "not listed here"))
    return sorted(kept, key=lambda f: GROUPS.index(f[0]))


# ------------------------------------------------------------------ by format
def _elf(b) -> Iterator[Fact]:
    data = b.data
    elf = ELFFile(io.BytesIO(data))
    wide = elf.elfclass == 64  # an x32 program is 64-bit code in a 32-bit file
    kind = elf["e_type"]
    if kind not in ("ET_EXEC", "ET_DYN"):
        yield from _comment(elf, data)
        return
    heads = [s.header for s in elf.iter_segments()]
    last = {h["p_type"]: h for h in heads}  # Linux and its loader go through them in order and keep the last of a kind
    interp = next((h for h in heads if h["p_type"] == "PT_INTERP"), None)  # and stop at the first of these
    dyn = _dynamic(data, last["PT_DYNAMIC"], wide) if "PT_DYNAMIC" in last else {}
    flags1 = dyn.get(0x6FFFFFFB, 0)

    def held(vaddr: int, size: int) -> memoryview:
        """What the file holds for an address in memory."""
        for h in heads:
            if h["p_type"] == "PT_LOAD" and h["p_vaddr"] <= vaddr < h["p_vaddr"] + h["p_filesz"]:
                at = h["p_offset"] + vaddr - h["p_vaddr"]
                return memoryview(data)[at:at + size]
        return memoryview(b"")

    if kind == "ET_EXEC":
        yield PROTECTIONS, RANDOM, NO, "file type ET_EXEC"
    else:
        yield PROTECTIONS, RANDOM, YES, "a shared object" if not interp and not flags1 & 0x08000000 else (
            "file type ET_DYN with " + ("an interpreter" if interp else "the PIE flag"))
    stack = last.get("PT_GNU_STACK")
    if stack is None:
        yield PROTECTIONS, STACK, UNKNOWN, "no PT_GNU_STACK header: the system decides"
    else:
        yield PROTECTIONS, STACK, NO if stack["p_flags"] & 1 else YES, "PT_GNU_STACK"
    if "PT_DYNAMIC" in last:
        # The loader protects from the page the range starts in up to, and without, the page it ends in. That can be nothing.
        r = last.get("PT_GNU_RELRO")
        lo, hi = (r["p_vaddr"] & ~4095, (r["p_vaddr"] + r["p_memsz"]) & ~4095) if r else (0, 0)
        covered = {lo <= slot < hi for slot in _slots(dyn, held, elf["e_machine"] == "EM_X86_64", wide)}
        if covered == {True}:
            yield PROTECTIONS, RELRO, YES, "PT_GNU_RELRO covers every import slot"
        elif covered == {True, False}:
            yield PROTECTIONS, RELRO, PART, "PT_GNU_RELRO covers some of the import slots; the others stay writable"
        elif covered:
            yield PROTECTIONS, RELRO, NO, "no PT_GNU_RELRO header" if not r else (
                "PT_GNU_RELRO covers no import slot" if lo < hi else "PT_GNU_RELRO does not reach the end of a page, so nothing is protected")
        elif b.imports:
            yield PROTECTIONS, RELRO, UNKNOWN, "the relocation tables list no import slot"
    yield from _imports(b, "PT_DYNAMIC" in last and bool(b.imports))
    notes = [h for h in heads if h["p_type"] == "PT_NOTE"][:8]
    marks = (_property(h, data, wide) for h in ([last["PT_GNU_PROPERTY"]] if "PT_GNU_PROPERTY" in last else notes))
    if (cet := next((m for m in marks if m is not None), None)) is not None:
        yield (PROTECTIONS, "ready for checked jump and return targets (CET)", {0: NO, 3: YES}.get(cet & 3, PART), "GNU property: " + (
            " and ".join(n for bit, n in ((1, "indirect branches"), (2, "shadow stack")) if cet & bit) or "neither") +
            ("; the system decides whether they are checked" if cet & 3 else ""))
    for tag, name in ((29, "RUNPATH"), (15, "RPATH")):
        if tag in dyn:
            path = bytes(held(dyn.get(5, 0) + dyn[tag], 4096)).split(b"\0")[0].decode("utf-8", "backslashreplace")
            yield PROTECTIONS, "looks for libraries in", one_line(path, 200), f"{name}, before the system's own folders"
            break  # with a RUNPATH the loader does not look at RPATH
    if interp:
        yield (BUILD, "started by", one_line(data[interp["p_offset"]:interp["p_offset"] + min(interp["p_filesz"], 4096)].split(b"\0")[0]
                                             .decode("utf-8", "backslashreplace"), 200), "PT_INTERP")
    elif kind == "ET_EXEC" or flags1 & 0x08000000:
        yield BUILD, "started by", "itself (no libraries are loaded)", "no PT_INTERP header"
    for h in notes:
        for t, desc in _notes(data[h["p_offset"]:h["p_offset"] + min(h["p_filesz"], 4096)], 8 if h["p_align"] == 8 else 4):
            if t == 3 and desc:
                yield BUILD, "build ID", desc[:40].hex(), "GNU note"
            elif t == 1 and len(desc) >= 16:
                system, *version = struct.unpack_from("<IIII", desc)
                yield BUILD, "made for at least", " ".join((
                    {0: "Linux", 1: "GNU", 2: "Solaris", 3: "FreeBSD"}.get(system, f"system {system}"), ".".join(map(str, version)))), "GNU note"
    yield from _comment(elf, data)


def _dynamic(data: bytes, head, wide: bool) -> dict[int, int]:
    """The dynamic table; of two entries of a kind the loader uses the last."""
    size, out = 16 if wide else 8, {}
    raw = data[head["p_offset"]:head["p_offset"] + min(head["p_filesz"], 4096 * size)]
    for tag, value in struct.iter_unpack("<QQ" if wide else "<II", raw[:len(raw) - len(raw) % size]):
        if not tag:
            break
        out[tag] = value
    return out


def _slots(dyn: dict[int, int], held, rela: bool, wide: bool) -> Iterator[int]:
    """Where the loader writes the addresses of imports: what the GLOB_DAT and JUMP_SLOT relocations point at."""
    row = struct.Struct(("<QQ8x" if wide else "<II4x") if rela else "<II")
    for table, size in ((7, 8) if rela else (17, 18), (23, 2)):
        raw = held(dyn[table], dyn.get(size, 0)) if table in dyn else b""
        for slot, info in row.iter_unpack(raw[:len(raw) - len(raw) % row.size]):
            if info & (0xFFFFFFFF if wide else 0xFF) in (6, 7):
                yield slot


def _notes(raw: bytes, align: int) -> Iterator[tuple[int, bytes]]:
    """(type, content) of the notes signed "GNU"."""
    k = 0
    while k + 12 <= len(raw):
        namesz, descsz, kind = struct.unpack_from("<III", raw, k)
        at = k + 12 + (namesz + 3 & ~3)
        at += -at % align
        if raw[k + 12:k + 12 + namesz] == b"GNU\0" and at + descsz <= len(raw):
            yield kind, raw[at:at + descsz]
        k = at + descsz + (-descsz % align)


def _property(head, data: bytes, wide: bool) -> int | None:
    """The x86 feature bits (1 indirect branch tracking, 2 shadow stack) every linked object agreed on."""
    raw, pad = data[head["p_offset"]:head["p_offset"] + min(head["p_filesz"], 4096)], 8 if wide else 4
    for kind, desc in _notes(raw, pad):
        k = 0
        while kind == 5 and k + 8 <= len(desc):
            t, n = struct.unpack_from("<II", desc, k)
            if t == 0xC0000002 and n >= 4 and k + 12 <= len(desc):
                return struct.unpack_from("<I", desc, k + 8)[0]
            k += 8 + n + (-n % pad)
        if kind == 5:
            return 0
    return None


def _comment(elf, data: bytes) -> Iterator[Fact]:
    """What each compiler and linker signed. No tool compresses this, and what a compressed one unpacks to could be of any size."""
    sec = elf.get_section_by_name(".comment")
    if sec is not None and sec["sh_size"] <= 1 << 16 and sec["sh_type"] != "SHT_NOBITS" and not sec["sh_flags"] & 0x800:
        for s in dict.fromkeys(s for s in data[sec["sh_offset"]:sec["sh_offset"] + sec["sh_size"]].split(b"\0") if s):
            yield TOOLCHAIN, "compiler or linker", one_line(s.decode("utf-8", "backslashreplace"), 160), ".comment"


# What a compiler calls in place of memcpy, printf and the like when it checks sizes: "__" + one of these + "_chk"
_SIZED = frozenset("""asprintf confstr dprintf explicit_bzero fdelt fgets fgets_unlocked fgetws fgetws_unlocked fprintf fread fread_unlocked
    fwprintf getcwd getdomainname getgroups gethostname getlogin_r gets getwd longjmp mbsnrtowcs mbsrtowcs mbstowcs memccpy memcpy memmove
    mempcpy memset obstack_printf obstack_vprintf poll ppoll pread pread64 printf ptsname_r read readlink readlinkat realpath recv recvfrom
    snprintf sprintf stpcpy stpncpy strcat strcpy strlcat strlcpy strncat strncpy swprintf syslog ttyname_r vasprintf vdprintf vfprintf
    vfwprintf vprintf vsnprintf vsprintf vswprintf vsyslog vwprintf wcpcpy wcpncpy wcrtomb wcscat wcscpy wcslcat wcslcpy wcsncat wcsncpy
    wcsnrtombs wcsrtombs wcstombs wctomb wmemcpy wmemmove wmempcpy wmemset wprintf""".split())


def _imports(b, listed: bool) -> Iterator[Fact]:
    """Two checks a compiler adds call a function, which a program that loads its C library imports."""
    known = {n.split("@")[0] for n in b.imports} | {n.split("@")[0] for n, _ in b.symbols.values()}
    if b.format.startswith("Mach-O"):
        known |= {n[1:] for n in known if n.startswith("___")}
    if known & {"__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard"}:
        yield PROTECTIONS, GUARD, YES, "some of the code calls __stack_chk_fail"
    else:
        yield PROTECTIONS, GUARD, NO if listed else UNKNOWN, "no import of __stack_chk_fail" + (
            "" if listed else ", and the file has no list of imports to go by")
    checked = sorted(n for n in known if n.startswith("__") and n.endswith("_chk") and n[2:-4] in _SIZED)
    if checked:
        yield PROTECTIONS, "library calls that check sizes", YES, ", ".join(checked[:4]) + (
            f" and {len(checked) - 4} more" if len(checked) > 4 else "")


def _pe(b) -> Iterator[Fact]:
    data = b.data
    pe = pefile.PE(data=data, fast_load=True)
    opt = pe.OPTIONAL_HEADER
    bits, tables = opt.DllCharacteristics, [(d.VirtualAddress, d.Size) for d in opt.DATA_DIRECTORY] + [(0, 0)] * 16
    if not bits & 0x40:
        yield PROTECTIONS, RANDOM, NO, "DllCharacteristics"
    elif pe.FILE_HEADER.Characteristics & 1:
        yield PROTECTIONS, RANDOM, NO, "asked for in DllCharacteristics, but the relocations it needs are stripped"
    elif not tables[5][1]:
        yield PROTECTIONS, RANDOM, UNKNOWN, "asked for in DllCharacteristics, and there is no relocation table"
    else:
        yield PROTECTIONS, RANDOM, YES, "DllCharacteristics"
        if b.bitness == 64:
            large = pe.FILE_HEADER.Characteristics & 0x20
            yield PROTECTIONS, "random address drawn from all 64 bits", YES if bits & 0x20 and large else NO, (
                "asked for in DllCharacteristics, but the file is not marked for addresses above 2 GB" if bits & 0x20 and not large else "DllCharacteristics")
    if b.bitness == 64 and not bits & 0x100:
        yield PROTECTIONS, "data that cannot run as code", UNKNOWN, "not asked for in DllCharacteristics; for a 64-bit program the system decides"
    else:
        yield PROTECTIONS, "data that cannot run as code", YES if bits & 0x100 else NO, "DllCharacteristics"
    checks = "checked call targets (CFG)"
    if not bits & 0x4000:
        yield PROTECTIONS, checks, NO, "DllCharacteristics"
    elif not (guard := _guard(pe, data, b.bitness == 64)) & 0x100:
        yield PROTECTIONS, checks, NO, "asked for in DllCharacteristics, but the load configuration does not say that the code has the checks"
    elif not guard & 0x400:
        yield PROTECTIONS, checks, NO, "asked for in DllCharacteristics, but the load configuration has no list of call targets"
    elif not bits & 0x40:
        yield PROTECTIONS, checks, UNKNOWN, "the code has them, but Windows may heed them only in a file it can load at a random address"
    else:
        yield PROTECTIONS, checks, YES, "DllCharacteristics and the load configuration"
    if bits & 0x80:
        yield PROTECTIONS, "loads only with a valid signature", YES, "DllCharacteristics"
    yield TOOLCHAIN, "linker version", f"{opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}", "optional header"
    if rich := pe.parse_rich_header():
        yield TOOLCHAIN, "Microsoft tools recorded", str(len(rich["values"]) // 2), "Rich header; anyone can set it"
    yield from _debug(data, pe, *tables[6])
    if t := pe.FILE_HEADER.TimeDateStamp:
        yield (BUILD, "time stamp", datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), "file header; anyone can set it")
    at, size = tables[4]
    if not size:
        yield BUILD, "signature", "none", "certificate table"
    elif size >= 8 and at + 8 <= len(data) and 8 < int.from_bytes(data[at:at + 4], "little") <= len(data) - at:
        yield BUILD, "signature", "there is one, not checked", "certificate table"
    else:
        yield BUILD, "signature", UNKNOWN, "the certificate table points at nothing that could be one"


def _guard(pe, data: bytes, wide: bool) -> int:
    """GuardFlags of the load configuration: 0x100 the code checks its calls, 0x400 there is a list of what may be called."""
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[10:11]
    if not d or not d[0].Size:
        return 0
    at, field = pe.get_offset_from_rva(d[0].VirtualAddress), 144 if wide else 88
    row = data[at:at + field + 4]
    # The structure grew with time, and its first field says how much of it this file has.
    return struct.unpack_from("<I", row, field)[0] if len(row) == field + 4 and struct.unpack_from("<I", row)[0] >= field + 4 else 0


def _debug(data: bytes, pe, rva: int, size: int) -> Iterator[Fact]:
    if not size:
        return
    start = pe.get_offset_from_rva(rva)
    for k in range(start, start + min(size, 28 * 16) - 27, 28):
        row = data[k:k + 28]
        if len(row) < 28:
            return
        kind, _, _, at = struct.unpack_from("<IIII", row, 12)
        head = {b"RSDS": 24, b"NB10": 16}.get(data[at:at + 4]) if kind == 2 else None
        if head:
            name = data[at + head:at + head + 1024].split(b"\0")[0]
            yield BUILD, "debug file", one_line(name.decode("utf-8", "backslashreplace"), 260), "CodeView record"
        elif kind == 16:
            yield BUILD, "made reproducibly", YES, "debug directory; the time stamp below is not a time"


_PLATFORM = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 6: "Mac Catalyst", 7: "iOS simulator"}
_MACTOOL = {1: "clang", 2: "swift", 3: "ld", 4: "lld"}


def _macho(b) -> Iterator[Fact]:
    base = (getattr(b, "fat_slice", None) or (0, 0))[0]
    data = b.data
    _, _, _, kind, ncmds, _, flags = struct.unpack_from("<IiiIIII", data, base)
    version = lambda v: f"{v >> 16}.{v >> 8 & 0xFF}" + (f".{v & 0xFF}" if v & 0xFF else "")  # noqa: E731
    if kind == 2:
        yield PROTECTIONS, RANDOM, YES if flags & 0x200000 else NO, "MH_PIE"
        if flags & 0x20000:
            yield PROTECTIONS, STACK, NO, "MH_ALLOW_STACK_EXECUTION"
    yield from _imports(b, bool(b.imports))
    off, signed = base + (32 if b.bitness == 64 else 28), ("none", "no LC_CODE_SIGNATURE")
    for _ in range(min(ncmds, 4096)):
        cmd, size = struct.unpack_from("<II", data, off)
        if size < 8:
            break
        if cmd == 0x1B:
            u = data[off + 8:off + 24].hex()
            yield BUILD, "build ID", "-".join((u[:8], u[8:12], u[12:16], u[16:20], u[20:])).upper(), "LC_UUID"
        elif cmd == 0x32:
            plat, least, sdk, n = struct.unpack_from("<IIII", data, off + 8)
            yield BUILD, "made for at least", f"{_PLATFORM.get(plat, f'platform {plat}')} {version(least)}", "LC_BUILD_VERSION"
            yield TOOLCHAIN, "SDK", version(sdk), "LC_BUILD_VERSION"
            for k in range(min(n, 8)):
                tool, v = struct.unpack_from("<II", data, off + 24 + 8 * k)
                yield TOOLCHAIN, "compiler or linker", f"{_MACTOOL.get(tool, f'tool {tool}')} {version(v)}", "LC_BUILD_VERSION"
        elif cmd == 0x24:
            least, sdk = struct.unpack_from("<II", data, off + 8)
            yield BUILD, "made for at least", f"macOS {version(least)}", "LC_VERSION_MIN_MACOSX"
        elif cmd == 0x1D:
            at = base + struct.unpack_from("<I", data, off + 8)[0]
            signed = ("there is one, not checked", "LC_CODE_SIGNATURE") if data[at:at + 4] == b"\xfa\xde\x0c\xc0" else (
                UNKNOWN, "LC_CODE_SIGNATURE points at nothing that could be one")
        off += size
    yield BUILD, "signature", *signed


# ------------------------------------------------------------------ what a language leaves in the file
_CRATE = re.compile(rb"registry[/\\](?:src[/\\])?[\w.\-]{1,80}[/\\]([A-Za-z][\w\-]{0,63}?)-"
                    rb"(\d{1,9}\.\d{1,9}\.\d{1,9}(?:[-+][\w.\-+]{1,40})?)[/\\]")
_RUSTC = re.compile(rb"/rustc/([0-9a-f]{40})/")


def _rust(b) -> list[Fact]:
    out: list[Fact] = []
    if m := _RUSTC.search(b.data):
        out.append((TOOLCHAIN, "Rust compiler for some of it, by commit", m[1].decode(), f"a source path at file offset {m.start():#x}"))
    crates = dict.fromkeys(_audited(b), ".dep-v0, the list cargo auditable adds")
    for m in _CRATE.finditer(b.data):
        if len(crates) >= COUNTED:
            break
        crates.setdefault((m[1].decode(), m[2].decode()), f"a source path at file offset {m.start():#x}")
    return out + [(LIBRARIES, "Rust crate", one_line(f"{n} {v}", 120), why) for (n, v), why in sorted(crates.items())]


def _audited(b) -> list[tuple[str, str]]:
    """The crates in the compressed JSON cargo auditable puts in a section of its own."""
    raw = next((b.data[s.offset:s.offset + s.size] for s in b.sections if s.name.endswith(".dep-v0") and not s.nobits), b"")
    if not raw and b.format.startswith("ELF"):  # the section need not be loaded, and maid lists the ones that are
        sec = ELFFile(io.BytesIO(b.data)).get_section_by_name(".dep-v0")
        raw = b.data[sec["sh_offset"]:sec["sh_offset"] + sec["sh_size"]] if sec is not None else b""
    try:
        rows = json.loads(zlib.decompressobj().decompress(raw, INFLATED))["packages"]
        return [(p["name"], p["version"]) for p in rows if isinstance(p.get("name"), str) and isinstance(p.get("version"), str)
                and p.get("kind", "runtime") == "runtime" and not p.get("root")][:COUNTED]
    except (zlib.error, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return []


_GO = b"\xff Go buildinf:"


def _go(b) -> list[Fact]:
    """The version and module list Go writes into every program, read where Go's own tools read them. A Go program that
    lies in the data of another one says nothing about that one."""
    own = [s for s in b.sections if s.name.endswith(("go.buildinfo", "__go_buildinfo"))] or (
        [s for s in b.sections if "W" in s.flags and not s.nobits][:4] if getattr(b, "go_functions", 0) else [])
    for s in own:
        raw = b.data[s.offset:s.offset + min(s.size, 1 << 16)]
        at = raw.find(_GO)
        while at >= 0 and at % 16:
            at = raw.find(_GO, at + 1)
        if at >= 0:
            break
    else:
        return []
    version, modules = _go_texts(b, s.offset + at, b.data[s.offset + at:s.offset + at + 32])
    out: list[Fact] = []
    if re.fullmatch(rb"(?:go|devel )[\x20-\x7e]{1,80}", version):
        out.append((TOOLCHAIN, "Go", one_line(version.decode()), "Go build info"))
    for row in modules.decode("utf-8", "backslashreplace").split("\n")[:4 * COUNTED]:
        key, *rest = row.split("\t")
        if key == "dep" and len(rest) >= 2:
            out.append((LIBRARIES, "Go module", one_line(" ".join(rest[:2]), 200), "Go build info"))
        elif key == "=>" and out and out[-1][0] == LIBRARIES:
            out[-1] = (*out[-1][:2], one_line(f"{out[-1][2]}, replaced by {' '.join(rest[:2])}", 300), "Go build info")
        elif key == "build" and rest and "=" in rest[0]:
            k, v = rest[0].split("=", 1)
            what = {"vcs.revision": "source commit", "vcs.time": "commit time", "vcs.modified": "built from changed files",
                    "CGO_ENABLED": "C code allowed"}.get(k)
            if what:
                v = {"true": YES, "false": NO, "1": YES, "0": NO}.get(v, v) if k in ("vcs.modified", "CGO_ENABLED") else v
                out.append((BUILD, what, one_line(v, 100), "Go build info"))
    return out


def _go_texts(b, at: int, head: bytes) -> tuple[bytes, bytes]:
    """(version, module list): inline since Go 1.18, before that behind two pointers to Go strings."""
    if len(head) < 32:
        return b"", b""
    texts, size, flags = [], head[14], head[15]
    if flags & 2:
        k = at + 32
        for _ in range(2):
            n = shift = 0
            for c in b.data[k:k + 5]:
                n, k, shift = n | (c & 0x7F) << shift, k + 1, shift + 7
                if c < 0x80:
                    break
            texts.append(b.data[k:k + min(n, 1 << 20)])
            k += n
    elif size in (4, 8) and not flags & 1:
        for k in (16, 16 + size):
            text = b.read(int.from_bytes(head[k:k + size], "little"), 2 * size)
            texts.append(b.read(int.from_bytes(text[:size], "little"), min(int.from_bytes(text[size:], "little"), 1 << 20)))
    else:
        return b"", b""
    mods = texts[1]
    return texts[0], mods[16:-16] if len(mods) > 32 and mods[-17:-16] == b"\n" else b""


# A library's own statement of its name and version. Only texts that come with the library's code: a program built against
# OpenSSL's header holds "OpenSSL 3.0.13 30 Jan 2024" without one byte of the library.
_SAYS = (
    ("zlib", re.compile(rb"(?:in|de)flate (\d{1,4}\.\d{1,4}(?:\.\d{1,4}){0,3}) Copyright 1995-\d{4} "), b"flate "),
    ("OpenSSL", re.compile(rb"OpenSSL (\d{1,4}\.\d{1,4}\.\d{1,4}[a-z]?) {1,2}\d{1,2} [A-Z][a-z]{2} \d{4}\0"), b'OPENSSLDIR: "'),
    ("libpng", re.compile(rb"libpng version (\d{1,4}\.\d{1,4}\.\d{1,4})\nCopyright \(c\)"), b"libpng"),
    ("Lua", re.compile(rb"\$LuaVersion: Lua (\d{1,4}\.\d{1,4}\.\d{1,4})"), b"$LuaVersion"),
    ("bzip2", re.compile(rb"(\d{1,4}\.\d{1,4}\.\d{1,4}), \d{1,2}-[A-Z][a-z]{2}-\d{4}\0"), b"bzip2/libbzip2: internal error number"),
)


def _known(data: bytes) -> list[Fact]:
    out = []
    for name, pat, code in _SAYS:
        if code in data and (m := pat.search(data)):
            out.append((LIBRARIES, name, m[1].decode(), f"its own text at file offset {m.start():#x}"))
    return out


# ------------------------------------------------------------------ in a run
def lines(found: list[Fact]) -> list[str]:
    return [f"{what}: {value} ({why})" for _, what, value, why in found]


def store(con: sqlite3.Connection, b) -> str:
    found = facts(b)
    return EvidenceStore(con, b.sha256).put(TOOL, VERSION, {}, "\n".join(lines(found)) or "nothing found",
                                            {"facts": [list(f) for f in found]})


def load(con: sqlite3.Connection, sha: str) -> dict | None:
    """{"ev", "groups": [(title, lines)]} of the latest record; None without one."""
    recs = EvidenceStore(con, sha).by_tool(TOOL)
    if not recs or not recs[-1]["result"]["facts"]:
        return None
    found = [tuple(f) for f in recs[-1]["result"]["facts"]]
    return {"ev": recs[-1]["ev_id"], "groups": [(g, lines(own)) for g in GROUPS if (own := [f for f in found if f[0] == g])]}
