"""Where an exception enters a function: the tables the unwinder reads.

A thrown exception arrives at a landing pad, an address inside a function that no jump names: the
unwinder looks it up in the function's table and continues there, with the registers of the call that
threw. Code that says "every path to this line takes this branch" (facts.py) must know those addresses,
or know that it does not.

ELF: `.eh_frame` gives each function its table in `.gcc_except_table`, whose call-site records name the
pads. Both are read here, in the encodings compilers emit (pointers absolute or relative to their own
address; numbers fixed-size or LEB128). A function whose table is not understood is listed as unread, and
a frame section that is not understood makes the whole file unread.

PE: a function whose unwind information names a handler, or chains to another's, is unread: a handler's
scope table can continue anywhere in it (`__except`, a catch's return address), in forms that differ by
handler. Mach-O: a file with a `__gcc_except_tab` is unread as a whole.
"""

from __future__ import annotations

import bisect
import io
import struct
from dataclasses import dataclass, field

_MASK = 0xFFFFFFFFFFFFFFFF
_OMIT = 0xFF
_FIXED = {0x00: "<Q", 0x02: "<H", 0x03: "<I", 0x04: "<Q", 0x0A: "<h", 0x0B: "<i", 0x0C: "<q"}
MAX_FRAMES = 1 << 20  # entries of one frame section


class _Unread(Exception):
    pass


@dataclass
class Landing:
    pads: list[int] = field(default_factory=list)  # sorted
    unread: list[tuple[int, int]] = field(default_factory=list)  # sorted [lo, hi): tables there were not read
    all_unread: bool = False

    def within(self, lo: int, hi: int) -> list[int] | None:
        """The pads in [lo, hi), or None when a table that covers part of it was not read."""
        if self.all_unread:
            return None
        k = bisect.bisect_right(self.unread, (lo, _MASK)) - 1
        for a, b in self.unread[max(k, 0):]:
            if a >= hi:
                break
            if b > lo:
                return None
        return self.pads[bisect.bisect_left(self.pads, lo):bisect.bisect_left(self.pads, hi)]


def _uleb(buf: bytes, p: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        b = buf[p]
        p += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return v, p
        if shift > 70:
            raise _Unread("number too long")


def _sleb(buf: bytes, p: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        b = buf[p]
        p += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return (v - (1 << shift) if b & 0x40 else v), p
        if shift > 70:
            raise _Unread("number too long")


def _enc(buf: bytes, p: int, enc: int, base: int) -> tuple[int, int]:
    """(value, next position) of a pointer at buf[p], encoded as enc; base is the address of buf[0]."""
    fmt, how = enc & 0x0F, enc & 0xF0
    if enc == _OMIT or how not in (0x00, 0x10):  # absolute, or relative to the field itself
        raise _Unread(f"pointer encoding {enc:#x}")
    if fmt == 0x01:
        v, q = _uleb(buf, p)
    elif fmt == 0x09:
        v, q = _sleb(buf, p)
    elif fmt in _FIXED:
        v, q = struct.unpack_from(_FIXED[fmt], buf, p)[0], p + struct.calcsize(_FIXED[fmt])
    else:
        raise _Unread(f"pointer encoding {enc:#x}")
    return (v + (base + p if how == 0x10 else 0)) & _MASK, q


def frames(buf: bytes, base: int) -> list[tuple[int, int, int]]:
    """(function start, length, address of its exception table or 0) for each FDE of an .eh_frame section
    that starts at address base. Raises when an entry is not understood."""
    out: list[tuple[int, int, int]] = []
    cies: dict[int, tuple[int, int, bool]] = {}  # offset -> (pointer encoding, table encoding, sized augmentation)
    pos = 0
    while pos + 4 <= len(buf):
        n = struct.unpack_from("<I", buf, pos)[0]
        if n == 0:  # a terminator; a linker may leave one between the parts it joined
            pos += 4
            continue
        body, end = pos + 4, pos + 4 + n
        if n == 0xFFFFFFFF or end > len(buf) or n < 4 or len(out) + len(cies) > MAX_FRAMES:
            raise _Unread("frame entry")
        ident = struct.unpack_from("<I", buf, body)[0]
        p = body + 4
        if ident == 0:  # a CIE: what its FDEs share
            version = buf[p]
            z = buf.index(0, p + 1)
            aug = buf[p + 1:z].decode("ascii", "replace")
            p = z + 1
            if version == 4:
                p += 2  # address size, segment size
            elif version not in (1, 3):
                raise _Unread("frame version")
            _, p = _uleb(buf, p)
            _, p = _sleb(buf, p)
            p = p + 1 if version == 1 else _uleb(buf, p)[1]  # the return address column
            ptr, table = 0x00, _OMIT
            if aug.startswith("z"):
                _, p = _uleb(buf, p)
                for ch in aug[1:]:
                    if ch == "R":
                        ptr, p = buf[p], p + 1
                    elif ch == "L":
                        table, p = buf[p], p + 1
                    elif ch == "P":
                        _, p = _enc(buf, p + 1, buf[p] & 0x7F, base)  # (may be indirect: its value is not used)
                    elif ch not in "SBG":
                        raise _Unread("frame augmentation")
            elif aug:
                raise _Unread("frame augmentation")
            cies[pos] = (ptr, table, aug.startswith("z"))
        else:
            if body - ident not in cies:
                raise _Unread("frame without its CIE")
            ptr, table, sized = cies[body - ident]
            start, p = _enc(buf, p, ptr, base)
            size, p = _enc(buf, p, ptr & 0x0F, base)
            lsda = 0
            if sized:
                _, p = _uleb(buf, p)
                if table != _OMIT and _enc(buf, p, table & 0x0F, base)[0]:  # a stored zero: no table
                    lsda = _enc(buf, p, table, base)[0]
            out.append((start, size, lsda))
        pos = end
    return out


def table_pads(buf: bytes, p: int, base: int, start: int) -> set[int]:
    """The landing pads of the exception table at buf[p] (buf[0] is at address base) of the function at
    start. Raises when the table is not understood."""
    lpstart = start
    enc, p = buf[p], p + 1
    if enc != _OMIT:
        lpstart, p = _enc(buf, p, enc, base)
    enc, p = buf[p], p + 1
    if enc != _OMIT:
        _, p = _uleb(buf, p)  # where the type table ends
    enc, p = buf[p], p + 1
    n, p = _uleb(buf, p)
    end = p + n
    if end > len(buf) or enc & 0xF0:
        raise _Unread("call-site table")
    out: set[int] = set()
    while p < end:
        _, p = _enc(buf, p, enc, 0)
        _, p = _enc(buf, p, enc, 0)
        pad, p = _enc(buf, p, enc, 0)
        _, p = _uleb(buf, p)
        if pad:
            out.add((lpstart + pad) & _MASK)
    if p != end:
        raise _Unread("call-site table")
    return out


def _elf(binary) -> Landing:
    from elftools.elf.elffile import ELFFile

    frame_secs = [s for s in binary.sections if s.name == ".eh_frame" and not s.nobits]
    if not frame_secs:
        # the loader finds the frames through a program header: with one and no section, they are there unread
        elf = ELFFile(io.BytesIO(binary.data))
        return Landing(all_unread=any(seg["p_type"] == "PT_GNU_EH_FRAME" for seg in elf.iter_segments()))
    land = Landing()
    pads: set[int] = set()
    bufs: dict[int, bytes] = {}
    for sec in frame_secs:
        for start, size, lsda in frames(binary.read(sec.addr, sec.size), sec.addr):
            if not lsda:
                continue
            try:
                tab = binary.section_for(lsda)
                if tab is None or tab.nobits:
                    raise _Unread("table outside the file")
                if tab.addr not in bufs:
                    bufs[tab.addr] = binary.read(tab.addr, tab.size)
                pads |= table_pads(bufs[tab.addr], lsda - tab.addr, tab.addr, start)
            except (_Unread, IndexError, struct.error):
                land.unread.append((start, start + max(size, 1)))
    land.pads = sorted(pads)
    land.unread.sort()
    return land


def _pe(binary) -> Landing:
    rows = getattr(binary, "pdata", None)
    if rows is None:
        return Landing(all_unread=True)  # an exception directory that was not read
    land = Landing()
    for lo, hi, info in rows:
        head = binary.read(info, 1) if not info & 1 else b""
        # version 1 or 2, and none of: exception handler, termination handler, chained to another entry
        if not head or head[0] & 7 not in (1, 2) or head[0] >> 3:
            land.unread.append((lo, hi))
    land.unread.sort()
    return land


def landing(binary) -> Landing:
    """What is known of where exceptions land in the binary, once per binary."""
    land = getattr(binary, "_landing", None)
    if land is None:
        try:
            if binary.bitness != 64:
                land = Landing(all_unread=True)  # (nothing asks: the 32-bit forms are not read)
            elif binary.format.startswith("ELF"):
                land = _elf(binary)
            elif binary.format.startswith("PE"):
                land = _pe(binary)
            else:
                land = Landing(all_unread=any(s.name.endswith("__gcc_except_tab") and s.size for s in binary.sections))
        except Exception:  # noqa: BLE001 - a table that is not understood: nothing may rest on it
            land = Landing(all_unread=True)
        binary._landing = land
    return land
