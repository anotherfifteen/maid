"""Windows' own compression formats, decompressed in Python: LZNT1 and plain LZ77 Xpress.

Loaders that call RtlDecompressBuffer (COMPRESSION_FORMAT_LZNT1 = 2, COMPRESSION_FORMAT_XPRESS = 3)
or the Compression API keep their payload in one of these formats (smelly_vx's VX-API wraps all of
them). payload.py tries them on each source next to XOR, base64 and zlib; a result only counts when
it is a file. Pure Python on bytes from the sample: bounded output, no recursion, no native code.
Xpress Huffman (format 4) is not implemented.

Formats: [MS-XCA] sections 2.3-2.5 (LZNT1) and 2.4 (plain LZ77).
"""

from __future__ import annotations

MAX_OUT = 16 << 20


class Corrupt(ValueError):
    pass


def lznt1(data: bytes, limit: int = MAX_OUT) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i + 2 <= n and len(out) < limit:
        h = data[i] | data[i + 1] << 8
        i += 2
        if h == 0:
            break
        size = (h & 0xFFF) + 1
        if (h & 0x7000) != 0x3000:
            raise Corrupt("chunk signature")
        end = i + size
        if end > n:
            raise Corrupt("chunk past the end")
        if not h & 0x8000:  # stored
            out += data[i:end]
            i = end
            continue
        start = len(out)
        while i < end:
            flags = data[i]
            i += 1
            for bit in range(8):
                if i >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[i])
                    i += 1
                    continue
                if i + 2 > end:
                    raise Corrupt("token past the chunk")
                tok = data[i] | data[i + 1] << 8
                i += 2
                pos = len(out) - start
                lmask, shift = 0xFFF, 12
                p = pos - 1
                while p >= 0x10:
                    lmask >>= 1
                    shift -= 1
                    p >>= 1
                off = (tok >> shift) + 1
                length = (tok & lmask) + 3
                if off > pos:
                    raise Corrupt("back-reference before the chunk")
                for _ in range(length):
                    out.append(out[-off])
                if len(out) >= limit:
                    return bytes(out[:limit])  # the cap cuts the output; the caller decides what that means
    return bytes(out[:limit])


def xpress(data: bytes, limit: int = MAX_OUT) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    flags = count = 0
    half = 0
    while True:
        if count == 0:
            if i + 4 > n:
                break
            flags = int.from_bytes(data[i:i + 4], "little")
            i += 4
            count = 32
        count -= 1
        if not flags >> count & 1:
            if i >= n:
                break
            out.append(data[i])
            i += 1
        else:
            if i == n:
                break
            if i + 2 > n:
                raise Corrupt("match past the end")
            mb = data[i] | data[i + 1] << 8
            i += 2
            length, off = mb & 7, (mb >> 3) + 1
            if length == 7:
                if half == 0:
                    if i >= n:
                        raise Corrupt("length nibble")
                    length, half = data[i] & 15, i
                    i += 1
                else:
                    length, half = data[half] >> 4, 0
                if length == 15:
                    if i >= n:
                        raise Corrupt("length byte")
                    length = data[i]
                    i += 1
                    if length == 255:
                        if i + 2 > n:
                            raise Corrupt("length word")
                        length = data[i] | data[i + 1] << 8
                        i += 2
                        if length == 0:
                            if i + 4 > n:
                                raise Corrupt("length dword")
                            length = int.from_bytes(data[i:i + 4], "little")
                            i += 4
                        if length < 22:
                            raise Corrupt("short long length")
                        length -= 22
                    length += 15
                length += 7
            length += 3
            if off > len(out):
                raise Corrupt("back-reference before the start")
            for _ in range(min(length, limit - len(out))):
                out.append(out[-off])
        if len(out) >= limit:
            break
    return bytes(out[:limit])


def looks_lznt1(blob: bytes) -> bool:
    """The first chunk header has LZNT1's signature bits and fits the blob."""
    if len(blob) < 3:
        return False
    h = blob[0] | blob[1] << 8
    return (h & 0x7000) == 0x3000 and (h & 0xFFF) + 3 <= len(blob)
