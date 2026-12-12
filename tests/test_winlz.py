"""LZNT1 and plain Xpress (winlz.py) against small reference encoders written from [MS-XCA]."""

import pytest

from maid import payload, winlz


def _matches(data, pos, lo, maxlen, maxoff):
    best = (0, 0)
    for off in range(1, min(pos - lo, maxoff) + 1):
        n = 0
        while n < maxlen and pos + n < len(data) and data[pos + n - off] == data[pos + n]:
            n += 1
        if n > best[0]:
            best = (n, off)
    return best


def lznt1_compress(data: bytes) -> bytes:
    out = bytearray()
    for c in range(0, len(data), 4096):
        chunk = data[c:c + 4096]
        body, pos = bytearray(), 0
        while pos < len(chunk):
            flags, group, fpos = 0, bytearray(), len(body)
            for bit in range(8):
                if pos >= len(chunk):
                    break
                lmask, shift, p = 0xFFF, 12, pos - 1
                while p >= 0x10:
                    lmask, shift, p = lmask >> 1, shift - 1, p >> 1
                n, off = _matches(chunk, pos, 0, lmask + 3, (1 << (16 - shift))) if pos else (0, 0)
                if n >= 3:
                    tok = ((off - 1) << shift) | (n - 3)
                    group += bytes([tok & 0xFF, tok >> 8])
                    flags |= 1 << bit
                    pos += n
                else:
                    group.append(chunk[pos])
                    pos += 1
            body += bytes([flags]) + group
        out += (0xB000 | (len(body) - 1)).to_bytes(2, "little") + body
    return bytes(out) + b"\0\0"


def xpress_compress(data: bytes) -> bytes:
    out, items, pos = bytearray(), [], 0
    while pos < len(data):
        n, off = _matches(data, pos, 0, 300, 8192)
        if n >= 3:
            items.append((n, off))
            pos += n
        else:
            items.append(data[pos])
            pos += 1
    half = None
    for g in range(0, len(items), 32):
        grp = items[g:g + 32]
        flags = 0
        for k, it in enumerate(grp):
            if isinstance(it, tuple):
                flags |= 1 << (31 - k)
        if len(grp) < 32:
            flags |= (1 << (32 - len(grp))) - 1  # trailing match flags end the stream at the input's end
        out += flags.to_bytes(4, "little")
        for it in grp:
            if not isinstance(it, tuple):
                out.append(it)
                continue
            n, off = it
            L = n - 3
            out += (((off - 1) << 3) | min(L, 7)).to_bytes(2, "little")
            if L >= 7:
                L -= 7
                nib = min(L, 15)
                if half is None:
                    half = len(out)
                    out.append(nib)
                else:
                    out[half] |= nib << 4
                    half = None
                if L >= 15:
                    L -= 15
                    if L < 255:
                        out.append(L)
                    else:
                        out.append(255)
                        out += (L + 22).to_bytes(2, "little")
    return bytes(out)


SAMPLES = [b"", b"a", b"abcabcabcabcabcabc" * 40, bytes(range(256)) * 20,
           b"MZ" + b"\0" * 0x3A + b"\x80\0\0\0" + b"This program cannot be run in DOS mode." * 3 + b"\0" * 500]


@pytest.mark.parametrize("data", SAMPLES)
def test_lznt1_round_trip(data):
    assert winlz.lznt1(lznt1_compress(data)) == data


@pytest.mark.parametrize("data", SAMPLES)
def test_xpress_round_trip(data):
    assert winlz.xpress(xpress_compress(data)) == data


def test_corrupt_input_raises_and_caps_hold():
    with pytest.raises(winlz.Corrupt):
        winlz.lznt1(b"\x05\x00abcdef")  # no LZNT1 signature bits
    with pytest.raises(winlz.Corrupt):
        winlz.xpress(b"\x00\x00\x00\x80\xff\xff")  # a match before any output
    bomb = lznt1_compress(b"A" * 40000)
    assert len(winlz.lznt1(bomb, limit=1000)) <= 1000


def _pe(size=4096):
    head = bytearray(size)
    head[0:2] = b"MZ"
    head[0x3C:0x40] = (0x80).to_bytes(4, "little")
    head[0x80:0x84] = b"PE\0\0"
    head[0x200:] = b"\x90\xc3" * ((size - 0x200) // 2)
    return bytes(head)


def test_payload_scan_finds_a_compressed_pe():
    pe = _pe()
    for method, enc in (("lznt1", lznt1_compress), ("xpress", xpress_compress)):
        got = payload.try_decode(enc(pe))
        assert got and got[0] == method and got[2] == pe, method
        assert payload.redo(method, b"", enc(pe)) == pe


def test_random_bytes_are_not_taken_for_a_payload():
    import random
    rng = random.Random(7)
    for _ in range(200):
        blob = bytes(rng.randrange(256) for _ in range(2048))
        got = payload.try_decode(blob)
        assert got is None or got[0] not in ("lznt1", "xpress")
