"""Signature tables: masked tables are found with their key; shared tables do not name one algorithm."""

import os

from maid import sigs


def test_masked_table_found_with_its_key():
    table = sigs.RULES[0].pattern  # AES forward S-box prefix
    for key in (b"\x5a", b"\x13\x37", b"\xde\xad\xbe\xef"):
        masked = bytes(b ^ key[i % len(key)] for i, b in enumerate(table))
        buf = os.urandom(300) + masked + os.urandom(300)
        hits = sigs.scan_masked([(".data", 0x1000, buf, False)])
        assert [(r.name, a) for r, a, _ in hits] == [("AES_SBOX_XOR", 0x1000 + 300)], key
        assert key.hex() in hits[0][0].description


def test_plain_table_is_not_reported_as_masked():
    buf = b"\0" * 64 + sigs.RULES[0].pattern + b"\0" * 64
    assert sigs.scan_masked([(".rodata", 0, buf, False)]) == []
    assert [r.name for r, _, _ in sigs.scan([(".rodata", 0, buf, False)])] == ["AES_SBOX"]


def test_shared_table_alone_does_not_name_the_algorithm():
    assert sigs.ambiguous("implements AES-128 encryption", {"AES_SBOX"}) == "AES"
    assert sigs.ambiguous("implements AES-128 encryption", {"AES_SBOX", "AES_RCON"}) is None
    assert sigs.ambiguous("an S-box-based block cipher", {"AES_SBOX"}) is None
    assert sigs.ambiguous("a TEA block cipher", {"TEA_DELTA"}) == "TEA"
    assert sigs.ambiguous("a TEA block cipher", {"TEA_DELTA", "TEA_ROUND"}) is None


def _rule(name):
    return next(r.pattern for r in sigs.RULES if r.name == name)


def _gf(a, b):  # GF(2^8) modulo x^8 + x^7 + x^6 + x + 1, as GOST R 34.12-2015 defines it
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = a << 1 ^ (0x1C3 if a & 0x80 else 0)
        b >>= 1
    return r


def test_merged_kuznyechik_tables_follow_from_the_standard():
    """The merged tables hold L(S(x)) for one input byte; compute the entry for byte 0 of value 0."""
    coef = _rule("KUZNYECHIK_L")

    def step(v):
        s = 0
        for c, b in zip(coef, v):
            s ^= _gf(b, c)
        return bytes([s]) + v[:15]

    def unstep(v):
        w = v[1:] + v[:1]  # the coefficient of the byte that left is 1
        s = 0
        for c, b in zip(coef, w):
            s ^= _gf(b, c)
        return w[:15] + bytes([s])

    fwd, inv = bytes([_rule("GOST_PI")[0]]) + bytes(15), bytes([_rule("GOST_PI_INV")[0]]) + bytes(15)
    for _ in range(16):
        fwd, inv = step(fwd), unstep(inv)
    assert fwd == _rule("KUZNYECHIK_LS")
    assert inv == _rule("KUZNYECHIK_LS_INV")


def test_swapped_streebog_words_are_the_same_words():
    for name in ("STREEBOG_C", "STREEBOG_T"):
        a, b = _rule(name), _rule(name + "_SWAPPED")
        assert a[:8] == b[:8][::-1] and a[8:] == b[8:][::-1]


def test_gost_s_box_alone_names_neither_algorithm():
    assert sigs.ambiguous("implements the Kuznyechik cipher", {"GOST_PI"}) == "Kuznyechik"
    assert sigs.ambiguous("computes a Streebog hash", {"GOST_PI"}) == "Streebog"
    assert sigs.ambiguous("implements the Kuznyechik cipher", {"GOST_PI", "GOST_PI_INV"}) is None
    assert sigs.ambiguous("computes a Streebog hash", {"GOST_PI", "STREEBOG_C"}) is None
    # what tells one apart says nothing for the other
    assert sigs.ambiguous("computes a Streebog hash", {"GOST_PI", "GOST_PI_INV"}) == "Streebog"
    assert sigs.ambiguous("uses the GOST S-box", {"GOST_PI"}) is None
