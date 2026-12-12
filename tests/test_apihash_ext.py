"""API-hash algorithms from smelly_vx's VX-API and the corroborated extended export table."""

from maid import apihash as a


def test_known_vectors():
    assert a.jenkins_oaat(b"a") == 0xCA2E9442  # Bob Jenkins' published value
    assert a.murmur3(b"hello") == 0x248BFA47  # MurmurHash3_x86_32, seed 0
    assert a.msf_hash("kernel32.dll", "LoadLibraryA") == 0x0726774C  # Metasploit block_api
    assert a.djb2(b"LoadLibraryA") == 0x5FBFF0FB


def test_vx_api_rotr32_and_superfasthash_match_their_c():
    # HashStringRotr32A: Value = c + rotr(Value, 7); SuperFastHash seeded with the length
    h = 0
    for c in b"Sleep":
        h = (c + (((h >> 7) | (h << 25)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    assert a.rotr7(b"Sleep") == h
    assert a.superfasthash(b"") == 0 and a.superfasthash(b"abcd") != a.superfasthash(b"abce")


def test_new_algorithms_resolve_core_names():
    for alg in ("jenkins", "rotr7", "superfasthash", "murmur3", "ror13-nul"):
        v = a.HASHES[alg](b"VirtualAlloc")
        if v >= a.MIN_VALUE:
            assert a.lookup(v) == (alg, "VirtualAlloc"), alg


def _ext_only(alg, n=2):
    out = []
    for name in a.export_names()["ntdll"]:
        v = a.HASHES[alg](name.encode())
        if v >= a.MIN_VALUE and a.lookup(v) is None and a.extended_table().get(v) == (alg, name):
            out.append((v, name))
            if len(out) == n:
                return out
    raise AssertionError(alg)


def test_one_extended_hit_alone_is_not_trusted():
    (v, _), = _ext_only("djb2", 1)
    assert a.lookup(v) is None and a.corroborated([v, 0x12345678]) == {}


def test_two_hits_of_one_algorithm_are():
    (v1, n1), (v2, n2) = _ext_only("djb2")
    got = a.corroborated([v1, v2, 7])
    assert got == {v1: ("djb2", n1), v2: ("djb2", n2)}


def test_a_core_hit_corroborates_an_extended_one():
    (v, n), = _ext_only("jenkins", 1)
    core = a.jenkins_oaat(b"VirtualProtect")
    assert a.corroborated([v, core]) == {v: ("jenkins", n)}


def test_metasploit_form_from_the_extended_list():
    v1 = a.msf_hash("kernel32.dll", "WinExec")
    v2 = a.msf_hash("ws2_32.dll", "WSAStartup")
    got = a.corroborated([v1, v2])
    assert got == {v1: ("ror13-msf", "kernel32.dll!WinExec"), v2: ("ror13-msf", "ws2_32.dll!WSAStartup")}
