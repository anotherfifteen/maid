"""API hashing: loaders resolve imports at run time by comparing a hash of each export name with
constants in their code, so the import table says little. This module precomputes the common
hashes of common API names; a matching constant in the disassembly is annotated
`{api hash ror13: LoadLibraryA}`. A pure lookup: nothing is run (docs/REVIEW.md Q2).

Hashes: ror13 (the classic additive rotate-right-13), ror13 over the UTF-16 name, djb2, sdbm,
FNV-1a 32, CRC-32 and the 32-bit Murmur2 with seed 0x20 (seen in Lumma); each over the exact
name and its lowercase form. Only values of 0x100000 or more are matched, so ordinary small
constants never are; a collision with an unrelated 32-bit constant is about one in a million
per constant.

Since 2026-12-12 (the algorithms of smelly_vx's VX-API): Jenkins one-at-a-time, rotate-right-7-add
(VX-API's Rotr32), SuperFastHash, Murmur3 (seed 0) and ror13 over the name with its terminating NUL.
A second, extended table hashes every export of 27 common DLLs (names from Wine's .spec files,
data/winapi.json) plus Metasploit's block_api form (ror13 of the UTF-16 upper-case module name, NUL
included, plus ror13 of the function name, NUL included). That table is a hundred times bigger, so a
single hit in it is no longer rare enough to trust: `corroborated` accepts an extended hit only when
the same algorithm matches at least two distinct constants in the same disassembly range, which is
how a resolver is used (one hash per API it needs) and which chance almost never produces.
"""

from __future__ import annotations

import json
import zlib
from functools import lru_cache
from importlib import resources

from .capabilities import CAPABILITIES

LOADER_APIS = (
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "GetModuleHandleA",
    "GetModuleHandleW", "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualFree", "CreateThread",
    "CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory", "OpenProcess", "CreateProcessA",
    "CreateProcessW", "WinExec", "ExitProcess", "ExitThread", "Sleep", "CreateFileA", "CreateFileW",
    "WriteFile", "ReadFile", "CloseHandle", "GetTempPathA", "GetTempPathW", "InternetOpenA", "InternetOpenW",
    "InternetConnectA", "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA",
    "HttpSendRequestW", "InternetReadFile", "WSAStartup", "WSASocketA", "connect", "send", "recv", "socket",
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx",
    "NtQueryInformationProcess", "NtUnmapViewOfSection", "LdrLoadDll", "LdrGetProcedureAddress",
    "RtlMoveMemory", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetTickCount", "QueryPerformanceCounter",
    "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA", "RegSetValueExW", "CryptDecrypt", "CryptEncrypt",
    "BCryptDecrypt", "ShellExecuteA", "ShellExecuteW", "URLDownloadToFileA", "URLDownloadToFileW",
    "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "wininet.dll", "ws2_32.dll", "KERNEL32.DLL",
)
MIN_VALUE = 0x100000
M32 = 0xFFFFFFFF


def ror13(s: bytes) -> int:
    h = 0
    for c in s:
        h = ((h >> 13) | (h << 19)) & M32
        h = (h + c) & M32
    return h


def djb2(s: bytes) -> int:
    h = 5381
    for c in s:
        h = (h * 33 + c) & M32
    return h


def sdbm(s: bytes) -> int:
    h = 0
    for c in s:
        h = (c + (h << 6) + (h << 16) - h) & M32
    return h


def fnv1a(s: bytes) -> int:
    h = 0x811C9DC5
    for c in s:
        h = ((h ^ c) * 0x01000193) & M32
    return h


def murmur2(s: bytes, seed: int = 0x20) -> int:
    m, r = 0x5BD1E995, 24
    h = (seed ^ len(s)) & M32
    n = len(s) // 4 * 4
    for i in range(0, n, 4):
        k = int.from_bytes(s[i:i + 4], "little")
        k = (k * m) & M32
        k ^= k >> r
        k = (k * m) & M32
        h = ((h * m) & M32) ^ k
    rest = s[n:]
    if len(rest) >= 3:
        h ^= rest[2] << 16
    if len(rest) >= 2:
        h ^= rest[1] << 8
    if rest:
        h ^= rest[0]
        h = (h * m) & M32
    h ^= h >> 13
    h = (h * m) & M32
    h ^= h >> 15
    return h


def jenkins_oaat(s: bytes) -> int:
    h = 0
    for c in s:
        h = (h + c) & M32
        h = (h + (h << 10)) & M32
        h ^= h >> 6
    h = (h + (h << 3)) & M32
    h ^= h >> 11
    return (h + (h << 15)) & M32


def rotr7(s: bytes) -> int:
    """VX-API's HashStringRotr32: h = c + rotr(h, 7)."""
    h = 0
    for c in s:
        h = (c + (((h >> 7) | (h << 25)) & M32)) & M32
    return h


def superfasthash(s: bytes) -> int:
    """Paul Hsieh's SuperFastHash, seeded with the length (VX-API's HashStringSuperFastHash)."""
    n = len(s)
    h, rem, i = n, n & 3, 0
    for _ in range(n >> 2):
        h = (h + (s[i] | s[i + 1] << 8)) & M32
        tmp = (((s[i + 2] | s[i + 3] << 8) << 11) ^ h) & M32
        h = ((h << 16) & M32) ^ tmp
        i += 4
        h = (h + (h >> 11)) & M32
    if rem == 3:
        h = (h + (s[i] | s[i + 1] << 8)) & M32
        h ^= (h << 16) & M32
        h ^= (s[i + 2] << 18) & M32
        h = (h + (h >> 11)) & M32
    elif rem == 2:
        h = (h + (s[i] | s[i + 1] << 8)) & M32
        h ^= (h << 11) & M32
        h ^= h >> 17
    elif rem == 1:
        h = (h + s[i]) & M32
        h ^= (h << 10) & M32
        h = (h + (h >> 1)) & M32
    h ^= (h << 3) & M32
    h = (h + (h >> 5)) & M32
    h ^= (h << 4) & M32
    h = (h + (h >> 17)) & M32
    h ^= (h << 25) & M32
    return (h + (h >> 6)) & M32


def murmur3(s: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h, n = seed, len(s) // 4 * 4
    for i in range(0, n, 4):
        k = (int.from_bytes(s[i:i + 4], "little") * c1) & M32
        k = (((k << 15) | (k >> 17)) & M32) * c2 & M32
        h ^= k
        h = ((((h << 13) | (h >> 19)) & M32) * 5 + 0xE6546B64) & M32
    rest = s[n:]
    if rest:
        k = (int.from_bytes(rest, "little") * c1) & M32
        k = (((k << 15) | (k >> 17)) & M32) * c2 & M32
        h ^= k
    h ^= len(s)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & M32
    return h ^ (h >> 16)


HASHES = {
    "ror13": ror13, "ror13-utf16": lambda s: ror13(s.decode().encode("utf-16-le")), "djb2": djb2, "sdbm": sdbm,
    "fnv1a": fnv1a, "crc32": lambda s: zlib.crc32(s) & M32, "murmur2": murmur2,
    "jenkins": jenkins_oaat, "rotr7": rotr7, "superfasthash": superfasthash, "murmur3": murmur3,
    "ror13-nul": lambda s: ror13(s + b"\0"),
}


def msf_hash(module: str, func: str) -> int:
    """Metasploit block_api: ror13 over the UTF-16 upper-case module name and over the function name,
    each with its NUL, added."""
    return (ror13((module.upper() + "\0").encode("utf-16-le")) + ror13(func.encode() + b"\0")) & M32


@lru_cache(maxsize=1)
def table() -> dict[int, tuple[str, str]]:
    """Hash value -> (algorithm, API name), first algorithm listed wins a collision."""
    names = set(LOADER_APIS) | {n for ns in CAPABILITIES.values() for n in ns}
    names |= {n + s for n in list(names) if n[:1].isupper() and not n.endswith((".dll", ".DLL")) for s in "AW"}
    out: dict[int, tuple[str, str]] = {}
    for name in sorted(names):
        for variant in dict.fromkeys((name, name.lower())):
            raw = variant.encode()
            for alg, fn in HASHES.items():
                v = fn(raw)
                if v >= MIN_VALUE:
                    out.setdefault(v, (alg, name))
    return out


def lookup(value: int) -> tuple[str, str] | None:
    """(algorithm, API name) for a 32-bit constant that is a known API-name hash, else None."""
    return table().get(value & M32) if value >= MIN_VALUE and value <= M32 else None


@lru_cache(maxsize=1)
def export_names() -> dict[str, list[str]]:
    """DLL -> its export names (data/winapi.json)."""
    with resources.files("maid").joinpath("data/winapi.json").open() as f:
        return json.load(f)["dlls"]


@lru_cache(maxsize=1)
def extended_table() -> dict[int, tuple[str, str]]:
    """Hash value -> (algorithm, API name) over every listed export (exact and lower case) and the
    block_api module+function form. Only for `corroborated`: alone it is too big to trust one hit."""
    core = table()
    out: dict[int, tuple[str, str]] = {}
    for dll, names in sorted(export_names().items()):
        mod = dll + ".dll"
        for name in names:
            v = msf_hash(mod, name)
            if v >= MIN_VALUE and v not in core:
                out.setdefault(v, ("ror13-msf", f"{mod}!{name}"))
            for variant in dict.fromkeys((name, name.lower())):
                raw = variant.encode()
                for alg, fn in HASHES.items():
                    v = fn(raw)
                    if v >= MIN_VALUE and v not in core:
                        out.setdefault(v, (alg, name))
    return out


def corroborated(values) -> dict[int, tuple[str, str]]:
    """Extended-table hits among a range's constants whose algorithm matches at least two distinct
    constants of the range (core hits count toward the two)."""
    vals = {v & M32 for v in values if MIN_VALUE <= (v & M32)}
    core, ext = table(), extended_table()
    per_alg: dict[str, set[int]] = {}
    for v in vals:
        hit = core.get(v) or ext.get(v)
        if hit:
            per_alg.setdefault(hit[0], set()).add(v)
    out = {}
    for v in vals:
        hit = ext.get(v)
        if hit and v not in core and len(per_alg.get(hit[0], ())) >= 2:
            out[v] = hit
    return out
