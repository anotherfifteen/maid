"""How a program was built (origin.py): what the headers and the compilers' marks say, and "not known" where they do not."""

import json
import os
import random
import shutil
import struct
import subprocess
import time
import tracemalloc
import zlib

import pytest

from conftest import CC
from macho_builder import build as build_macho
from maid import origin
from maid.binary import UnsupportedBinary, open_binary
from maid.cli import main
from maid.db import connect
from maid.evidence import EvidenceStore
from pe_builder import build as build_pe

SOURCE = """#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) { char b[32]; strcpy(b, argv[0]); puts(b); return argc; }
"""


def built(tmp_path, *flags, source=SOURCE, name="p"):
    (tmp_path / f"{name}.c").write_text(source)
    subprocess.run([CC, "-w", *flags, "-o", str(tmp_path / name), str(tmp_path / f"{name}.c")], check=True)
    return open_binary(str(tmp_path / name))


def holding(**texts) -> str:
    """A program with these bytes in it, each in a section of its own when its name starts with a dot."""
    out = [f"{'' if n[0] == '.' else 'const '}unsigned char text{k}[] __attribute__((used, aligned(16)"
           + (f', section("{n}")' if n[0] == "." else "") + ")) = {" + ",".join(map(str, d)) + "};" for k, (n, d) in enumerate(texts.items())]
    return "\n".join(out) + "\nint main(void) { return text0[1]; }"


def audited(crates) -> bytes:
    return zlib.compress(json.dumps({"packages": crates}, separators=(",", ":")).encode())


_MODS = (b"path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgolang.org/x/sys\tv0.1.0\th1:x\ndep\texample.com/dep\tv1.2.3\n"
         b"=>\t../dep\t(devel)\t\nbuild\tvcs.revision=abc123\nbuild\tvcs.modified=true\nbuild\tCGO_ENABLED=1\n")
_MODS = b"m" * 16 + _MODS + b"m" * 16
GO = (b"\xff Go buildinf:\x08\x02".ljust(32, b"\0") + b"\x08go1.21.3" + bytes([len(_MODS) & 0x7F | 0x80, len(_MODS) >> 7]) + _MODS)


def said(b) -> dict:
    out = {}
    for _, what, value, _ in origin.facts(b):
        out.setdefault(what, value)
    return out


def test_protections_that_are_on_and_off(tmp_path):
    on = said(built(tmp_path, "-O2", "-pie", "-fPIE", "-fstack-protector-all", "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro,-z,now,-z,noexecstack",
                    "-Wl,--build-id=0x0123456789abcdef"))
    off = said(built(tmp_path, "-O0", "-no-pie", "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-Wl,-z,norelro,-z,lazy,-z,execstack",
                     "-Wl,-rpath,/opt/x", name="q"))
    for what in ("loaded at a random address", "stack that cannot run code", "import table made read-only", "stack overwrites are noticed"):
        assert (on[what], off[what]) == ("yes", "no"), what
    assert on["library calls that check sizes"] == "yes" and "library calls that check sizes" not in off
    assert on["build ID"] == "0123456789abcdef"
    assert off["looks for libraries in"] == "/opt/x"
    assert ("GCC" if CC == "gcc" else "clang") in " ".join(v for _, w, v, _ in origin.facts(open_binary(str(tmp_path / "q"))) if w == "compiler or linker")


def test_part_of_the_import_table(tmp_path):
    assert said(built(tmp_path, "-Wl,-z,relro,-z,lazy"))["import table made read-only"] == "partly"


def test_a_static_program_is_not_called_unprotected(tmp_path):
    try:
        b = built(tmp_path, "-static", "-fno-stack-protector")
    except subprocess.CalledProcessError:
        pytest.skip("no static C library")
    subprocess.run(["strip", b.path], check=True)
    got = said(open_binary(b.path))
    assert got["stack overwrites are noticed"] == "not known" and "itself" in got["started by"]


def test_pe_and_macho(tmp_path):
    (tmp_path / "a.exe").write_bytes(build_pe())
    got = said(open_binary(str(tmp_path / "a.exe")))
    assert got["signature"] == "none" and got["loaded at a random address"] in ("yes", "no")
    pe = bytearray(build_pe())
    at = struct.unpack_from("<I", pe, 0x3C)[0] + 24 + 70  # DllCharacteristics
    for bits, want in ((0x0, "no"), (0x40, "not known")):  # it has no relocation table
        struct.pack_into("<H", pe, at, bits)
        (tmp_path / "b.exe").write_bytes(pe)
        assert said(open_binary(str(tmp_path / "b.exe")))["loaded at a random address"] == want
    (tmp_path / "m").write_bytes(build_macho())
    got = said(open_binary(str(tmp_path / "m")))
    assert got["signature"] == "none" and got["loaded at a random address"] in ("yes", "no")


def test_libraries_from_what_is_left_in_the_file(tmp_path):
    crates = [{"name": "serde", "version": "1.0.1"}, {"name": "cc", "version": "1.2.0", "kind": "build"},
              {"name": "app", "version": "0.1.0", "root": True}]
    data = (b"x\0/home/a/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/memchr-2.7.4/src/lib.rs\0"
            b" deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler \0")
    b = built(tmp_path, source=holding(kept=data, **{".dep-v0": audited(crates), ".go.buildinfo": GO}))
    found = [(w, v) for g, w, v, _ in origin.facts(b) if g == origin.LIBRARIES]
    assert found == [("zlib", "1.2.13"), ("Rust crate", "memchr 2.7.4"), ("Rust crate", "serde 1.0.1"), ("Go module", "golang.org/x/sys v0.1.0"),
                     ("Go module", "example.com/dep v1.2.3, replaced by ../dep (devel)")]
    got = said(b)
    assert got["Go"] == "go1.21.3" and got["source commit"] == "abc123" and got["built from changed files"] == "yes"


def test_a_go_program_carried_as_data_says_nothing_about_its_carrier(tmp_path):
    got = said(built(tmp_path, source=holding(kept=b"\0" * 8 + GO, more=audited([{"name": "serde", "version": "1.0.1"}]))))
    assert not {"Go", "Go module", "source commit", "C code allowed", "Rust crate"} & set(got)


def test_a_library_that_is_only_linked_to_is_not_inside(tmp_path):
    """OPENSSL_VERSION_TEXT is in OpenSSL's header, so it is in every program that prints it."""
    text = b"OpenSSL 3.0.13 30 Jan 2024\0"
    assert "OpenSSL" not in said(built(tmp_path, source=holding(kept=text)))
    assert said(built(tmp_path, source=holding(kept=text + b'OPENSSLDIR: "/usr/lib/ssl"\0')))["OpenSSL"] == "3.0.13"


def test_only_the_compilers_own_checked_calls_count(tmp_path):
    src = "int param_chk(int a) { return a + 1; } int __my_chk(int a) { return a; } int main(int c, char **v) { return param_chk(c) + __my_chk(c); }"
    assert "library calls that check sizes" not in said(built(tmp_path, "-O0", "-U_FORTIFY_SOURCE", source=src))


@pytest.mark.parametrize("flags", [["-Wl,-z,stack-size=1048576"], [], ["-fuse-ld=gold"]])
@pytest.mark.parametrize("bits", ["-m64", "-m32"])
def test_cet_marks(tmp_path, bits, flags):
    src = "int main(void) { return 0; }"
    try:
        on = said(built(tmp_path, bits, "-fcf-protection=full", "-nostdlib", "-Wl,-e,main", *flags, source=src))
    except subprocess.CalledProcessError:
        pytest.skip("the compiler cannot build this")
    what = "ready for checked jump and return targets (CET)"
    if b".note.gnu.property" not in open(tmp_path / "p", "rb").read():
        pytest.skip("this linker drops the mark")
    assert on[what] == "yes"
    off = said(built(tmp_path, bits, "-fcf-protection=none", "-nostdlib", "-Wl,-e,main", *flags, source=src, name="q"))
    assert off.get(what, "no") == "no"


def patched(b, kind: int, **fields):
    """The file with the first program header of a kind changed, and opened again."""
    data, at = bytearray(b.data), None
    start, size, count = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
    for k in range(count):
        if struct.unpack_from("<I", data, start + k * size)[0] == kind:
            at = start + k * size
            break
    for name, value in fields.items():
        fmt, off = {"type": ("<I", 0), "flags": ("<I", 4), "memsz": ("<Q", 40)}[name]
        struct.pack_into(fmt, data, at + off, value)
    path = b.path + ".patched"
    open(path, "wb").write(data)
    return open_binary(path)


def test_the_last_stack_header_counts(tmp_path):
    """Linux goes through the headers in order, so an executable-stack header after a harmless one wins."""
    b = built(tmp_path, "-Wl,-z,noexecstack")
    assert said(b)["stack that cannot run code"] == "yes"
    PT_GNU_STACK, PT_GNU_RELRO, PT_NOTE = 0x6474E551, 0x6474E552, 4
    twice = patched(b, PT_GNU_RELRO, type=PT_GNU_STACK, flags=7)  # it lies after the real one
    assert said(twice)["stack that cannot run code"] == "no"
    first = patched(b, PT_NOTE, type=PT_GNU_STACK, flags=7)  # and this one before it
    assert said(first)["stack that cannot run code"] == "yes"


def test_only_whole_pages_are_made_read_only(tmp_path):
    """The loader rounds the end of the range down to a page. Codex found that a range within one page counted."""
    b, relro = built(tmp_path, "-Wl,-z,relro,-z,now"), 0x6474E552
    what = "import table made read-only"
    assert said(b)[what] == "yes"
    start, size = next(struct.unpack_from("<Q16xQ", b.data, k + 16) for k in range(64, 64 + 56 * 20, 56)
                       if struct.unpack_from("<I", b.data, k)[0] == relro)
    assert said(patched(b, relro, memsz=size - 1))[what] == "no", "the import table is on the last page"
    for memsz in (0, 1, 4095 - start % 4096):
        assert said(patched(b, relro, memsz=memsz))[what] == "no"


def test_a_compressed_comment_is_not_unpacked(tmp_path):
    """Codex found this: 33 KB in the file, 32 MB and millions of texts in memory."""
    raw = bytearray(open(built(tmp_path).path, "rb").read())
    shoff, (size, count, names) = struct.unpack_from("<Q", raw, 0x28)[0], struct.unpack_from("<HHH", raw, 0x3A)
    texts = struct.unpack_from("<Q", raw, shoff + names * size + 0x18)[0]
    at = next(h for h in range(shoff, shoff + count * size, size) if raw[texts + struct.unpack_from("<I", raw, h)[0]:].startswith(b".comment\0"))
    many = b"a\0" * (16 << 20)
    packed = struct.pack("<IIQQ", 1, 0, len(many), 1) + zlib.compress(many)
    assert len(packed) < 1 << 16
    struct.pack_into("<Q", raw, at + 8, 0x800)
    struct.pack_into("<QQ", raw, at + 0x18, len(raw), len(packed))
    (tmp_path / "bomb").write_bytes(raw + packed)
    b = open_binary(str(tmp_path / "bomb"))
    tracemalloc.start()
    try:
        got = said(b)
        assert "compiler or linker" not in str(got) and tracemalloc.get_traced_memory()[1] < 4 << 20
    finally:
        tracemalloc.stop()
    assert "compiler or linker" in str(said(built(tmp_path)))


def test_no_late_imports_no_late_writes(tmp_path):
    src = "#include <stdio.h>\nint main(int c, char **v) { puts(v[0]); return c; }"
    if "partly" != said(built(tmp_path, "-Wl,-z,relro,-z,lazy", source=src))["import table made read-only"]:
        pytest.skip("this linker does not look imports up late")
    assert said(built(tmp_path, "-O2", "-fno-plt", "-Wl,-z,relro,-z,lazy", source=src))["import table made read-only"] == "yes"


def pe_with(tmp_path, chars=0, stripped=False, cert=(0, 0), relocs=(0x2000, 12), debug=(0, 0), config=(0, 0), low=False, tail=b""):
    pe = bytearray(build_pe())
    head = struct.unpack_from("<I", pe, 0x3C)[0] + 4
    struct.pack_into("<H", pe, head + 18, 0x22 + stripped - 0x20 * low)
    struct.pack_into("<H", pe, head + 20 + 70, chars)
    for k, value in ((4, cert), (5, relocs), (6, debug), (10, config)):
        struct.pack_into("<II", pe, head + 20 + 112 + 8 * k, *value)
    (tmp_path / "x.exe").write_bytes(pe + tail)
    return open_binary(str(tmp_path / "x.exe"))


def test_what_windows_makes_of_the_flags(tmp_path):
    random_, wide = "loaded at a random address", "random address drawn from all 64 bits"
    got = said(pe_with(tmp_path, 0x160))
    assert (got[random_], got[wide], got["data that cannot run as code"]) == ("yes", "yes", "yes")
    got = said(pe_with(tmp_path, 0x60, stripped=True))
    assert got[random_] == "no" and wide not in got and got["data that cannot run as code"] == "not known"
    assert said(pe_with(tmp_path, 0x40, relocs=(0, 0)))[random_] == "not known"
    assert wide not in said(pe_with(tmp_path, 0x20))
    assert said(pe_with(tmp_path, 0x60, low=True))[wide] == "no", "a file that is not made for addresses above 2 GB"


def test_checked_call_targets_need_more_than_the_flag(tmp_path):
    """The header's bit asks for it; the load configuration says whether the code has the checks and a list to check against."""
    def answer(chars, flags=0, size=0x140):
        b = pe_with(tmp_path, chars, config=(0x2100, 0x140))
        data = bytearray(b.data)
        data[0x500:0x500 + 148] = struct.pack("<I140xI", size, flags)  # 0x500 in the file is 0x2100 in memory
        (tmp_path / "x.exe").write_bytes(data)
        return said(open_binary(str(tmp_path / "x.exe")))["checked call targets (CFG)"]
    assert answer(0x4040, 0x10500) == "yes"
    assert answer(0x40, 0x10500) == "no"
    assert answer(0x4040, 0x100) == "no" and answer(0x4040, 0x400) == "no", "no list to check against, and no checks"
    assert answer(0x4040, 0x10500, size=0x70) == "no", "a structure that ends before the flags"
    assert answer(0x4000, 0x10500) == "not known"
    assert said(pe_with(tmp_path, 0x4040))["checked call targets (CFG)"] == "no"


def test_a_signature_that_cannot_be_one(tmp_path):
    end = len(build_pe())
    assert said(pe_with(tmp_path, cert=(0x7FFFFF00, 64)))["signature"] == "not known"
    cert = struct.pack("<IHH", 16, 0x200, 2) + b"\x30" * 8
    assert said(pe_with(tmp_path, cert=(end, 16), tail=cert))["signature"] == "there is one, not checked"


def test_a_debug_directory_of_any_size_is_read_in_part(tmp_path):
    record = b"RSDS" + bytes(20) + b"C:\\work\\a.pdb\0" + b"A" * 1000
    raw = 0x400  # .rdata
    row = struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 0x7FFFFFFF, 0, len(build_pe()))
    b = pe_with(tmp_path, debug=(0x2100, 28 * 1_000_000), tail=record)
    data = bytearray(b.data)
    data[raw + 0x100:raw + 0x100 + 28] = row
    (tmp_path / "x.exe").write_bytes(data)
    assert said(open_binary(str(tmp_path / "x.exe")))["debug file"] == "C:\\work\\a.pdb"


@pytest.mark.parametrize("data", [
    b"bzip2/libbzip2: internal error number" * 9000 + b"1" * 200_000, b"bzip2/libbzip2" * 20_000 + b"1.1.1" * 40_000,
    b".dep-v0" + b"\x78\x9c" * 200_000, b"registry/a/a-" + b"1" * 400_000, b"registry/a/" * 40_000,
    b"\xff Go buildinf:" * 30_000, b"OPENSSLDIR: \"" + b"OpenSSL 1.1." * 40_000],
    ids=["bzip2", "bzip2-names", "crates", "crate-version", "crate-paths", "go", "openssl"])
def test_texts_made_to_be_slow(tmp_path, data):
    b = built(tmp_path)
    b.data = b.data + data
    start = time.process_time()
    origin.facts(b)
    assert time.process_time() - start < 5


def test_notes_that_overlap_and_repeat(tmp_path):
    """Thousands of headers over the same notes: read in part, and a few rows of a kind are shown."""
    b = built(tmp_path)
    data, count = bytearray(b.data), 3000
    start, size, own = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
    notes = b"".join(struct.pack("<III4sIIII", 4, 16, 1, b"GNU\0", 0, k, k, k) for k in range(4000))
    heads = data[start:start + own * size]
    at = len(data) + len(heads) + count * size
    heads += struct.pack("<IIQQQQQQ", 4, 4, at, 0, 0, len(notes), len(notes), 4) * count
    struct.pack_into("<Q", data, 32, len(data))
    struct.pack_into("<H", data, 56, own + count)
    (tmp_path / "many").write_bytes(data + heads + notes)
    b = open_binary(str(tmp_path / "many"))
    start = time.process_time()
    rows = [f for f in origin.facts(b) if f[1] == "made for at least"]
    assert 1 < len(rows) <= origin.SAME and time.process_time() - start < 5


def test_a_name_no_file_can_hold(tmp_path, capsys):
    b = built(tmp_path, source=holding(**{".dep-v0": audited([{"name": "a\ud800b", "version": "1"}])}))
    assert ("Rust crate", "a\\ud800b 1") in [(w, v) for _, w, v, _ in origin.facts(b)]
    assert main(["spec", b.path]) == 0
    assert "a\\ud800b 1" in capsys.readouterr().out


@pytest.mark.parametrize("stop", [ValueError("x"), KeyboardInterrupt()])
def test_the_rest_goes_on_without_it(tmp_path, monkeypatch, capsys, stop):
    def broken(*_):
        raise stop

    monkeypatch.setattr(origin, "facts", broken)
    assert main(["spec", built(tmp_path, "-O1").path]) == 0
    got = capsys.readouterr()
    assert "how it was built is not known" in got.err and "main" in got.out


def test_a_long_list_is_cut_and_counted(tmp_path, monkeypatch):
    data = b"".join(b"registry/src/x-1/crate%d-1.0.0/src\0" % k for k in range(origin.MOST + 7))
    src = "const char kept[] __attribute__((used)) = {" + ",".join(map(str, data)) + "}; int main(void) { return kept[1]; }"
    rows = [f for f in origin.facts(built(tmp_path, source=src)) if f[0] == origin.LIBRARIES]
    assert len(rows) == origin.MOST + 1 and rows[-1][2] == "7 more"
    monkeypatch.setattr(origin, "COUNTED", origin.MOST + 3)
    rows = [f for f in origin.facts(open_binary(str(tmp_path / "p"))) if f[0] == origin.LIBRARIES]
    assert rows[-1][2] == "at least 3 more"


def test_text_of_the_file_cannot_add_lines(tmp_path):
    b = built(tmp_path, "-Wl,-rpath,/a\nstack that cannot run code: yes (PT_GNU_STACK)\x1b[31m")
    text = "\n".join(origin.lines(origin.facts(b)))
    assert "\x1b" not in text and "\nstack that cannot run code: yes (PT_GNU_STACK)\\x1b" not in text
    assert sum(ln.startswith("stack that cannot run code") for ln in text.split("\n")) == 1


@pytest.mark.parametrize("kind", ["elf", "pe", "macho"])
def test_broken_headers_do_not_stop_it(tmp_path, kind):
    good = {"pe": build_pe, "macho": build_macho}.get(kind, lambda: open(built(tmp_path).path, "rb").read())()
    rng, opened = random.Random(4), 0
    for k in range(150):
        bad = bytearray(good)
        for _ in range(rng.randrange(1, 6)):
            bad[rng.randrange(min(len(bad), 0x600))] = rng.randrange(256)
        (tmp_path / "bad").write_bytes(bad)
        try:
            b = open_binary(str(tmp_path / "bad"))
        except (UnsupportedBinary, OSError):
            continue
        opened += 1
        assert all(len(f) == 4 and all(isinstance(x, str) and "\n" not in x for x in f) for f in origin.facts(b))
    assert opened > 10


@pytest.mark.skipif(shutil.which(CC) is None, reason="no C compiler")
def test_in_a_run_and_its_report(tmp_path):
    b = built(tmp_path, "-O1", "-Wl,-z,noexecstack")
    out = str(tmp_path / "out")
    assert main(["run", b.path, "--out", out, "--db", os.path.join(out, "maid.db"), "--quiet"]) == 0
    text = open(os.path.join(out, "report.md")).read()
    assert "## How it was built" in text and "stack that cannot run code: yes (PT_GNU_STACK)" in text
    con = connect(os.path.join(out, "maid.db"))
    rec = EvidenceStore(con, b.sha256).by_tool(origin.TOOL)[0]
    assert os.path.exists(os.path.join(out, "evidence", rec["ev_id"].replace(":", "_") + ".txt")) or rec["ev_id"][3:] in str(
        os.listdir(os.path.join(out, "evidence")))
    assert json.load(open(os.path.join(out, "report.json")))["origin"]["ev"] == rec["ev_id"]


def test_maid_spec_prints_it(tmp_path, capsys):
    b = built(tmp_path, "-O1")
    assert main(["spec", b.path]) == 0
    assert "## Protections" in capsys.readouterr().out
