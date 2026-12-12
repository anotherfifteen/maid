"""Compile VX-API's .cpp files one by one into COFF objects with MinGW-w64 (static; nothing runs)."""

import os
import subprocess
import sys
from pathlib import Path

CXX = os.environ.get("CXX", "x86_64-w64-mingw32-g++")
STUBS = {"amsi.h": "#pragma once\n", "dpa_dsa.h": "#pragma once\n", "AtlBase.h": "#pragma once\n",
         "AtlCom.h": "#pragma once\n", "resapi.h": "#pragma once\n", "shobjidl_core.h": "#include <shobjidl.h>\n"}


def main(src: str, out: str) -> None:
    src_p, out_p = Path(src), Path(out)
    shim = out_p / "shim"
    shim.mkdir(parents=True, exist_ok=True)
    inc = Path(subprocess.run([CXX, "-print-sysroot"], capture_output=True, text=True).stdout.strip() or
               "/usr/x86_64-w64-mingw32") / "include"
    if not inc.is_dir():
        inc = Path("/usr/x86_64-w64-mingw32/include")
    have = {p.name.lower(): p for p in inc.iterdir()}
    for name, text in STUBS.items():
        (shim / name).write_text(text)
    for f in list(src_p.glob("*.h")) + list(src_p.glob("*.cpp")):  # Windows headers are case-insensitive
        for line in f.read_text(errors="replace").splitlines():
            if line.startswith("#include <"):
                h = line.split("<", 1)[1].split(">", 1)[0]
                if not (inc / h).exists() and h.lower() in have and not (shim / h).exists():
                    (shim / h).symlink_to(have[h.lower()])
    ok = bad = 0
    for f in sorted(src_p.glob("*.cpp")):
        r = subprocess.run([CXX, "-c", "-O1", "-fpermissive", "-w", f"-I{shim}", f"-I{src_p}", "-DUNICODE",
                            "-D_UNICODE", "-o", str(out_p / (f.stem + ".o")), str(f)], capture_output=True)
        ok, bad = (ok + 1, bad) if r.returncode == 0 else (ok, bad + 1)
    print(f"compiled {ok}, failed {bad}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
