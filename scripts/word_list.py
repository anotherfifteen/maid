#!/usr/bin/env python3
"""Write src/maid/data/words.json, the words `maid.nonsense` knows, and count what it flags.

    python scripts/word_list.py /usr/bin/* /usr/lib/x86_64-linux-gnu/*.so* [--write]

Half of the ELF files given (picked by a hash of the name) supply the words: those in strings of three words or
more, seen in at least four files. The strings of the other half are then tested, so the count is on files the list
was not made from.
"""

import collections
import hashlib
import json
import os
import re
import sys

from maid import nonsense

STRINGS = re.compile(rb"[\x20-\x7e\t]{6,}")


def main(argv: list[str]) -> None:
    files = [f for f in argv if not f.startswith("--") and os.path.isfile(f) and not os.path.islink(f)]
    seen: collections.Counter = collections.Counter()
    rest: dict[str, set[str]] = {}
    for f in sorted(files):
        with open(f, "rb") as fh:
            data = fh.read(60_000_000)
        if data[:4] != b"\x7fELF":
            continue
        found = {m.decode() for m in STRINGS.findall(data)}
        if int(hashlib.md5(os.path.basename(f).encode()).hexdigest(), 16) % 2:
            rest[f] = found
        else:
            seen.update({w.lower() for s in found if s.count(" ") >= 2 for w in nonsense._RUN.findall(s) if 2 < len(w) < 15})
    if "--write" in argv:
        words = sorted(w for w, n in seen.items() if n >= 4)
        out = os.path.join(os.path.dirname(nonsense.__file__), "data", "words.json")
        with open(out, "w") as fh:
            json.dump({"from": "strings of Ubuntu 24.04 programs and libraries; scripts/word_list.py",
                       "words": words}, fh, separators=(",", ":"))
            fh.write("\n")
        nonsense._words.cache_clear()
        print(f"{len(words)} words written")
    every = set().union(*rest.values()) if rest else set()
    hits = {s for s in every if nonsense.nonsense(s)}
    told = {s for s in hits if nonsense.nonsense(s, joined=True)}
    for what, some in ("read twice by the judge", hits), ("named in the report", told):
        print(f"{what}: {len(some)} of {len(every)} strings, in {sum(bool(v & some) for v in rest.values())} of {len(rest)} files")
    for s in sorted(hits, key=len)[:: max(1, len(hits) // 40)]:
        print("  ", s[:150])


if __name__ == "__main__":
    main(sys.argv[1:])
