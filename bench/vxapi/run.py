"""Run maid's rule layer over VX-API's compiled objects and score it against the technique each
function is named for (labels.json). Static: maid reads the objects; nothing is run."""

import argparse
import json
import re
import sys
from pathlib import Path

from maid import anti, apihash
from maid.binary import open_binary
from maid.capabilities import proxy_export
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools

DEBUGGER_HEADLINE = re.compile(r"debugger check")


def _plain(name: str) -> str:
    m = re.match(r"_Z\d+(\w+?)(?:[A-Z]?[a-z]?v|P|[a-z]{1,3})*$", name)
    m2 = re.match(r"_Z(\d+)", name)
    if m2:
        n = int(m2[1])
        return name[len(m2[0]):len(m2[0]) + n]
    return name.lstrip("_")


def scan(objdir: Path) -> dict[str, dict]:
    """Every function of the objects in a directory, or of one linked file (VX-API linked into a DLL)."""
    out = {}
    for obj in sorted(objdir.glob("*.o")) if objdir.is_dir() else [objdir]:
        try:
            b = open_binary(str(obj))
        except Exception as e:  # noqa: BLE001
            print(f"skip {obj.name}: {e}", file=sys.stderr)
            continue
        t = Tools(b, EvidenceStore(connect(":memory:"), b.sha256))
        for it in inventory(b):
            if it.kind != "func":
                continue
            ids = t.disasm_range(it.lo, it.hi)
            recs = [t.store.get(i) for i in ids]
            cats = sorted({c for c, _, _ in anti.checks(recs, windows=True)})
            text = "\n".join(r["text"] for r in recs)
            heads = sorted({anti.HEADLINE.get(c, c) for c in cats})
            hashes = sorted(set(re.findall(r"\{api hash ([\w-]+):", text)))
            proxies = sorted({p for s in re.findall(r'"([^"]+)"', text) if (p := proxy_export(s))})
            out[_plain(it.name)] = {"object": obj.name, "cats": cats, "debugger_headline":
                                    any(DEBUGGER_HEADLINE.search(h) for h in heads), "hashes": hashes,
                                    "proxies": proxies}
    return out


def score(found: dict, labels: dict) -> dict:
    pos = set(labels["anti_debug"])
    flagged = {f for f, v in found.items() if v["debugger_headline"]}
    res = {"functions": len(found), "anti_debug_labeled": len(pos & found.keys()),
           "debugger_flagged": len(flagged), "debugger_true": sorted(flagged & pos),
           "debugger_false": sorted(flagged - pos), "debugger_missed": sorted((pos & found.keys()) - flagged)}
    for cat, names in labels["categories"].items():
        have = {f for f, v in found.items() if cat in v["cats"]}
        want = set(names) & found.keys()
        # a technique is found when its function or a helper named for the same API is flagged
        # (MpfSceViaEnumWindows hands the buffer to InvokeEnumWindowsCallbackRoutine, which calls the API)
        tech = {w: {f for f in have if f == w or (w.startswith("MpfSceVia") and w[9:] in f)} for w in want}
        helpers = set().union(*tech.values()) if tech else set()
        res[cat] = {"flagged": len(have), "techniques": len(want), "found": sorted(w for w, h in tech.items() if h),
                    "missed": sorted(w for w, h in tech.items() if not h), "false": sorted(have - helpers)}
    return res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("objdir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    labels = json.loads((Path(__file__).parent / "labels.json").read_text())
    found = scan(Path(a.objdir))
    res = score(found, labels)
    if a.out:
        Path(a.out).write_text(json.dumps({"score": res, "functions": found}, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
