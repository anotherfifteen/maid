# Export Ghidra's decompiled C for every function, for `maid run --decompiled FILE`.
#
# GUI: Script Manager -> maid -> Export decompiled C, pick the output file.
# Headless (after auto-analysis):
#   analyzeHeadless <project_dir> <project> -import <binary> \
#       -scriptPath <maid>/integrations/ghidra -postScript maid_export_decompiled.py <out.json>
#
# Addresses are written as RVAs (entry minus the image base) because Ghidra rebases
# position-independent images; maid maps them back with its own image base.
#
# @category maid
# @menupath Tools.maid.Export decompiled C
# @runtime Jython

import json

from ghidra.app.decompiler import DecompInterface
from ghidra.app.decompiler.component import DecompilerUtils
from ghidra.util.task import ConsoleTaskMonitor

TIMEOUT_S = 60
MAX_LINES = 20000


def c_lines(res, base):
    """[[rva or None, text]] for each line of the C: the lowest address of the code the line stands
    for, so maid can show a part of a long function the lines that belong to it. None for a line
    with no code of its own (a brace, a declaration)."""
    out = []
    for line in DecompilerUtils.toLines(res.getCCodeMarkup()):
        lo = None
        text = []
        for tok in line.getAllTokens():
            text.append(tok.getText() or "")
            a = tok.getMinAddress()
            if a is not None and (lo is None or a.getOffset() < lo):
                lo = a.getOffset()
        out.append(["0x%x" % (lo - base) if lo is not None and lo >= base else None,
                    line.getIndentString() + "".join(text)])
        if len(out) >= MAX_LINES:
            break
    return out


def main():
    args = getScriptArgs()
    path = args[0] if args else askFile("maid decompiled export", "Save").getAbsolutePath()
    iface = DecompInterface()
    iface.openProgram(currentProgram)
    monitor = ConsoleTaskMonitor()
    base = currentProgram.getImageBase().getOffset()
    out = []
    for f in currentProgram.getFunctionManager().getFunctions(True):
        if f.isThunk() or f.isExternal():
            continue
        res = iface.decompileFunction(f, TIMEOUT_S, monitor)
        if res is None or not res.decompileCompleted():
            continue
        entry = {
            "rva": "0x%x" % (f.getEntryPoint().getOffset() - base),
            "name": f.getName(),
            "c": res.getDecompiledFunction().getC(),
        }
        try:
            entry["lines"] = c_lines(res, base)
        except Exception:  # an older Ghidra without the markup calls: the C alone still works
            pass
        out.append(entry)
    doc = {
        "tool": "Ghidra " + str(getGhidraVersion()),
        "sha256": currentProgram.getExecutableSHA256(),
        "image_base": "0x%x" % base,
        "functions": out,
    }
    with open(path, "w") as fh:
        json.dump(doc, fh)
    print("maid: exported %d functions to %s" % (len(out), path))


main()
