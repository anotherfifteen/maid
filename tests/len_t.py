import os, subprocess, sys, tempfile, time
sys.path.insert(0, "tests")
from maid import compare, rebuilt
from maid.binary import open_binary
from test_compare import HEAD
libs = "int puts(const char *); unsigned long strlen(const char *);"
d = tempfile.mkdtemp()
right = "void f(const char *p) { if (p && strlen(p) == 9) counter = 1; }"
wrong = "void f(const char *p) { if (strlen(p) == 9) counter = 1; }"
open(d + "/p.c", "w").write(f"{libs} int counter; __attribute__((noinline)) {right} int main(void) {{ return 0; }}")
subprocess.run(["gcc", "-march=x86-64", "-w", "-O0", "-o", d + "/p", d + "/p.c"], check=True)
print(subprocess.run("objdump -d -Mintel --no-show-raw-insn " + d + "/p | sed -n '/<f>:/,/ret/p'", shell=True, capture_output=True, text=True).stdout)
b = open_binary(d + "/p")
lo, n = next((x, v[1]) for x, v in b.symbols.items() if v[0] == "f")
C = compare.Comparison
past, turns, idle = C._past, C._turns, C._idle
def _past(self, w, a, bb, until, fill):
    k, p = len(w.why_not), len(w.path)
    r = past(self, w, a, bb, until, fill)
    print("  past", hex(fill), r, list(w.why_not)[k:], bb.within, bb.why, [(c.kind, str(c.what), c.value) for c in w.path[p:]])
    return r
def _turns(self, w, c):
    r = turns(self, w, c)
    print("  turns", str(c.what), c.value, r)
    return r
def _idle(self, w, a, bb):
    r = idle(self, w, a, bb)
    print("idle", r, w.input.chosen if hasattr(w.input, "chosen") else "")
    return r
C._past, C._turns, C._idle = _past, _turns, _idle
load = rebuilt.load
def _load(*a, **k):
    t = time.time()
    r = load(*a, **k)
    print("LOAD", a[4:], k, f"{time.time() - t:.2f}s", getattr(r, "compiler", ""))
    return r
rebuilt.load = _load
for i in range(int(sys.argv[1])):
    r = compare.compare(b, lo, lo + n, HEAD + f"{libs} extern int counter; {wrong}", seconds=20)
    print("\n".join(r.lines()), f"{r.seconds:.1f}")
