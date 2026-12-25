"""Optional backends written in C or C++, behind the memory-safe switch (default: on).

maid aims to be memory safe: its own code is Python and every dependency that reads the sample's
bytes is pure Python or Rust (docs/DECISIONS.md, tests/test_memory_safety.py). Six well-known tools
are better than maid at parts of the job, and all six parse the sample in C or C++:

    capstone  disassembler (C)                      second decode of every function, to cross-check iced-x86
    lief      PE/ELF/Mach-O parser (C++)            second parse of headers, sections and imports
    rizin     reverse-engineering framework (C)     second function list (through rzpipe, a separate process)
    angr      binary analysis platform (Python on   second function list (CFGFast); its loader, VEX lifter
              C/C++: VEX, Unicorn, z3)              and solver are C/C++
    unicorn   CPU emulator (QEMU's C)               emulation where maid's interpreter stops on an
                                                    instruction it does not model (SSE, x87, indirect jumps)
    z3        SMT solver (C++)                      proofs and counterexamples for the symbolic claim checks,
                                                    where maid otherwise samples inputs

None is a dependency. Each is an extra (pip install 'maid[unsafe]'), imported only here, only
inside a function, and only when the user turned memory safety off for this run:

    maid --memory-safe off run ...          refused on samples maid flags as malware (see below)
    maid --memory-safe off-flagged run ...  also on flagged samples
    MAID_MEMORY_SAFE=off                    the same default from the environment
    MCP: "memory_safe": "off"               (the MCP client cannot confirm: it needs `maid grant memory-safe-off`)

Turning it off is a user-only action (authority.py): a code typed on the terminal or a grant, so a
model or text inside a sample cannot turn it off. Every run with it off prints WARNING below.

The risky-software switch, applied here too: a crafted sample that exploits a C parser runs code
as you. That is the same harm as running the sample, so when maid's risk checks flag a sample
(risk.deny_reasons: known malware hash, a malware pool folder, a repository download name,
anti-analysis checks, a hidden payload), `off` keeps the memory-safe paths for it and says why;
only `off-flagged` lets these backends read it. Do that inside a VM.

A backend that is not installed is skipped with a note; nothing else changes. With the switch on
(the default) nothing in this package imports any of them (tests/test_memory_safety.py).
"""

from __future__ import annotations

import json
import os
import sys
from importlib import metadata, util

ENV = "MAID_MEMORY_SAFE_STATE"  # internal: set by cli/mcp after the user confirmed; --procs workers inherit it
PROOF_ENV = "MAID_MEMORY_SAFE_PROOF"  # says that this user confirmed it, and in which process (settle)
USER_ENV = "MAID_MEMORY_SAFE"  # the user's default for --memory-safe (still needs the confirmation)
MODES = ("on", "off", "off-flagged")
ACTION = "memory-safe-off"

WARNING = ("WARNING: memory safety is OFF for this run. maid is aimed to be memory safe, but this mode can "
           "render it unsafe for analysis purposes: C and C++ code ({names}) will parse the sample's bytes, and a "
           "sample crafted to exploit one of them could run code as you. Analyse untrusted samples this way only "
           "inside a VM you can throw away.")

# name -> (import name, pip distribution, what maid uses it for)
BACKENDS: dict[str, tuple[str, str, str]] = {
    "capstone": ("capstone", "capstone", "second disassembly to cross-check iced-x86 (maid xcheck)"),
    "lief": ("lief", "lief", "second parse of headers, sections and imports (maid xcheck)"),
    "rizin": ("rzpipe", "rzpipe", "second function list from rizin (maid xcheck; needs the rizin program)"),
    "angr": ("angr", "angr", "second function list from angr's CFGFast (maid xcheck)"),
    "unicorn": ("unicorn", "unicorn", "emulation past instructions maid's interpreter does not model (--emulate)"),
    "z3": ("z3", "z3-solver", "SMT proofs and counterexamples for the symbolic claim checks"),
}

_warned = False


def mode() -> str:
    m = os.environ.get(ENV, "on").strip().lower()
    return m if m in MODES else "on"


def enabled() -> bool:
    """True when the user turned memory safety off for this run."""
    return mode() != "on"


def installed(name: str) -> str | None:
    """The installed version of a backend, or None; never imports it."""
    mod, dist, _ = BACKENDS[name]
    if util.find_spec(mod) is None:
        return None
    try:
        return metadata.version(dist)
    except metadata.PackageNotFoundError:
        return "installed"


def available() -> list[str]:
    return [n for n in BACKENDS if installed(n)]


def turn_off(how: str, detail: str, terminal=None, for_: str | None = None) -> None:
    """Ask the user (code or grant) and switch memory safety off for this process and its workers."""
    if how not in MODES[1:]:
        raise ValueError(f"memory-safe mode {how!r}: use one of {', '.join(MODES)}")
    from .. import confine
    from ..authority import require_user, sign_record
    require_user(ACTION, detail, terminal, for_)
    os.environ[ENV] = how
    if not confine.inside():  # the key that signs stays outside the fence, where a new process asks its supervisor
        os.environ[PROOF_ENV] = json.dumps(sign_record({"memory_safe": how, "pid": os.getpid()}))
    warn()


def turn_on() -> None:
    os.environ.pop(ENV, None)
    os.environ.pop(PROOF_ENV, None)


def settle(told: str | None = None) -> None:
    """At start-up: drop a memory-safe state that nobody confirmed. ENV is inherited, so one left in a
    shell's environment used to turn safety off without a question or a warning (review 4, S9). It counts
    when the supervisor of a confined process says the same (told), or with a record that this process
    or the one that started it (a --procs worker's) made when the user confirmed."""
    how = os.environ.get(ENV)
    if how is None:
        return
    if told is not None:
        ok = how == told
    else:
        from ..authority import check_record
        try:
            rec = check_record(json.loads(os.environ.get(PROOF_ENV) or "null")) or {}
        except (ValueError, RecursionError):
            rec = {}
        ok = rec.get("memory_safe") == how and rec.get("pid") in (os.getpid(), os.getppid())
    if not ok:
        turn_on()


def warn(stream=None) -> str:
    """Print the warning (once per process) and return it."""
    global _warned
    names = ", ".join(available()) or "none installed yet"
    text = WARNING.format(names=names)
    if not _warned:
        print(text, file=stream or sys.stderr)
        _warned = True
    return text


_flag_cache: dict[tuple, list[str]] = {}


def apply(how: str, binary=None, stream=None, terminal=None) -> int:
    """The CLI's and MCP server's entry: turn memory safety off as asked (user confirmation), then
    back on for a sample the risk checks flag unless the mode is off-flagged. 0, or 3 when refused."""
    from ..authority import Refused
    how = (how or "on").strip().lower()
    if how == "on":
        turn_on()
        return 0
    what = f"{binary.path} (sha256 {binary.sha256[:12]})" if binary is not None else "this run"
    try:
        turn_off(how, f"let C/C++ backends ({', '.join(available()) or 'none installed'}) parse {what}", terminal)
    except Refused as e:
        print(f"maid: {e}", file=stream or sys.stderr)
        return 3
    if binary is not None:
        why = blocked(binary)
        if why:
            turn_on()
            print("maid: memory safety stays ON for this sample: " + "; ".join(why) + ". Only `--memory-safe "
                  "off-flagged` lets C/C++ code parse a flagged sample; do that inside a VM.",
                  file=stream or sys.stderr)
    return 0


def blocked(binary) -> list[str]:
    """Why the backends may not read this sample in mode `off` (empty: they may)."""
    if mode() == "off-flagged":
        return []
    sha = (binary.sha256, getattr(binary, "path", ""))  # the path is a signal too (a malware pool, a hash name)
    if sha not in _flag_cache:
        from ..risk import deny_reasons
        reasons = deny_reasons(binary)
        # deny_reasons also refuses files not on disk; for parsing that is not a malware sign on its own
        _flag_cache[sha] = [r for r in reasons if not r.startswith("it is not a file on disk")]
    return _flag_cache[sha]


def load(name: str, binary=None):
    """Import a backend, or return None (memory safety on, not installed, or the sample is flagged).
    The only place in maid that imports a C/C++ backend."""
    if not enabled() or name not in BACKENDS or not installed(name):
        return None
    if binary is not None and blocked(binary):
        return None
    import importlib
    return importlib.import_module(BACKENDS[name][0])


def status(binary=None) -> dict:
    """What a run or report states: the mode, which backends are installed, and any block."""
    out = {"memory_safe": mode(), "backends": {n: installed(n) for n in BACKENDS}}
    if enabled():
        out["warning"] = WARNING.format(names=", ".join(available()) or "none installed yet")
        if binary is not None:
            out["blocked"] = blocked(binary)
    return out
