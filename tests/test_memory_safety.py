"""Memory safety is a project requirement: our code is Python, and every dependency that touches
untrusted bytes is pure Python or Rust. These checks stop a C parser or raw-memory API sneaking in."""

import ast
import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "maid"
ALLOWED_DEPS = {"pyelftools", "pefile", "iced-x86", "requests"}  # pure Python, or Rust (iced-x86)
FORBIDDEN_IMPORTS = {"ctypes", "cffi", "capstone", "lief", "r2pipe", "rzpipe", "mmap", "pickle", "marshal",
                     "unicorn", "angr", "z3", "pyvex", "claripy", "cle", "archinfo"}
# The optional C/C++ backends live in src/maid/unsafe/ and nowhere else, imported inside functions
# only, and only with --memory-safe off (docs/DECISIONS.md). These checks exempt that folder from
# the backend names and test it separately below.
UNSAFE_DIR = SRC / "unsafe"
BACKEND_IMPORTS = {"capstone", "lief", "rzpipe", "unicorn", "angr", "z3"}


def _exempt(f, top: str) -> bool:
    return top in BACKEND_IMPORTS and UNSAFE_DIR in f.parents


def test_no_unsafe_imports():
    for f in SRC.rglob("*.py"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            bad = {n for n in set(names) & FORBIDDEN_IMPORTS if not _exempt(f, n)}
            assert not bad, f"{f.name} imports {bad}"


# serve.py starts the user's own llama-server (an argv list, never a shell) and never sees the
# binary under analysis; procs.py starts only `python -m maid worker` (R5). Nothing else in maid
# may start a process.
LAUNCHERS = {"serve.py", "procs.py"}


def test_no_eval_exec_or_subprocess():
    for f in SRC.rglob("*.py"):
        tree = ast.parse(f.read_text())
        if f.name in LAUNCHERS:
            assert "shell=True" not in f.read_text() and "os.system" not in f.read_text()
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, f"{f.name} calls {node.func.id}"
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mod = node.module if isinstance(node, ast.ImportFrom) else node.names[0].name
                assert mod not in {"subprocess", "os.system"}, f"{f.name} imports {mod}"


def test_dependencies_are_memory_safe():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    names = {d.split(">")[0].split("=")[0].split("<")[0].strip().lower() for d in deps}
    assert names <= ALLOWED_DEPS, names - ALLOWED_DEPS


def test_procs_starts_only_maid_workers():
    import sys

    import pytest

    from maid import procs
    for argv in (["/bin/sh", "-c", "true"], [sys.executable, "-c", "print(1)"], [sys.executable, "-m", "maid", "run"]):
        with pytest.raises(ValueError):
            procs.start(argv)


# The review at 2fccb41 (T4): the checks above read src/maid only. maidhost (the sandbox host) and
# maidmlx (the MLX server) ship in the same wheel, and a process can also be started with os.fork,
# os.exec*, os.posix_spawn*, os.spawn*, os.popen, pty.spawn or multiprocessing, not only subprocess.
PACKAGES = [ROOT / "src" / p for p in ("maid", "maidhost", "maidmlx")]
STARTS_PROCESSES = {"maid/serve.py", "maid/procs.py", "maidhost/launch.py"}  # argv lists only, never a shell
OS_LAUNCH = ("fork", "forkpty", "system", "popen", "posix_spawn", "posix_spawnp", "execv", "execve", "execl",
             "execle", "execlp", "execlpe", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
             "spawnv", "spawnve", "spawnvp", "spawnvpe", "startfile")
# (maidmlx imports MLX and llguidance, the model server's runtime like llama-server's, inside functions;
# maid itself never imports them: tests/test_mlx.py)


def _files():
    for pkg in PACKAGES:
        for f in pkg.rglob("*.py"):
            yield pkg.name, f"{pkg.name}/{f.relative_to(pkg).as_posix()}", ast.parse(f.read_text())


def test_every_package_is_checked_for_unsafe_imports_and_process_launches():
    seen = set()
    for pkg, rel, tree in _files():
        seen.add(pkg)
        pkg_root = ROOT / "src" / pkg
        launches = rel in STARTS_PROCESSES
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                mods = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for m in mods:
                top = m.split(".")[0]
                assert top not in FORBIDDEN_IMPORTS or _exempt(pkg_root / rel.split("/", 1)[1], top), \
                    f"{rel} imports {m}"
                if not launches:
                    assert top not in {"subprocess", "multiprocessing", "pty"} and m not in {
                        f"os.{n}" for n in OS_LAUNCH}, f"{rel} imports {m}: only {sorted(STARTS_PROCESSES)} start processes"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, f"{rel} calls {node.func.id}"
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os"
                    and node.attr in OS_LAUNCH):
                assert launches and node.attr not in ("system", "popen"), f"{rel} uses os.{node.attr}"
    assert seen == {"maid", "maidhost", "maidmlx"}


# --------------------------------------------------------------------- the memory-safe switch
def test_unsafe_backends_are_imported_only_inside_functions():
    """A module-level import would load C/C++ code whenever maid starts, switch or no switch."""
    for f in UNSAFE_DIR.rglob("*.py"):
        tree = ast.parse(f.read_text())
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                assert not {m.split(".")[0] for m in mods} & BACKEND_IMPORTS, f"{f.name}: module-level {mods}"


def test_unsafe_extras_are_optional():
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    extra = {d.split(">")[0].split("=")[0].strip().lower() for d in py["optional-dependencies"]["unsafe"]}
    assert extra == {"capstone", "lief", "rzpipe", "unicorn", "z3-solver", "angr"}
    assert not extra & {d.split(">")[0].strip().lower() for d in py["dependencies"]}


def test_default_mode_loads_no_backend(tmp_path, monkeypatch, elf_pair):
    """With the switch on (the default), a whole heuristic run, the symbolic checks and emulation
    included, leaves every C/C++ backend unimported, installed or not."""
    import subprocess
    import sys
    import textwrap
    monkeypatch.delenv("MAID_MEMORY_SAFE_STATE", raising=False)
    monkeypatch.delenv("MAID_MEMORY_SAFE", raising=False)
    exe = sys.executable
    code = textwrap.dedent(f"""
        import sys
        from maid import symex as sx, unsafe
        from maid.cli import main
        assert not unsafe.enabled() and unsafe.load("z3") is None and unsafe.load("unicorn") is None
        x = sx.S("rdi0", 32)
        sx.always(sx.cmp("ne", sx.shift("lshr", x, sx.C(8, 32)), sx.C(2, 32)))
        rc = main(["run", {elf_pair[1]!r}, "--out", {str(tmp_path / "out")!r}, "--db", {str(tmp_path / "m.db")!r},
                   "--quiet", "--timeout", "60"])
        from maid import emulate, tools
        from maid.binary import open_binary
        from maid.inventory import inventory
        b = open_binary({elf_pair[1]!r})
        f = [i for i in inventory(b) if i.kind == "func"][-1]
        r = emulate.run_from(b, f.lo, f.hi)
        r.reached, r.reason = False, "movaps at 0x1 is not modelled"
        assert tools._unicorn_retry(b, r, f.lo, f.hi) is None
        loaded = sorted({{m.split(".")[0] for m in sys.modules}} & set({sorted(BACKEND_IMPORTS)!r}))
        print("LOADED", loaded)
        assert not loaded, loaded
    """)
    r = subprocess.run([exe, "-c", code], capture_output=True, text=True, timeout=300,
                       env={k: v for k, v in __import__("os").environ.items() if not k.startswith("MAID_MEMORY_SAFE")})
    assert "LOADED []" in r.stdout, r.stdout[-2000:] + r.stderr[-2000:]


def test_memory_safe_off_needs_the_user(monkeypatch):
    from maid import authority, unsafe
    monkeypatch.delenv("MAID_MEMORY_SAFE_STATE", raising=False)
    import pytest
    with pytest.raises(authority.Refused):
        unsafe.turn_off("off", "test", authority.NoTerminal())
    assert not unsafe.enabled()
