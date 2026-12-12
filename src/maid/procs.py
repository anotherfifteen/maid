"""maid's own worker processes (`maid run --procs`, R5): the one place besides serve.py that starts
a process. It starts only `python -m maid ... worker ...` with this interpreter, as an argv list
(never a shell); the sample is never executed, only read by the worker like any other. `maid gui`
starts whole runs here too (start_gui_run), under the same rule.
"""

from __future__ import annotations

import signal
import subprocess
import sys


def start(argv: list[str]) -> subprocess.Popen:
    if argv[:3] != [sys.executable, "-m", "maid"] or "worker" not in argv[3:]:
        raise ValueError(f"not a maid worker command: {argv[:5]}")
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


GUI_RUN_FLAGS = frozenset({"--out", "--db", "--resume", "--model", "--endpoint", "--model-name", "--agents", "--judge",
                           "--symbolic", "--limits", "--max-memory"})


def start_gui_run(argv: list[str], log_path: str) -> subprocess.Popen:
    """A run started from `maid gui`: only `python -m maid [--max-memory N] run FILE ...` with the
    flags the page may set, as an argv list. It goes through maid's normal entry point, so it is
    confined like a run typed in a terminal (docs/CONFINE.md), and it has no terminal, so anything
    that needs the user's confirmation (hosted providers, --no-risky, memory safety off) is refused
    there. Its own session: closing the interface does not stop the run."""
    if argv[:3] != [sys.executable, "-m", "maid"] or "run" not in argv[3:6]:
        raise ValueError(f"not a maid run command: {argv[:6]}")
    at = argv.index("run", 3)
    head, tail = argv[3:at], argv[at + 2:]
    if head and (len(head) != 2 or head[0] != "--max-memory" or not head[1].replace(".", "", 1).isdigit()):
        raise ValueError(f"not a maid run command: {argv[:6]}")
    if len(argv) < at + 2 or argv[at + 1].startswith("-"):
        raise ValueError("a run needs the file to read")
    flags = {a for a in tail if a.startswith("-")}
    if not flags <= GUI_RUN_FLAGS:
        raise ValueError(f"a flag the interface may not set: {sorted(flags - GUI_RUN_FLAGS)}")
    log = open(log_path, "ab")
    try:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
    finally:
        log.close()


def stop_gui_run(p: subprocess.Popen, wait: float = 15.0) -> None:
    """SIGINT to the run's whole session (it stops and keeps its board), then SIGKILL."""
    import os
    for sig in (signal.SIGINT, signal.SIGKILL):
        if p.poll() is not None:
            return
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            p.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            continue


def stop(procs: list[subprocess.Popen], wait: float = 10.0) -> None:
    """SIGINT first (the worker stops and closes its database), then kill."""
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    for p in procs:
        try:
            p.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def start_ingester(bundle: str) -> subprocess.Popen:
    """The confined child that parses a sandbox results bundle (sandbox/ingest.py). Fixed argv: this
    interpreter in isolated mode (-I: no user site, no PYTHON* variables, script directory not on the
    path), maid's own ingest-child entry, the bundle path. stdin is closed; stdout carries its JSON."""
    import os
    if not os.path.isabs(bundle) or "\0" in bundle:
        raise ValueError("the bundle path must be absolute")
    argv = [sys.executable, "-I", "-m", "maid.sandbox.ingest", bundle]
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, close_fds=True,
                            cwd="/", start_new_session=True)


COMPILERS = frozenset({"rustc", "gcc", "g++", "cc", "c++", "clang", "clang++"})


def compile_pack(argv: list[str], cwd: str, timeout: float = 600.0) -> tuple[int, str]:
    """A compiler run for a knowledge-base library pack (kbpack.py): maid's own driver source,
    never the sample. argv is a list (no shell) whose program is one of COMPILERS. Returns
    (exit code, output); a compiler that is not installed is exit code 127."""
    import os
    if not argv or os.path.basename(argv[0]) not in COMPILERS:
        raise ValueError(f"not a compiler: {argv[:1]}")
    try:
        p = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout)
    except FileNotFoundError:
        return 127, f"{argv[0]}: not installed"
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]}: timed out after {timeout:.0f}s"
    return p.returncode, (p.stdout + p.stderr)[-4000:]


# ---------------------------------------------------------------------------------------------------
# Confined trusted runs (trace.py, docs/TRACE.md). The only place maid runs a program it analyses, and
# only after risk.decide() said yes: the user marked this exact file (by sha256) as trusted, the risky
# switch is off for this run, and no malware signal matched. The program runs under gdb, both inside:
#   - util-linux `unshare`: new user, network, PID and mount namespaces with a fresh /proc. No network
#     interface but a downed loopback (the tracer checks this before it starts the program and stops if
#     not), and gdb is PID 1's only child: when the run ends or is killed, everything it started dies;
#   - limits: address space, CPU seconds, file size, open files, no core dumps;
#   - an empty environment (the tracer resets the program's), a fresh temporary directory as working
#     directory and HOME, stdin from a file or /dev/null;
#   - a wall-clock timeout, after which the whole process group is killed.
# Fail closed: no unshare, or namespaces this host refuses, and nothing runs.

TRACE_EXIT_NO_CONFINEMENT = 125
CONFINE = ["--user", "--map-current-user", "--net", "--pid", "--fork", "--mount-proc", "--kill-child"]


def _limits(mem: int, cpu: int, fsize: int) -> None:  # runs in the child, between fork and exec
    import os
    import resource
    try:
        for lim, v in ((resource.RLIMIT_AS, mem), (resource.RLIMIT_CPU, cpu), (resource.RLIMIT_FSIZE, fsize),
                       (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 256)):
            resource.setrlimit(lim, (v, v))
    except BaseException:  # noqa: BLE001  no limits, no run
        os._exit(TRACE_EXIT_NO_CONFINEMENT)


def run_trace(unshare: str, gdb: str, script: str, program: str, args: list[str], spec: str, workdir: str,
              stdin: str | None, timeout: float, mem: int, fsize: int = 64 << 20) -> tuple[int | None, str]:
    """gdb, confined as above, running maid's tracer script on `program` (a copy inside workdir).
    Returns (the exit code, None on timeout; the last 4 KB of gdb's and the program's output)."""
    import os
    from importlib.resources import files
    ours = os.path.realpath(str(files("maid") / "data" / "gdbtrace.py"))
    if os.path.basename(gdb) != "gdb" or not os.path.isabs(gdb):
        raise ValueError(f"not gdb: {gdb}")
    if os.path.basename(unshare) != "unshare" or not os.path.isabs(unshare):
        raise ValueError(f"not unshare: {unshare}")
    if os.path.realpath(script) != ours:
        raise ValueError("not maid's tracer script")
    wd = os.path.realpath(workdir)
    for p in (program, spec) + ((stdin,) if stdin else ()):
        if not os.path.realpath(p).startswith(wd + os.sep):
            raise ValueError(f"{p} is not inside the run's working directory")
    if any("\0" in a for a in args):
        raise ValueError("an argument holds a NUL byte")
    argv = [unshare, *CONFINE, "--", gdb, "-nx", "-nh", "-batch", "-q", "-iex", "set auto-load off",
            "-iex", "set debuginfod enabled off", "-x", ours, "--args", program, *args]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": wd, "MAID_TRACE_SPEC": spec}
    log = os.path.join(wd, "gdb.out")
    cpu = int(timeout) + 10
    with open(stdin or os.devnull, "rb") as fin, open(log, "wb") as fout:
        p = subprocess.Popen(argv, stdin=fin, stdout=fout, stderr=subprocess.STDOUT, env=env, cwd=wd,
                             close_fds=True, start_new_session=True,
                             preexec_fn=lambda: _limits(mem, cpu, fsize))
        try:
            code = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = None
            try:
                os.killpg(p.pid, signal.SIGKILL)  # unshare dies; --kill-child and PID 1 take the rest
            except OSError:
                pass
            p.wait()
    with open(log, "rb") as f:
        f.seek(max(0, os.path.getsize(log) - 4096))
        return code, f.read().decode("utf-8", "replace")


# ---------------------------------------------------------------------------------------------------
# The confined analysis (confine.py, docs/CONFINE.md): `python -s -m maid ...` inside bubblewrap
# (Linux) or sandbox-exec (macOS), optionally inside a systemd user scope with a hard memory cap.

CONFINE_SETUP_FAILED = -1000
CGROUP_SETUP_FAILED = -1001
# what systemd-run needs to reach the user's systemd; given to it, never to the confined process
SESSION_VARS = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")


def _session_env() -> dict[str, str]:
    import os
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    env.update({k: os.environ[k] for k in SESSION_VARS if os.environ.get(k)})
    return env
CONFINERS = frozenset({"bwrap", "sandbox-exec"})


def cgroup_wrapper(gib: float) -> list[str]:
    """`systemd-run --user --scope` with a memory and task cap, if the user's systemd answers; else []."""
    import os
    import shutil
    if os.environ.get("MAID_CONFINE_CGROUP") == "0" or gib <= 0:
        return []
    sr = shutil.which("systemd-run")
    if not sr:
        return []
    base = [sr, "--user", "--scope", "--quiet", "--collect"]
    try:
        # the same environment the real run gives systemd-run (run_confined), not maid's whole one
        ok = subprocess.run([*base, "/bin/true"], stdin=subprocess.DEVNULL, capture_output=True,
                            env=_session_env(), timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    if not ok:
        return []
    mb = int((gib + 1) * 1024)
    return [*base, "-p", f"MemoryMax={mb}M", "-p", "MemorySwapMax=0", "-p", "TasksMax=512"]


def _confined_limits() -> None:  # between fork and exec: no core dumps, bounded open files
    import os
    import resource
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        n = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (n, n))
    except BaseException:  # noqa: BLE001  no limits, no run
        os._exit(125)


def run_confined(argv: list[str], env: dict[str, str], cwd: str, pass_fd: int | None, stdin_ok: bool,
                 wrapper: list[str] | None, quiet: bool = False) -> int:
    """Start a confiner (bwrap or sandbox-exec, absolute path) running this interpreter with maid, wait
    for it, pass Ctrl-C on. Returns the exit code, or CGROUP_SETUP_FAILED (systemd-run in front of it) /
    CONFINE_SETUP_FAILED if bwrap never started the
    child (its JSON status pipe stayed empty)."""
    import json
    import os
    tool = argv[0]
    if not os.path.isabs(tool) or os.path.basename(tool) not in CONFINERS:
        raise ValueError(f"not a confiner: {tool}")
    if sys.executable not in argv:
        raise ValueError("the confined program is not this interpreter")
    i = argv.index(sys.executable)
    if not (argv[i + 1:i + 4] == ["-s", "-m", "maid"] or (argv[i + 1:i + 3] == ["-s", "-c"] and argv[i + 3] == "pass")):
        raise ValueError("the confined program is not maid")
    if wrapper and os.path.basename(wrapper[0]) != "systemd-run":
        raise ValueError("not systemd-run")
    fds: list[int] = [pass_fd] if pass_fd is not None else []
    r = w = None
    if wrapper:  # systemd-run needs the session bus; the confined process must not see it
        env = {**env, **{k: v for k, v in _session_env().items() if k in SESSION_VARS}}
    if os.path.basename(tool) == "bwrap":
        r, w = os.pipe()
        fds.append(w)
        unset = [x for k in SESSION_VARS for x in ("--unsetenv", k)]
        argv = [tool, "--json-status-fd", str(w), *unset, *argv[1:]]
    out = subprocess.DEVNULL if quiet else None
    p = subprocess.Popen([*(wrapper or []), *argv], env=env, cwd=cwd, pass_fds=fds, close_fds=True,
                         stdin=None if stdin_ok else subprocess.DEVNULL, stdout=out, stderr=out,
                         preexec_fn=_confined_limits)
    if w is not None:
        os.close(w)
    started = r is None
    try:
        while True:
            try:
                code = p.wait()
                break
            except KeyboardInterrupt:  # the child has its own session: pass Ctrl-C on, then wait
                p.send_signal(signal.SIGINT)
    finally:
        if r is not None:
            with os.fdopen(r, "rb") as f:
                for line in f.read(1 << 16).splitlines():
                    try:
                        started = started or "child-pid" in json.loads(line)
                    except ValueError:
                        pass
    if started:
        return code
    return CGROUP_SETUP_FAILED if wrapper else CONFINE_SETUP_FAILED
