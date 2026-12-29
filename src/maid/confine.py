"""OS-level confinement of maid's normal analysis (docs/CONFINE.md).

Every command that reads sample bytes (or a database a confined run wrote) runs in a second maid
process that the operating system fences in, on by default. The first process stays outside as a
small supervisor that never parses the sample. It holds what the analysis must not: the terminal,
the grant key and audit log, saved API keys, the network. The confined process gets:

  Linux (bubblewrap): new user, PID, IPC, UTS, cgroup and network namespaces (no interface but its
  own loopback); a filesystem view of only the system and Python directories (read-only), the input
  files named on the command line (read-only) and the output folder (read-write), with an empty HOME
  and /tmp; all capabilities dropped; no controlling terminal (a new session: no TIOCSTI); a seccomp
  filter that refuses kernel-attack-surface syscalls (ptrace, mount, bpf, io_uring, userfaultfd,
  keyctl, perf_event_open, new namespaces, ...); resource limits; and, where the user's systemd
  allows it, a cgroup with a hard memory cap and a task cap.

  macOS (sandbox-exec): a deny-by-default profile with the same file view, no network but the
  supervisor's relay ports, no process execution except Python itself.

The model server is reached through the supervisor: a relay per endpoint (supervisor side: relay.py,
which forwards only the requests maid makes and adds the API key; confined side: a loopback listener on
the endpoint's own port). User-only actions (authority.py) are asked of the supervisor over a second socket, which
shows the prompt on its terminal and keeps the audit log. If confinement cannot be set up, nothing
runs: `--no-confine` (or MAID_NO_CONFINE=1) runs unconfined, with a warning.

No ctypes (tests/test_memory_safety.py): Landlock is not used; the mount namespace is the file
fence. The seccomp program is built here as plain bytes and handed to bubblewrap.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import stat
import struct
import sys
import tempfile
import threading
from collections import deque
from urllib.parse import urlsplit

from . import relay

ENV_INSIDE = "MAID_CONFINED"  # set in the confined process: {"relays": [...], "broker": path, ...}
ENV_OFF = "MAID_NO_CONFINE"

# commands that never read sample bytes, or have their own confinement (sandbox ingest, serve's caps)
UNCONFINED = frozenset({"serve", "trust", "grant", "audit", "doctor", "sandbox", "login", "logout", "frontier",
                        "connect"})
# the `maid trust` actions that parse the file; add, list and remove hash it or read the list
TRUST_READS = frozenset({"check", "signals"})
# argparse destinations the confined process may write (a folder, or the folder of a file)
WRITE_DESTS = frozenset({"out", "db", "runs", "record_dir", "json"})
# the commands that teach the knowledge base, and those that only look things up in it
KB_WRITERS = frozenset({"kb", "feedback"})
KB_READERS = frozenset({"run", "worker", "bench", "eval", "compare-agents", "diff"})
# destinations whose value is a word, never a path: a folder of that name here is not an input
WORD_DESTS = frozenset({"cmd", "action", "provider", "judge_provider", "synth_provider", "model", "model_name",
                        "judge_model_name", "synth_model_name", "fallback_model_name", "judge", "effort", "agents",
                        "memory_safe", "symbolic", "judge_style", "trace_evidence", "values", "facts",
                        "name", "role", "note", "claims", "verdict", "label", "contracts", "function",
                        "option_paths", "program_report"})
# commands that run a trusted program under gdb + unshare: nested namespaces and ptrace stay allowed
TRACING = frozenset({"trace"})
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
TMP_BYTES = 1 << 30  # /tmp in the fence
MAX_REQUESTS = 64  # open at once on one relay
last_budget: relay.Budget | None = None  # what the last launch() in this process spent (maid frontier reads it)
OFF_WARNING = ("maid: WARNING: --no-confine: the analysis runs as you, with your files, network and "
               "keys in reach. A crafted sample that exploits a parser bug would own this account. Use it "
               "only for files you trust, or inside a disposable VM (docs/CONFINE.md).")


class ConfineError(Exception):
    """Confinement could not be set up; the message says what to do."""


def wanted(args) -> bool:
    if os.environ.get(ENV_INSIDE):
        return False
    cmd = getattr(args, "cmd", None)
    if cmd in UNCONFINED and not (cmd == "trust" and getattr(args, "action", None) in TRUST_READS):
        return False
    if getattr(args, "no_confine", False) or os.environ.get(ENV_OFF) == "1":
        print(OFF_WARNING, file=sys.stderr)
        return False
    return True


def tracing(args) -> bool:
    """May this run start the program (gdb, nested namespaces), so that the fence must leave those calls
    open? Only when the switch is off and the user trusts this exact file: `--no-risky` alone, on a file
    nobody vouched for, keeps the full filter. The file is hashed here, not parsed."""
    if args.cmd != "trust" and getattr(args, "risky", True) is not False:
        return False
    # where each command names what it runs; `bench` takes a folder of samples, so it is not here
    names = {"trust": ("target",), "eval": ("stripped",), "compare-agents": ("stripped",), "diff": ("old", "new")}
    paths = [p for n in names.get(args.cmd, ("binary",)) if isinstance(p := getattr(args, n, None), str)]
    from . import risk
    try:
        if args.cmd == "diff":  # a finished run's database is compared, not run
            paths = [p for p in paths if not _is_db(p)]
        shas = [risk.file_sha256(p) for p in paths]
    except OSError:
        return False
    return bool(shas) and all(risk.trusted(s) is not None and risk.known_malware(s) is None for s in shas)


def _is_db(path: str) -> bool:
    with open(path, "rb") as f:
        return f.read(16) == b"SQLite format 3\0"


# ---------------------------------------------------------------------------------------------------
# What the confined process may see


# System folders: an ordinary run's output is never there, and what is there the system put there.
SYSTEM_DIRS = ("/usr", "/etc", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/boot", "/dev", "/proc", "/sys", "/nix",
               "/opt/homebrew", "/home/linuxbrew", "/System", "/Library", "/private/etc")
# Folders of the home folder that hold programs. Hidden ones (settings, keys, start-up files) are refused too.
HOME_DIRS = ("bin", "Library")
HOME_OK = (".cache", ".local/share/maid", ".maid")  # hidden folders with room for a run's output below them


def _within(p: str, folder: str) -> bool:
    return p == folder or p.startswith(folder.rstrip(os.sep) + os.sep)


def _homes() -> set[str]:
    h = os.path.expanduser("~")
    return {os.path.normpath(h), os.path.realpath(h)}


def _own_dirs() -> list[str]:
    """maid's state (grant key, trust list, audit log) and saved keys: never written by an analysis."""
    from .credentials import config_dir
    state = os.environ.get("MAID_STATE_DIR") or os.path.join(
        os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "maid")
    return [os.path.realpath(state), os.path.realpath(config_dir())]


def _off_limits(p: str) -> str | None:
    """Why an analysis never gets write access to this folder, or None."""
    if _holds_home(p):
        return "holds your home folder"
    if any(_within(p, d) for d in SYSTEM_DIRS):
        return "is a system folder"
    for d in _own_dirs():
        if _within(p, d) or _within(d, p):
            return "holds maid's own keys and records"
    for home in _homes():
        if not _within(p, home):
            continue
        rel = os.path.relpath(p, home)
        if any(rel != ok and _within(rel, ok) or rel == ok and ok != ".cache" for ok in HOME_OK) \
                or rel.split(os.sep)[0].startswith(".maid"):
            return None
        if rel.startswith(".") or any(_within(rel, d) for d in HOME_DIRS):
            return "is where programs keep their settings, keys or start-up files"
    return None


def _trusted_link(folder: str, st: os.stat_result) -> bool:
    """May maid follow a symbolic link that sits in this folder? A confined analysis can leave links in
    the folders it could write, so only where none ever could, or where another user made it (root)."""
    return (st.st_uid == 0 and os.geteuid() != 0) or _off_limits(folder) is not None


def resolve(path: str) -> str:
    """The real path of a file or folder named on the command line. Refuses a link that an earlier
    confined analysis could have planted in its output folder: followed out here, where maid can reach
    everything, `out/maid.db -> ~/.config/...` would hand the next analysis that folder. A link whose
    target lies beside or below it gives nothing away and is followed."""
    path = os.path.expanduser(path)
    cur = os.sep if os.path.isabs(path) else os.path.realpath(os.getcwd())
    parts, links = deque(path.split(os.sep)), []
    while parts:
        c = parts.popleft()
        if c in ("", "."):
            continue
        if c == "..":
            cur = os.path.dirname(cur)
            continue
        here = os.path.join(cur, c)
        try:
            st = os.lstat(here)
        except OSError:  # not there (yet), so not a link either
            cur = here
            continue
        if not stat.S_ISLNK(st.st_mode):
            cur = here
            continue
        if len(links) >= 40:
            raise ConfineError(f"{path} goes through too many symbolic links")
        links.append((here, cur, _trusted_link(cur, st)))
        to = os.readlink(here)
        if os.path.isabs(to):
            cur = os.sep
        parts.extendleft(reversed(to.split(os.sep)))
    for here, folder, trusted in links:
        if not trusted and not _within(cur, folder):
            raise ConfineError(f"{here} is a symbolic link to {cur}. An earlier analysis could have left it there to "
                               "reach that place, so maid does not follow it. If the link is yours, name "
                               f"{cur} itself; if not, delete the link.")
    return cur


def mcp_roots() -> list[str]:
    """The folders `maid mcp` may open programs from: $MAID_MCP_ROOTS (or its older name, $MAID_ROOTS)."""
    v = os.environ.get("MAID_MCP_ROOTS") or os.environ.get("MAID_ROOTS") or ""
    return [os.path.realpath(os.path.expanduser(r)) for r in v.split(os.pathsep) if r]


def _paths(args) -> tuple[list[str], list[str]]:
    """(read-only paths, read-write folders) from the parsed command line."""
    ro, rw = [], []
    for dest, v in sorted(vars(args).items()):
        if dest in WORD_DESTS or dest == "kb":  # the knowledge base: below
            continue
        vals = v if isinstance(v, list) else [v]
        for x in vals:
            if not isinstance(x, str) or not x or "://" in x or "\0" in x:
                continue
            if dest in WRITE_DESTS:
                p = resolve(x)
                folder = p if (os.path.isdir(p) or dest in ("out", "record_dir") and not os.path.splitext(p)[1]) \
                    else os.path.dirname(p)
                rw.append(folder)
            elif os.path.exists(os.path.expanduser(x)):
                p = resolve(x)
                if _holds_home(p):
                    raise ConfineError(f"the analysis would see all of {p}, which holds your home folder. Name the "
                                       "file, or a folder of its own.")
                ro.append(p)
    from .risk import _hash_lists, _pools  # the malware signals deny_reasons reads (memory-safe, trace)
    ro += [os.path.realpath(p) for p in [*_hash_lists(), *_pools()] if os.path.exists(p)]
    if args.cmd == "mcp":  # the client names binaries at run time: give it the roots the user chose
        roots = mcp_roots()
        for r in roots or [os.path.realpath(os.getcwd())]:
            if _holds_home(r):
                raise ConfineError(("$MAID_MCP_ROOTS names " if roots else "maid mcp was started in ") + r +
                                   ", which holds your home folder: the server would see all of it. Set MAID_MCP_ROOTS "
                                   "to the folders with the programs to analyse, separated by " + os.pathsep)
            if os.path.isdir(r):
                ro.append(r)
        from .mcp_server import _home
        rw.append(resolve(_home()))
    if args.cmd in KB_WRITERS or args.cmd in KB_READERS:
        from .kb import OFF as KB_OFF, path as kb_path
        named = getattr(args, "kb", None) or kb_path()
        kb = resolve(named) if named and named != KB_OFF else ""
        if kb and args.cmd in KB_WRITERS:
            rw.append(os.path.dirname(kb))
        elif os.path.isfile(kb):  # an analysis looks functions up in it; what it writes would be believed later
            ro.append(kb)
    return _dedupe(ro), _dedupe(rw)


def _dedupe(paths: list[str]) -> list[str]:
    out: list[str] = []
    for p in sorted(set(paths), key=lambda p: (len(p), p)):  # the same order in every process
        if not any(_within(p, q) for q in out):
            out.append(p)
    return out


def _check_writable(rw: list[str]) -> None:
    for p in rw:
        why = _off_limits(p)
        if why:
            raise ConfineError(f"the analysis would get write access to {p}, which {why}. "
                               "Name an output folder of its own (--out DIR / --db DIR/maid.db).")
        os.makedirs(p, exist_ok=True)


def _keep_readonly(rw: list[str], python: list[str]) -> list[str]:
    """What stays read-only inside a writable folder: the code maid itself runs from and a git
    repository's hooks and settings, which would run outside the fence later. Only something directly in
    the folder can be held in place (a folder further down can be renamed away), so anything deeper is
    refused."""
    keep = []
    for p in rw:
        for q in python:
            if _within(p, q):
                raise ConfineError(f"the analysis would get write access to {p}, inside {q}, which Python loads code "
                                   "from. Name an output folder of its own (--out DIR / --db DIR/maid.db).")
            if _within(q, p):
                if os.path.dirname(q) != p:
                    raise ConfineError(f"the analysis would get write access to {p}, which holds the code Python runs "
                                       f"({q}). Name an output folder of its own (--out DIR / --db DIR/maid.db).")
                keep.append(q)
        if ".git" in p.split(os.sep):
            raise ConfineError(f"the analysis would get write access to {p}, inside a git repository's own folder")
        git = os.path.join(p, ".git")
        if os.path.lexists(git):
            if os.path.islink(git):
                raise ConfineError(f"{git} is a symbolic link; maid cannot keep it read-only during the analysis")
            keep.append(git)
    return sorted(set(keep))


def _holds_home(p: str) -> bool:
    return any(_within(home, p) for home in _homes())


def _python_paths() -> list[str]:
    """The folders Python itself needs. The interpreter's and maid's own are required; sys.path adds the rest.
    `python -m maid` puts the working folder on sys.path: that is the user's folder, not Python's, so it
    is left out, and so is any entry that holds the home folder."""
    need = {os.path.realpath(p) for p in
            (sys.prefix, sys.base_prefix, sys.exec_prefix, os.path.dirname(os.path.realpath(sys.executable)),
             os.path.dirname(os.path.dirname(os.path.realpath(__file__)))) if os.path.exists(p)}
    for p in sorted(need):
        if _holds_home(p):
            raise ConfineError(f"Python or maid is installed in {p}, which holds your home folder, so the "
                               "analysis would see all of it. Install maid in a folder of its own (a venv).")
    cwd = os.path.realpath(os.getcwd())
    extra = {os.path.realpath(p) for p in sys.path if p and os.path.isabs(p) and os.path.exists(p)}
    return _dedupe([*need, *(p for p in extra if p != cwd and not _holds_home(p))])


def _state_files() -> list[tuple[str, str]]:
    """Read-only state the analysis needs (risk.py), mapped into an empty state folder."""
    base = os.environ.get("MAID_STATE_DIR") or os.path.join(
        os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "maid")
    return [(os.path.join(base, n), n) for n in ("trusted.json", "malware-sha256.txt")
            if os.path.isfile(os.path.join(base, n))]


# ---------------------------------------------------------------------------------------------------
# seccomp (x86-64): refuse syscalls an analysis never needs and kernel exploits love. EPERM, not kill:
# a library probing for one gets an error it can handle.

_X86_64 = 0xC000003E
_DENY_X86_64 = {
    "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "mount": 165, "umount2": 166,
    "pivot_root": 155, "swapon": 167, "swapoff": 168, "reboot": 169, "sethostname": 170,
    "setdomainname": 171, "iopl": 172, "ioperm": 173, "init_module": 175, "delete_module": 176,
    "finit_module": 313, "kexec_load": 246, "kexec_file_load": 320, "acct": 163, "quotactl": 179,
    "add_key": 248, "request_key": 249, "keyctl": 250, "bpf": 321, "perf_event_open": 298,
    "userfaultfd": 323, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "name_to_handle_at": 303, "open_by_handle_at": 304, "personality": 135, "unshare": 272, "setns": 308,
    "lookup_dcookie": 212, "kcmp": 312, "syslog": 103, "vhangup": 153, "uselib": 134,
    "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
    "mount_setattr": 442,
}
_SOCKET, _SOCKETPAIR = 41, 53
_AF_UNIX, _AF_INET, _AF_INET6, _AF_NETLINK = 1, 2, 10, 16
_TRACE_NEEDS = {"ptrace", "unshare", "mount", "process_vm_readv", "personality", "setns"}
_CLONE, _CLONE3 = 56, 435
_NS_FLAGS = 0x7E020080  # CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET|NEWTIME


def _socket_rules() -> list[tuple[int, int, int, int]]:
    """Sockets an analysis may open: Unix, TCP and UDP (the relays), and the netlink kind that lists
    interfaces. Every other family and protocol is kernel code it has no use for (many are modules that
    load on the first socket). Entered with the syscall number loaded; falls out below only for a call
    that is neither socket nor socketpair."""
    LD, JEQ, RET, ALLOW, EAFNOSUPPORT = 0x20, 0x15, 0x06, 0x7FFF0000, 0x00050061
    FAMILY, PROTOCOL = 16, 32  # where arguments 0 and 2 sit in struct seccomp_data
    rules = [  # (label, code, value, where to go if equal, where to go if not); None: the next line
        ("", JEQ, _SOCKETPAIR, None, "socket?"),
        ("", LD, FAMILY, None, None), ("", JEQ, _AF_UNIX, "allow", "refuse"),
        ("socket?", JEQ, _SOCKET, None, "end"),
        ("", LD, FAMILY, None, None), ("", JEQ, _AF_UNIX, "allow", None), ("", JEQ, _AF_INET, "ip", None),
        ("", JEQ, _AF_INET6, "ip", None), ("", JEQ, _AF_NETLINK, None, "refuse"),
        ("", LD, PROTOCOL, None, None), ("", JEQ, 0, "allow", "refuse"),  # 0: NETLINK_ROUTE
        ("ip", LD, PROTOCOL, None, None), ("", JEQ, 0, "allow", None), ("", JEQ, 6, "allow", None),
        ("", JEQ, 17, "allow", "refuse"),
        ("allow", RET, ALLOW, None, None), ("refuse", RET, EAFNOSUPPORT, None, None)]
    at = {label: i for i, (label, *_) in enumerate(rules) if label} | {"end": len(rules)}
    return [(code, at[t] - i - 1 if t else 0, at[f] - i - 1 if f else 0, value)
            for i, (_, code, value, t, f) in enumerate(rules)]


def seccomp_program(trace: bool = False) -> bytes | None:
    """A classic-BPF seccomp program, or None where maid has no syscall table (not x86-64)."""
    import platform
    if platform.machine() not in ("x86_64", "AMD64"):
        return None
    deny = sorted(nr for name, nr in _DENY_X86_64.items() if not (trace and name in _TRACE_NEEDS))
    LD_W_ABS, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06
    ALLOW, KILL, EPERM, ENOSYS = 0x7FFF0000, 0x80000000, 0x00050001, 0x00050026
    ins: list[tuple[int, int, int, int]] = [
        (LD_W_ABS, 0, 0, 4), (JEQ, 1, 0, _X86_64), (RET, 0, 0, KILL),   # other ABIs: killed
        (LD_W_ABS, 0, 0, 0), (JGE, 0, 1, 0x40000000), (RET, 0, 0, KILL),  # x32 ABI: killed
    ]
    for nr in deny:
        ins += [(JEQ, 0, 1, nr), (RET, 0, 0, EPERM)]
    if not trace:
        ins += _socket_rules()
        # clone3 hides its flags in memory a filter cannot read: ENOSYS makes libc fall back to clone
        ins += [(JEQ, 0, 1, _CLONE3), (RET, 0, 0, ENOSYS),
                (JEQ, 0, 3, _CLONE), (LD_W_ABS, 0, 0, 16), (JSET, 0, 1, _NS_FLAGS), (RET, 0, 0, EPERM)]
    ins.append((RET, 0, 0, ALLOW))
    return b"".join(struct.pack("<HBBI", *i) for i in ins)


# ---------------------------------------------------------------------------------------------------
# The command line of the confined process


def bwrap_argv(bwrap: str, ro: list[str], rw: list[str], state: list[tuple[str, str]], run_dir: str,
               cwd: str, seccomp_fd: int | None, trace: bool, keep: list[str] | None = None) -> list[str]:
    """keep: files and folders inside a writable folder that stay read-only (_keep_readonly)."""
    home = os.path.realpath(os.path.expanduser("~"))
    a = [bwrap, "--unshare-all", "--unshare-user", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
         "--hostname", "maid", "--ro-bind", "/usr", "/usr"]
    for d in ("/bin", "/sbin", "/lib", "/lib32", "/lib64"):
        if os.path.islink(d):
            a += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            a += ["--ro-bind", d, d]
    for f in ("/etc/ld.so.cache", "/etc/localtime", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd",
              "/etc/group", "/etc/alternatives"):
        if os.path.exists(f):
            a += ["--ro-bind", f, f]
    # the scratch folders live in memory: each gets a size, and the rest of the root is closed at the end
    def tmpfs(path: str, size: int) -> list[str]:
        return [*(["--size", str(size)] if sized else []), "--tmpfs", path]
    sized = _bwrap_has(bwrap, "--size")
    a += ["--dev", "/dev", *tmpfs("/dev/shm", 64 << 20), *([] if trace else ["--remount-ro", "/dev"]), "--proc", "/proc",
          *tmpfs("/tmp", TMP_BYTES), *tmpfs(home, 64 << 20), "--dir", "/run/maid/state"]
    for p in ro:
        a += ["--ro-bind", p, p]
    for p in rw:
        a += ["--bind", p, p]
    for p in keep or []:
        a += ["--ro-bind", p, p]
    for src, name in state:
        a += ["--ro-bind", src, f"/run/maid/state/{name}"]
    a += ["--bind", run_dir, "/run/maid/io", "--dir", cwd, "--chdir", cwd]
    if not trace:  # a traced program's own namespaces are built inside this view
        a += ["--remount-ro", "/"]
        a += ["--disable-userns"] if _bwrap_has(bwrap, "--disable-userns") else []
    if seccomp_fd is not None:
        a += ["--seccomp", str(seccomp_fd)]
    return a


def _bwrap_has(bwrap: str, flag: str) -> bool:
    try:
        with open(bwrap, "rb") as f:
            return flag.encode() in f.read()
    except OSError:
        return False


def _sbpl_str(p: str) -> str:
    return '"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"'


def sbpl_profile(ro: list[str], rw: list[str], state_dir: str, run_dir: str, ports: list[int],
                 keep: list[str] | None = None) -> str:
    """The macOS sandbox-exec profile: deny by default."""
    reads = ["/usr", "/System", "/Library", "/bin", "/private/etc", "/private/var/db/dyld", "/dev",
             "/opt/homebrew", "/usr/local", *ro, *rw, state_dir, run_dir]
    lines = ["(version 1)", "(deny default)", "(allow process-fork)",
             f"(allow process-exec (literal {_sbpl_str(os.path.realpath(sys.executable))}))",
             "(allow signal (target self))", "(allow sysctl-read)", "(allow file-read-metadata)",
             "(allow ipc-posix-sem)", "(allow ipc-posix-shm)",
             "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))",
             "(allow file-read* " + " ".join(f"(subpath {_sbpl_str(os.path.realpath(p))})"
                                             for p in reads if os.path.exists(p)) + ")",
             "(allow file-write* (literal \"/dev/null\") " + " ".join(
                 f"(subpath {_sbpl_str(os.path.realpath(p))})" for p in [*rw, run_dir]) + ")"]
    if keep:  # the last rule that matches decides
        lines.append("(deny file-write* " + " ".join(f"(subpath {_sbpl_str(p)})" for p in keep) + ")")
    for port in ports:
        lines.append(f"(allow network-outbound (remote ip \"localhost:{port}\"))")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------------
# Supervisor side: the model relays and the authority broker


def _bounded():
    """A threading server that answers at most MAX_REQUESTS at once and drops what comes on top, so a
    confined process cannot make the supervisor start threads without end."""
    import socketserver

    class Bounded(socketserver.ThreadingMixIn):
        daemon_threads = True

        def __init__(self, *a, **k):
            self._free = threading.BoundedSemaphore(MAX_REQUESTS)
            super().__init__(*a, **k)

        def process_request(self, request, client_address):
            if self._free.acquire(blocking=False):
                super().process_request(request, client_address)
            else:
                self.shutdown_request(request)

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._free.release()

    return Bounded


def _serve_unix(path: str, handler) -> object:
    import socketserver

    class S(_bounded(), socketserver.UnixStreamServer):
        pass

    srv = S(path, handler)
    os.chmod(path, 0o600)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _serve_tcp(handler) -> tuple[object, int]:
    import socketserver

    class S(_bounded(), socketserver.TCPServer):
        allow_reuse_address = True

    srv = S(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


CHILD_ACTIONS = frozenset({"emulate-code", "big-model-pass", "remote-endpoint", "memory-safe-off"})


def _clean(text: object, n: int = 300) -> str:
    s = str(text)[:n]
    return "".join(c if c.isprintable() else "?" for c in s)


def broker_answer(req: dict, approved: set[str], terminal: bool = True, synth_ok: bool = False) -> dict:
    """One request from the confined process, answered with the supervisor's own authority module.
    The confined side picks only the action from a fixed list and a detail line (cleaned, marked).
    synth_ok: the supervisor already asked for this run's big-model pass (cli._allow_synth)."""
    from . import authority
    op = req.get("op")
    try:
        if op == "audit":
            authority.audit(_clean(req.get("event"), 40), _clean(req.get("action"), 40),
                            "[confined] " + _clean(req.get("detail")), authority.CODE)
            return {"ok": True}
        if op == "check_record":
            return {"ok": True, "record": authority.check_record(req.get("record"))}
        action = req.get("action")
        if action not in CHILD_ACTIONS:
            return {"refused": f"{_clean(action, 40)} is not asked by a confined analysis"}
        for_ = req.get("for_")
        if op == "grants_left":
            return {"ok": True, "n": authority.grants_left(action, for_)}
        if op == "require_user":
            if action == "remote-endpoint":  # the supervisor already asked for every endpoint it relays
                return {"ok": True} if for_ in approved else {"refused": "endpoint not relayed"}
            if action == "big-model-pass" and synth_ok:  # asked once in the supervisor, before the launch
                return {"ok": True}
            authority.require_user(action, "[asked by the confined analysis] " + _clean(req.get("detail")),
                                   None if terminal else authority.NoTerminal(), for_=for_)
            return {"ok": True}
    except authority.Refused as e:
        return {"refused": str(e)}
    except (ValueError, TypeError) as e:
        return {"refused": _clean(e)}
    return {"refused": "unknown request"}


def _broker_handler(approved: set[str], lock: threading.Lock, terminal: bool, synth_ok: bool = False,
                    token: str | None = None):
    """token: what every request must carry (None: tests). On macOS the broker is a TCP port that any
    local process can reach."""
    from hmac import compare_digest
    from socketserver import StreamRequestHandler

    class B(StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(65536)
            try:
                req = json.loads(line)
                if not isinstance(req, dict):
                    raise ValueError
            except (ValueError, RecursionError):
                return
            if token is not None and not compare_digest(str(req.get("token")).encode(), token.encode()):
                return
            with lock:  # one terminal prompt at a time
                ans = broker_answer(req, approved, terminal, synth_ok)
            self.wfile.write(json.dumps(ans).encode() + b"\n")

    return B


# ---------------------------------------------------------------------------------------------------
# Confined side


def broker_call(req: dict) -> dict:
    cfg = json.loads(os.environ[ENV_INSIDE])
    if "broker_port" in cfg:
        s = socket.create_connection(("127.0.0.1", cfg["broker_port"]), timeout=3600)
    else:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3600)
        s.connect(cfg["broker"])
    with s:
        s.sendall(json.dumps({**req, "token": cfg.get("token")}).encode() + b"\n")
        f = s.makefile("rb")
        return json.loads(f.readline(1 << 20) or b"{}")


def inside() -> bool:
    return bool(os.environ.get(ENV_INSIDE))


def names_fixed(url: str) -> bool:
    """In the confined process: `url` is a relay that passes only the model names its run was started
    with (a server on another machine), so asking under a name found later would be refused."""
    if not inside():
        return False
    try:
        return urlsplit(url).port in json.loads(os.environ[ENV_INSIDE]).get("named", [])
    except ValueError:
        return False


def _pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _relay(listen: tuple[str, int], sock: str) -> None:
    fam = socket.AF_INET6 if ":" in listen[0] else socket.AF_INET
    srv = socket.socket(fam)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(listen)
    srv.listen(64)

    def loop():
        while True:
            c, _ = srv.accept()
            u = socket.socket(socket.AF_UNIX)
            try:
                u.connect(sock)
            except OSError:
                c.close()
                continue
            threading.Thread(target=_pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=_pipe, args=(u, c), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def memory_safe_inside(args, open_binary) -> int:
    """--memory-safe off in the confined process: the supervisor already asked the user and says so in
    the confinement settings it set (the environment it built, not one the sample or a forwarded
    variable can carry). Then the flagged-sample rule, which parses the sample, runs here in the fence."""
    from . import unsafe
    told = json.loads(os.environ[ENV_INSIDE]).get("memory_safe", "on")
    if told != args.memory_safe:
        print(f"maid: --memory-safe {args.memory_safe} was not confirmed by the supervisor", file=sys.stderr)
        return 3
    os.environ[unsafe.ENV] = told  # the supervisor printed the warning already
    path = getattr(args, "binary", None)
    if isinstance(path, str):
        try:
            binary = open_binary(path)
        except Exception:  # noqa: BLE001  the command itself reports a file it cannot read
            return 0
        why = unsafe.blocked(binary)
        if why:
            unsafe.turn_on()
            print("maid: memory safety stays ON for this sample: " + "; ".join(why) + ". Only `--memory-safe "
                  "off-flagged` lets C/C++ code parse a flagged sample; do that inside a VM.", file=sys.stderr)
    return 0


def setup_inside() -> None:
    """In the confined process, before anything else: check the fence is real, start the relays."""
    cfg = json.loads(os.environ[ENV_INSIDE])
    if sys.platform.startswith("linux"):
        names = sorted(n for _, n in socket.if_nameindex())
        if names != ["lo"]:
            raise ConfineError(f"{ENV_INSIDE} is set but this process sees network interfaces {names}: "
                               "it is not confined. Unset it.")
        if os.path.exists(os.path.expanduser("~/.ssh")) or os.path.exists(cfg.get("probe", "/nonexistent")):
            raise ConfineError(f"{ENV_INSIDE} is set but this process sees the home folder: not confined")
        if os.path.isdir("/run/maid/state"):
            os.environ["MAID_STATE_DIR"] = "/run/maid/state"
    if cfg.get("state_dir"):
        os.environ["MAID_STATE_DIR"] = cfg["state_dir"]
    for r in cfg.get("relays", []):
        if r.get("sock"):
            _relay((r["host"], r["port"]), r["sock"])
    for k, v in cfg.get("hosted", {}).items():
        os.environ[f"MAID_RELAY_{k.upper()}"] = v
    if cfg.get("chatgpt"):
        os.environ["MAID_RELAY_CHATGPT"] = "1"


# ---------------------------------------------------------------------------------------------------
# Supervisor: plan, start, wait


def _origin(url: str) -> tuple[str, str, int] | None:
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)


# each model of a run: (endpoint, provider, model name, the key's variable)
ROLES = (("endpoint", "provider", "model_name", "MAID_API_KEY"),
         ("fallback_endpoint", None, "fallback_model_name", "MAID_FALLBACK_API_KEY"),
         ("judge_endpoint", "judge_provider", "judge_model_name", "MAID_JUDGE_API_KEY"),
         ("synth_endpoint", "synth_provider", "synth_model_name", "MAID_SYNTH_API_KEY"))


def _hosted_auth(prov: str):
    """(the headers that carry the user's key, does a ChatGPT plan pay) for a hosted provider."""
    from .hosted import PROVIDER, saved_key
    key = os.environ.get(PROVIDER[prov]["key_env"]) or saved_key(prov)
    if prov == "anthropic":
        if not key:
            raise ConfineError("a confined run with --provider anthropic needs an API key (ANTHROPIC_API_KEY "
                               "or `maid login anthropic`): the confined analysis never sees it, the "
                               "supervisor adds it")
        return {"x-api-key": key}, False
    if key:
        return {"Authorization": f"Bearer {key}"}, False
    from . import chatgpt_login

    def bearer() -> dict[str, str]:  # asked for every request: a sign-in token lasts about an hour
        try:
            return {"Authorization": f"Bearer {chatgpt_login.access_token() or ''}"}
        except chatgpt_login.SignInError as e:
            raise RuntimeError(str(e)) from None
    try:
        signed_in = chatgpt_login.access_token()
    except chatgpt_login.SignInError as e:
        raise ConfineError(str(e)) from None
    if not signed_in:
        raise ConfineError("--provider openai needs OPENAI_API_KEY, `maid login openai` or "
                           "`maid login openai --chatgpt`")
    return bearer, True


def _relays(args) -> tuple[list[dict], dict[str, str], dict[str, str], set[str]]:
    """(relays, argv rewrites old->new, hosted provider -> confined base URL, approved endpoint URLs).
    Each relay: the upstream's root, the headers the supervisor adds, what it may be asked (relay.Policy),
    and where the confined side listens."""
    from .authority import is_local
    from .hosted import HOSTED, PROVIDER
    from .llm import DEFAULT_MODEL
    relays: list[dict] = []
    rewrites: dict[str, str] = {}
    hosted: dict[str, str] = {}
    approved: set[str] = set()
    seen: dict[tuple, dict] = {}
    apis: dict[str, tuple[str, set[str]]] = {}  # hosted provider -> (base URL, models)
    roles = [(getattr(args, e, None), getattr(args, p, None) if p else None, getattr(args, m, None), k)
             for e, p, m, k in ROLES]
    if args.cmd == "mcp":  # endpoints arrive with each call: relay the local servers the user named
        urls = [os.environ.get("MAID_ENDPOINT", "http://127.0.0.1:8080/v1"),
                *filter(None, os.environ.get("MAID_MCP_ENDPOINTS", "").split(","))]
        for u in urls:
            if not is_local(u):
                raise ConfineError(f"a confined maid mcp relays only servers on this machine, not {u}")
            roles.append((u, None, None, "MAID_API_KEY"))
    writer = getattr(args, "model_name", None)
    for url, prov, model, env in roles:
        if prov in HOSTED:
            base = (url or PROVIDER[prov]["base_url"]).rstrip("/")
            had, models = apis.setdefault(prov, (base, set()))
            if had != base:
                raise ConfineError(f"one run uses {prov} at two addresses, {had} and {base}: a confined run "
                                   "reaches one")
            same = prov == getattr(args, "provider", None)
            models.add(model or (writer if same else None) or PROVIDER[prov]["model"])
            approved |= {base, url or base}
            continue
        if not isinstance(url, str) or not (o := _origin(url)):
            continue
        approved.add(url)
        path, here = urlsplit(url).path.rstrip("/"), is_local(url)
        paths = {path, "", "/v1"} if here else {path}
        models = None if here else {m for m in (model, writer, DEFAULT_MODEL) if m}
        if o not in seen:
            key = os.environ.get(env) or os.environ.get("MAID_API_KEY")
            r = {"base": f"{o[0]}://{o[1] if ':' not in o[1] else f'[{o[1]}]'}:{o[2]}",
                 "headers": {"Authorization": f"Bearer {key}"} if key else {}, "local": here,
                 "policy": relay.Policy("local", paths, models),
                 "host": "127.0.0.1" if o[1] != "::1" else "::1", "port": o[2]}
            if o[0] != "http" or o[1] not in LOOPBACK:  # a remote server: the confined side sees a local port
                r["port"] = 20000 + len(relays)
                rewrites[f"{o[0]}://{urlsplit(url).netloc}"] = f"http://127.0.0.1:{r['port']}"
            seen[o] = r
            relays.append(r)
        else:  # another model of this run on the same server
            seen[o]["policy"].paths |= paths
            if models:
                seen[o]["policy"].models |= models
    for prov, (base, models) in sorted(apis.items()):
        headers, plan = _hosted_auth(prov)
        port = 20100 + len(relays)
        o = _origin(base)
        if o is None:
            raise ConfineError(f"{base} is not an http or https address")
        path = urlsplit(base).path.rstrip("/")
        relays.append({"base": f"{o[0]}://{urlsplit(base).netloc}", "headers": headers, "host": "127.0.0.1",
                       "port": port, "local": is_local(base), "policy": relay.Policy(prov, {path}, models, plan),
                       "paid": not plan, "chatgpt": plan})
        hosted[prov] = f"http://127.0.0.1:{port}{path}"
    return relays, rewrites, hosted, approved


def _rewrite(argv: list[str], rewrites: dict[str, str]) -> list[str]:
    """Remote endpoints on the command line ("URL" or "--endpoint=URL") as the relay's own address."""
    out = []
    for a in argv:
        flag, eq, url = a.partition("=") if a.startswith("--") else ("", "", a)
        for old, new in rewrites.items():
            if url.startswith(old) and url[len(old):len(old) + 1] in ("", "/", "?", "#"):
                url = new + url[len(old):]
                break
        out.append(flag + eq + url)
    return out


def find_tool() -> tuple[str | None, str]:
    """(path of the confinement tool, or None; why not)."""
    if sys.platform.startswith("linux"):
        b = shutil.which("bwrap")
        return (b, "") if b else (None, "bubblewrap is not installed (Arch: pacman -S bubblewrap; "
                                        "Debian/Ubuntu: apt install bubblewrap; Fedora: dnf install bubblewrap)")
    if sys.platform == "darwin":
        s = "/usr/bin/sandbox-exec"
        return (s, "") if os.path.exists(s) else (None, "sandbox-exec is missing")
    return None, f"maid has no confinement for {sys.platform}"


def _child_env(cfg: dict, rewrites: dict[str, str] | None = None) -> dict[str, str]:
    keep = ("PATH", "LANG", "LC_ALL", "TERM", "TZ", "NO_COLOR")
    env = {k: v for k, v in os.environ.items() if k in keep}
    env.update({k: v for k, v in os.environ.items()
                if k.startswith("MAID_") and "KEY" not in k and "TOKEN" not in k
                and k not in (ENV_OFF, ENV_INSIDE, "MAID_MEMORY_SAFE_STATE", "MAID_MEMORY_SAFE_PROOF")})
    for k in [k for k in env if k.endswith("_ENDPOINT")]:  # an endpoint named by $MAID_ENDPOINT and its like
        env[k] = _rewrite([env[k]], rewrites or {})[0]
    if cfg.get("token"):  # what the model clients send as their key: the relay checks it, then sends the real one
        env["MAID_API_KEY"] = cfg["token"]
    env["HOME"] = os.path.realpath(os.path.expanduser("~"))
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.setdefault("PATH", "/usr/bin:/bin")
    env[ENV_INSIDE] = json.dumps(cfg)
    return env


def launch(args, argv: list[str]) -> int:
    """Run `maid ARGV` confined and wait for it. Returns its exit code; 4 if confinement failed."""
    from . import procs
    from .cli import _allow_remote, _allow_synth
    try:
        tool, why = find_tool()
        if not tool:
            raise ConfineError(why)
        ro, rw = _paths(args)
        _check_writable(rw)
        python = _python_paths()
        keep = _keep_readonly(rw, python)
        for k in ("endpoint", "fallback_endpoint", "judge_endpoint", "synth_endpoint"):  # ask here, once
            if k != "endpoint" or getattr(args, "model", None) != "heuristic":
                _allow_remote(k.replace("_", "-"), getattr(args, k, None))
        synth_ok = args.cmd != "mcp" and _allow_synth(args)
        relays, rewrites, hosted, approved = _relays(args)
    except ConfineError as e:
        print(f"maid: cannot confine the analysis: {e}\n"
              f"maid: nothing was run. To run it unconfined anyway (not for untrusted files): --no-confine",
              file=sys.stderr)
        return 4
    trace = tracing(args)
    run_dir = tempfile.mkdtemp(prefix="maid-confine-")
    servers = []
    lock = threading.Lock()
    mac = sys.platform == "darwin"
    from . import unsafe
    # the user's --memory-safe answer, given to the supervisor: the confined side trusts this, not its env
    cfg: dict = {"relays": [], "hosted": {}, "memory_safe": unsafe.mode(), "token": secrets.token_hex(32),
                 "chatgpt": any(r.get("chatgpt") for r in relays)}
    if not any(_within(run_dir, p) for p in [*ro, *rw, *python]):
        cfg["probe"] = run_dir  # must not exist inside: there it is /run/maid/io
    global last_budget
    budget = last_budget = None
    if any(r.get("paid") for r in relays):
        usd = getattr(args, "max_usd", None)
        budget = last_budget = relay.Budget(relay.DEFAULT_MAX_USD if usd is None else usd)
        print(f"maid: hosted models may cost at most ${budget.max_usd:,.2f} in this run (--max-usd)", file=sys.stderr)
    try:
        for i, r in enumerate(relays):
            h = relay.handler(relay.Upstream(r["base"], r["headers"], r["policy"], cfg["token"],
                                             budget if r.get("paid") else None, r["local"]))
            if mac:
                srv, port = _serve_tcp(h)
                servers.append(srv)
                old = f"http://{r['host']}:{r['port']}"
                for k, v in list(rewrites.items()):
                    if v == old:
                        rewrites[k] = f"http://127.0.0.1:{port}"
                if r["port"] < 20000:  # a local endpoint kept its URL on Linux; on macOS it moves
                    rewrites[f"{urlsplit(r['base']).scheme}://{urlsplit(r['base']).netloc}"] = f"http://127.0.0.1:{port}"
                for p, u in hosted.items():
                    if u.startswith(old):
                        hosted[p] = f"http://127.0.0.1:{port}" + u[len(old):]
                r["port"] = port
            else:
                sock = os.path.join(run_dir, f"m{i}.sock")
                servers.append(_serve_unix(sock, h))
                cfg["relays"].append({"host": r["host"], "port": r["port"], "sock": f"/run/maid/io/m{i}.sock"})
        # relays that pass only the model names the run was started with: the name is not settled inside
        cfg["named"] = [r["port"] for r in relays if r["policy"].models is not None]
        # maid mcp: the client's model may have read the sample, so only grants count, never a prompt
        bh = _broker_handler(approved, lock, terminal=args.cmd != "mcp", synth_ok=synth_ok, token=cfg["token"])
        if mac:
            srv, bport = _serve_tcp(bh)
            cfg["broker_port"] = bport
            state_dir = os.path.join(run_dir, "state")
            os.makedirs(state_dir)
            for src, name in _state_files():
                shutil.copyfile(src, os.path.join(state_dir, name))
            cfg["state_dir"] = state_dir
        else:
            srv = _serve_unix(os.path.join(run_dir, "broker.sock"), bh)
            cfg["broker"] = "/run/maid/io/broker.sock"
        servers.append(srv)
        cfg["hosted"] = hosted
        env = _child_env(cfg, rewrites)
        child = [sys.executable, "-s", "-m", "maid", *_rewrite(argv, rewrites)]
        cwd = os.path.realpath(os.getcwd())
        stdin_ok = args.cmd == "mcp"
        mem = getattr(args, "max_memory", 4.0) or 0
        procs_n = (getattr(args, "procs", 0) or 0) + 1
        if mac:
            ports = [r["port"] for r in relays] + [cfg["broker_port"]]
            profile = sbpl_profile(python + ro, rw, cfg["state_dir"], run_dir, ports, keep)
            argv_full = [tool, "-p", profile, *child]
            return procs.run_confined(argv_full, env, cwd, None, stdin_ok, None)
        prog = seccomp_program(trace)
        sfd = None
        if prog is not None:
            sf = tempfile.TemporaryFile()
            sf.write(prog)
            sf.flush()
            sf.seek(0)
            sfd = sf.fileno()
        elif not os.environ.get("MAID_CONFINE_QUIET"):
            print("maid: note: no seccomp filter on this CPU architecture (x86-64 only); namespaces and the "
                  "file view still apply", file=sys.stderr)
        cgroup = procs.cgroup_wrapper(procs_n * mem)
        if not cgroup and mem and os.environ.get("MAID_CONFINE_CGROUP") != "0" and not os.environ.get("MAID_CONFINE_QUIET"):
            print("maid: note: no systemd user session here, so no memory cap covers the whole analysis; --max-memory "
                  f"({mem:g} GiB) holds for each of its processes (docs/CONFINE.md)", file=sys.stderr)
        b = bwrap_argv(tool, python + ro, rw, _state_files(), run_dir, cwd, sfd, trace, keep)
        code = procs.run_confined([*b, *child], env, cwd, sfd, stdin_ok, cgroup)
        if code == procs.CGROUP_SETUP_FAILED:
            print("maid: the confined analysis did not start: systemd-run (the memory-capped scope around it) or "
                  "bubblewrap failed; the messages above say which. Nothing was analysed. MAID_CONFINE_CGROUP=0 "
                  "skips the systemd scope (maid's own memory limit still applies).", file=sys.stderr)
            return 4
        if code == procs.CONFINE_SETUP_FAILED:
            print("maid: the confined analysis could not start (bubblewrap refused: does this system allow "
                  "unprivileged user namespaces? Ubuntu 24.04+: an AppArmor profile for bwrap is needed). "
                  "Nothing was analysed; --no-confine runs it unconfined.", file=sys.stderr)
            return 4
        return code
    finally:
        if budget is not None:
            budget.close()
        if budget is not None and budget.calls + budget.refused:
            print(f"maid: hosted models cost about ${budget.spent:,.2f} in this run ({budget.calls:,} calls at list "
                  "prices)" + (f"; the limit was reached: {budget.refused:,} requests were not sent, so part of the "
                               "work was left to the rules" if budget.refused else ""), file=sys.stderr)
        for s in servers:
            try:
                s.shutdown()
                s.server_close()
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(run_dir, ignore_errors=True)


def status() -> tuple[bool, str]:
    """For maid doctor: can this host confine an analysis? Runs a tiny confined `true`-like probe."""
    tool, why = find_tool()
    if not tool:
        return False, why
    from . import procs
    try:
        python = _python_paths()
    except ConfineError as e:
        return False, str(e)
    if sys.platform == "darwin":
        prof = sbpl_profile(python, [], tempfile.gettempdir(), tempfile.gettempdir(), [])
        argv = [tool, "-p", prof, sys.executable, "-s", "-c", "pass"]
    else:
        argv = [*bwrap_argv(tool, python, [], [], tempfile.gettempdir(), "/", None, False),
                sys.executable, "-s", "-c", "pass"]
    code = procs.run_confined(argv, {"PATH": "/usr/bin:/bin"}, "/", None, False, None, quiet=True)
    return (code == 0), ("works" if code == 0 else f"the probe failed (exit {code})")
