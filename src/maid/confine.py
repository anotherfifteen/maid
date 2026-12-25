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

The model server is reached through the supervisor: a relay per endpoint (supervisor side: HTTP
proxy on a Unix socket that adds the API key; confined side: a loopback listener on the endpoint's
own port). User-only actions (authority.py) are asked of the supervisor over a second socket, which
shows the prompt on its terminal and keeps the audit log. If confinement cannot be set up, nothing
runs: `--no-confine` (or MAID_NO_CONFINE=1) runs unconfined, with a warning.

No ctypes (tests/test_memory_safety.py): Landlock is not used; the mount namespace is the file
fence. The seccomp program is built here as plain bytes and handed to bubblewrap.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
from urllib.parse import urlsplit

ENV_INSIDE = "MAID_CONFINED"  # set in the confined process: {"relays": [...], "broker": path, ...}
ENV_OFF = "MAID_NO_CONFINE"

# commands that never read sample bytes, or have their own confinement (sandbox ingest, serve's caps)
UNCONFINED = frozenset({"serve", "trust", "grant", "audit", "doctor", "sandbox", "login", "logout", "frontier"})
# argparse destinations the confined process may write (a folder, or the folder of a file)
WRITE_DESTS = frozenset({"out", "db", "runs", "record_dir", "json", "kb"})
# commands that run a trusted program under gdb + unshare: nested namespaces and ptrace stay allowed
TRACING = frozenset({"trace"})
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_REQUEST = 64 << 20
OFF_WARNING = ("maid: WARNING: --no-confine: the analysis runs as you, with your files, network and "
               "keys in reach. A crafted sample that exploits a parser bug would own this account. Use it "
               "only for files you trust, or inside a disposable VM (docs/CONFINE.md).")


class ConfineError(Exception):
    """Confinement could not be set up; the message says what to do."""


def wanted(args) -> bool:
    if os.environ.get(ENV_INSIDE):
        return False
    if getattr(args, "cmd", None) in UNCONFINED:
        return False
    if getattr(args, "no_confine", False) or os.environ.get(ENV_OFF) == "1":
        print(OFF_WARNING, file=sys.stderr)
        return False
    return True


def tracing(args) -> bool:
    return args.cmd in TRACING or getattr(args, "risky", True) is False


# ---------------------------------------------------------------------------------------------------
# What the confined process may see


def _paths(args) -> tuple[list[str], list[str]]:
    """(read-only paths, read-write folders) from the parsed command line."""
    ro, rw = [], []
    for dest, v in sorted(vars(args).items()):
        vals = v if isinstance(v, list) else [v]
        for x in vals:
            if not isinstance(x, str) or not x or "://" in x or "\0" in x:
                continue
            p = os.path.realpath(os.path.expanduser(x))
            if dest in WRITE_DESTS:
                folder = p if (os.path.isdir(p) or dest in ("out", "record_dir") and not os.path.splitext(p)[1]) \
                    else os.path.dirname(p)
                rw.append(folder)
            elif os.path.exists(p):
                ro.append(p)
    from .risk import _hash_lists, _pools  # the malware signals deny_reasons reads (memory-safe, trace)
    ro += [os.path.realpath(p) for p in [*_hash_lists(), *_pools()] if os.path.exists(p)]
    if args.cmd == "mcp":  # the client names binaries at run time: give it the roots the user chose
        roots = os.environ.get("MAID_MCP_ROOTS") or os.getcwd()
        ro += [os.path.realpath(r) for r in roots.split(os.pathsep) if r and os.path.isdir(r)]
        from .mcp_server import _home
        rw.append(os.path.realpath(_home()))
    if args.cmd in ("run", "worker", "kb", "feedback", "bench", "eval", "compare-agents", "diff"):
        from .kb import path as kb_path
        kb = getattr(args, "kb", None) or kb_path()
        rw.append(os.path.dirname(os.path.realpath(os.path.expanduser(kb))))
    return _dedupe(ro), _dedupe(rw)


def _dedupe(paths: list[str]) -> list[str]:
    out: list[str] = []
    for p in sorted(set(paths), key=len):
        if not any(p == q or p.startswith(q.rstrip(os.sep) + os.sep) for q in out):
            out.append(p)
    return out


def _check_writable(rw: list[str]) -> None:
    for p in rw:
        if _holds_home(p):
            raise ConfineError(f"the analysis would get write access to {p}, which holds your home folder. "
                               "Name an output folder of its own (--out DIR / --db DIR/maid.db).")
        os.makedirs(p, exist_ok=True)


def _holds_home(p: str) -> bool:
    home = os.path.realpath(os.path.expanduser("~"))
    return p == home or home.startswith(p.rstrip(os.sep) + os.sep)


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
_TRACE_NEEDS = {"ptrace", "unshare", "mount", "process_vm_readv", "personality", "setns"}
_CLONE, _CLONE3 = 56, 435
_NS_FLAGS = 0x7E020080  # CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET|NEWTIME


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
        # clone3 hides its flags in memory a filter cannot read: ENOSYS makes libc fall back to clone
        ins += [(JEQ, 0, 1, _CLONE3), (RET, 0, 0, ENOSYS),
                (JEQ, 0, 3, _CLONE), (LD_W_ABS, 0, 0, 16), (JSET, 0, 1, _NS_FLAGS), (RET, 0, 0, EPERM)]
    ins.append((RET, 0, 0, ALLOW))
    return b"".join(struct.pack("<HBBI", *i) for i in ins)


# ---------------------------------------------------------------------------------------------------
# The command line of the confined process


def bwrap_argv(bwrap: str, ro: list[str], rw: list[str], state: list[tuple[str, str]], run_dir: str,
               cwd: str, seccomp_fd: int | None, trace: bool) -> list[str]:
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
    a += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", home, "--dir", "/run/maid/state"]
    for p in ro:
        a += ["--ro-bind", p, p]
    for p in rw:
        a += ["--bind", p, p]
    for src, name in state:
        a += ["--ro-bind", src, f"/run/maid/state/{name}"]
    a += ["--bind", run_dir, "/run/maid/io", "--dir", cwd, "--chdir", cwd]
    if not trace:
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


def sbpl_profile(ro: list[str], rw: list[str], state_dir: str, run_dir: str, ports: list[int]) -> str:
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
    for port in ports:
        lines.append(f"(allow network-outbound (remote ip \"localhost:{port}\"))")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------------
# Supervisor side: the model relays and the authority broker


class _Upstream:
    def __init__(self, base: str, headers: dict[str, str]):
        self.base, self.headers = base.rstrip("/"), headers


_PASS = ("content-type", "accept", "anthropic-version", "anthropic-beta", "user-agent")


def _proxy_handler(up: _Upstream):
    from http.server import BaseHTTPRequestHandler

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def address_string(self):
            return "confined"

        def log_message(self, *a):
            pass

        def _go(self):
            import requests
            n = int(self.headers.get("Content-Length") or 0)
            if n < 0 or n > MAX_REQUEST or self.headers.get("Transfer-Encoding"):
                self.send_error(413 if n > MAX_REQUEST else 411)
                return
            body = self.rfile.read(n) if n else None
            path = self.path if self.path.startswith("/") else "/"
            if ".." in path.split("?")[0].split("/"):
                self.send_error(400)
                return
            hdr = {k: v for k, v in self.headers.items()
                   if k.lower() in _PASS or k.lower().startswith(("x-stainless-", "openai-"))}
            hdr.update(up.headers)
            # the confined side speaks to the endpoint's own root; join it to the upstream root
            root = urlsplit(up.base)
            url = f"{root.scheme}://{root.netloc}{path}"
            try:
                r = requests.request(self.command, url, data=body, headers=hdr, stream=True, timeout=(10, 1800),
                                     allow_redirects=False)
            except requests.RequestException as e:
                self.send_error(502, str(e)[:200])
                return
            try:
                self.send_response(r.status_code)
                for k, v in r.headers.items():
                    if k.lower() not in ("connection", "transfer-encoding", "keep-alive", "set-cookie"):
                        self.send_header(k, v)
                self.end_headers()
                while chunk := r.raw.read(65536, decode_content=False):
                    self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                # the confined side hung up first: its run ended (a timeout) while a model call was open.
                # Nothing to answer; closing the upstream lets the model server stop that request.
                # It used to end the run's log with a BrokenPipeError traceback (rebuild bench, 2026-12-17)
                self.close_connection = True
            finally:
                r.close()

        do_GET = do_POST = _go

    return H


def _serve_unix(path: str, handler) -> object:
    import socketserver

    class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    srv = S(path, handler)
    os.chmod(path, 0o600)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _serve_tcp(handler) -> tuple[object, int]:
    import socketserver

    class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
        daemon_threads = True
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


def _broker_handler(approved: set[str], lock: threading.Lock, terminal: bool, synth_ok: bool = False):
    from socketserver import StreamRequestHandler

    class B(StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(65536)
            try:
                req = json.loads(line)
                if not isinstance(req, dict):
                    raise ValueError
            except ValueError:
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
        s.sendall(json.dumps(req).encode() + b"\n")
        f = s.makefile("rb")
        return json.loads(f.readline(1 << 20) or b"{}")


def inside() -> bool:
    return bool(os.environ.get(ENV_INSIDE))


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


# ---------------------------------------------------------------------------------------------------
# Supervisor: plan, start, wait


def _origin(url: str) -> tuple[str, str, int] | None:
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)


def _relays(args) -> tuple[list[dict], dict[str, str], dict[str, str], set[str]]:
    """(relays, argv rewrites old->new, hosted provider -> confined base URL, approved endpoint URLs).
    Each relay: upstream base, headers the supervisor adds, where the confined side listens."""
    from .hosted import HOSTED, PROVIDER, saved_key
    relays: list[dict] = []
    rewrites: dict[str, str] = {}
    hosted: dict[str, str] = {}
    approved: set[str] = set()
    keys = {"endpoint": "MAID_API_KEY", "fallback_endpoint": "MAID_FALLBACK_API_KEY",
            "judge_endpoint": "MAID_JUDGE_API_KEY", "synth_endpoint": "MAID_SYNTH_API_KEY"}
    seen: dict[tuple, dict] = {}
    providers = {getattr(args, a, None) for a in ("provider", "judge_provider", "synth_provider")}
    pairs = list(keys.items())
    if args.cmd == "mcp":  # endpoints arrive with each call: relay the local servers the user named
        from .authority import is_local
        urls = [os.environ.get("MAID_ENDPOINT", "http://127.0.0.1:8080/v1"),
                *filter(None, os.environ.get("MAID_MCP_ENDPOINTS", "").split(","))]
        for i, u in enumerate(urls):
            if not is_local(u):
                raise ConfineError(f"a confined maid mcp relays only servers on this machine, not {u}")
            setattr(args, f"_mcp_endpoint_{i}", u)
            pairs.append((f"_mcp_endpoint_{i}", "MAID_API_KEY"))
    for dest, env in pairs:
        url = getattr(args, dest, None)
        if not isinstance(url, str) or not _origin(url):
            continue
        if dest == "endpoint" and getattr(args, "provider", "local") in HOSTED and url == PROVIDER[args.provider]["base_url"]:
            continue  # the hosted provider's own API: below
        o = _origin(url)
        approved.add(url)
        if o in seen:
            continue
        key = os.environ.get(env) or os.environ.get("MAID_API_KEY")
        r = {"base": f"{o[0]}://{o[1]}:{o[2]}", "headers": {"Authorization": f"Bearer {key}"} if key else {},
             "host": "127.0.0.1" if o[1] != "::1" else "::1", "port": o[2]}
        if o[0] != "http" or o[1] not in LOOPBACK:  # a remote server: the confined side sees a local port
            r["port"] = 20000 + len(relays)
            new = f"http://127.0.0.1:{r['port']}"
            rewrites[f"{o[0]}://{urlsplit(url).netloc}"] = new
        seen[o] = r
        relays.append(r)
    for prov in sorted(p for p in providers if p in HOSTED):
        spec = PROVIDER[prov]
        key = os.environ.get(spec["key_env"]) or saved_key(prov)
        if prov == "anthropic":
            if not key:
                raise ConfineError("a confined run with --provider anthropic needs an API key (ANTHROPIC_API_KEY "
                                   "or `maid login anthropic`): the confined analysis never sees it, the "
                                   "supervisor adds it")
            hdr = {"x-api-key": key}
        else:
            if not key:
                from . import chatgpt_login
                try:
                    key = chatgpt_login.access_token()
                except chatgpt_login.SignInError as e:
                    raise ConfineError(str(e)) from None
            if not key:
                raise ConfineError("--provider openai needs OPENAI_API_KEY, `maid login openai` or "
                                   "`maid login openai --chatgpt`")
            hdr = {"Authorization": f"Bearer {key}"}
        port = 20100 + len(relays)
        r = {"base": spec["base_url"], "headers": hdr, "host": "127.0.0.1", "port": port}
        relays.append(r)
        hosted[prov] = f"http://127.0.0.1:{port}" + urlsplit(spec["base_url"]).path
    return relays, rewrites, hosted, approved


def _rewrite(argv: list[str], rewrites: dict[str, str]) -> list[str]:
    out = []
    for a in argv:
        for old, new in rewrites.items():
            if a.startswith(old):
                a = new + a[len(old):]
        out.append(a)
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


def _child_env(cfg: dict) -> dict[str, str]:
    keep = ("PATH", "LANG", "LC_ALL", "TERM", "TZ", "NO_COLOR")
    env = {k: v for k, v in os.environ.items() if k in keep}
    env.update({k: v for k, v in os.environ.items()
                if k.startswith("MAID_") and "KEY" not in k and "TOKEN" not in k
                and k not in (ENV_OFF, ENV_INSIDE, "MAID_MEMORY_SAFE_STATE")})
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
    cfg: dict = {"relays": [], "hosted": {}, "memory_safe": unsafe.mode()}
    try:
        for i, r in enumerate(relays):
            h = _proxy_handler(_Upstream(r["base"], r["headers"]))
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
        # maid mcp: the client's model may have read the sample, so only grants count, never a prompt
        bh = _broker_handler(approved, lock, terminal=args.cmd != "mcp", synth_ok=synth_ok)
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
        env = _child_env(cfg)
        child = [sys.executable, "-s", "-m", "maid", *_rewrite(argv, rewrites)]
        cwd = os.path.realpath(os.getcwd())
        stdin_ok = args.cmd == "mcp"
        mem = getattr(args, "max_memory", 4.0) or 0
        procs_n = (getattr(args, "procs", 0) or 0) + 1
        if mac:
            ports = [r["port"] for r in relays] + [cfg["broker_port"]]
            profile = sbpl_profile(python + ro, rw, cfg["state_dir"], run_dir, ports)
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
        b = bwrap_argv(tool, python + ro, rw, _state_files(), run_dir, cwd, sfd, trace)
        code = procs.run_confined([*b, *child], env, cwd, sfd, stdin_ok, procs.cgroup_wrapper(procs_n * mem))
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
