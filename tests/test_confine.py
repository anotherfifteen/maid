"""OS confinement of the analysis (confine.py, docs/CONFINE.md). The escape probes run real Python inside
the same bubblewrap command line maid uses, standing in for a parser bug that gave a sample code
execution, and check what that code can and cannot reach."""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from maid import confine

_real_wanted = confine.wanted  # saved at import, before conftest's session fixture replaces it


@pytest.fixture(autouse=True)
def _real_confine(monkeypatch):
    """conftest turns confinement off for in-process calls; these tests check the real thing."""
    monkeypatch.setattr(confine, "wanted", _real_wanted)
    monkeypatch.delenv(confine.ENV_OFF, raising=False)

LINUX_BWRAP = sys.platform.startswith("linux") and shutil.which("bwrap")


def _ns(**kw):
    d = {"cmd": "run", "no_confine": False}
    d.update(kw)
    return argparse.Namespace(**d)


def test_wanted_and_opt_out(monkeypatch, capsys):
    monkeypatch.delenv(confine.ENV_INSIDE, raising=False)
    monkeypatch.delenv(confine.ENV_OFF, raising=False)
    assert confine.wanted(_ns())
    for cmd in ("serve", "grant", "audit", "login", "doctor", "trust"):
        assert not confine.wanted(_ns(cmd=cmd))
    assert not confine.wanted(_ns(no_confine=True))
    assert "WARNING" in capsys.readouterr().err
    monkeypatch.setenv(confine.ENV_OFF, "1")
    assert not confine.wanted(_ns())
    monkeypatch.delenv(confine.ENV_OFF)
    monkeypatch.setenv(confine.ENV_INSIDE, "{}")
    assert not confine.wanted(_ns())  # already inside: never nests


def test_paths_split_inputs_and_outputs(tmp_path):
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"\x7fELF")
    ro, rw = confine._paths(_ns(cmd="report", binary=str(sample), out=str(tmp_path / "out"),
                                db=str(tmp_path / "out" / "maid.db"), endpoint="http://127.0.0.1:8080/v1"))
    assert str(sample) in ro and str(tmp_path / "out") in rw
    assert not any("8080" in p for p in ro + rw)


def test_never_writable_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(confine.ConfineError):
        confine._check_writable([str(tmp_path)])
    with pytest.raises(confine.ConfineError):
        confine._check_writable(["/"])


def test_python_paths_skip_the_working_folder(monkeypatch, tmp_path):
    """`python -m maid` puts the working folder first on sys.path. It is not a Python folder: mounted, it
    shows the sample's neighbours, and from ~ the whole home folder (every run from there was refused)."""
    home = tmp_path / "home"
    work, lib = home / "work", home / "lib"
    work.mkdir(parents=True)
    lib.mkdir()
    link = tmp_path / "link"
    link.symlink_to(home)
    monkeypatch.setenv("HOME", str(home))
    clean = [p for p in sys.path if p]
    monkeypatch.setattr(sys, "path", clean)
    monkeypatch.chdir("/")
    want = confine._python_paths()
    for cwd in (home, work):
        monkeypatch.chdir(cwd)
        monkeypatch.setattr(sys, "path", ["", ".", str(cwd), *clean])
        assert confine._python_paths() == want
    # the home folder and what holds it, whatever the working folder; other entries stay
    monkeypatch.chdir("/")
    monkeypatch.setattr(sys, "path", [str(home), str(link), str(tmp_path), "/", str(lib), *clean])
    assert confine._python_paths() == confine._dedupe([*want, str(lib)])


def test_python_installed_as_the_home_folder_is_refused(monkeypatch, tmp_path, capsys):
    """A Python that cannot be mounted without the home folder: say so and run nothing, never mount it."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sys, "prefix", str(tmp_path))
    with pytest.raises(confine.ConfineError, match="holds your home folder"):
        confine._python_paths()
    monkeypatch.setattr(confine, "find_tool", lambda: ("/usr/bin/true", ""))
    assert confine.launch(_ns(cmd="report", binary="/usr/bin/true", out=str(tmp_path / "out")), []) == 4
    assert "nothing was run" in capsys.readouterr().err
    assert confine.status()[0] is False


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_run_from_the_home_folder(tmp_path):
    """The real command, started in ~ with a ~/.ssh there: it runs, and inside the fence."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    shutil.copy("/usr/bin/true", home / "sample")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAID_")}
    env |= {"HOME": str(home), "MAID_CONFINE_CGROUP": "0"}
    p = subprocess.run([sys.executable, "-m", "maid", "run", "sample", "--model", "heuristic", "--out", "out"],
                       cwd=home, env=env, capture_output=True, text=True, timeout=300)
    if "user namespaces" in p.stderr:
        pytest.skip(f"this host refuses user namespaces: {p.stderr.strip()}")
    assert p.returncode == 0, p.stderr


def test_seccomp_program_shape():
    import platform
    prog = confine.seccomp_program()
    if platform.machine() != "x86_64":
        assert prog is None
        return
    assert len(prog) % 8 == 0
    assert len(confine.seccomp_program(trace=True)) < len(prog)  # tracing keeps ptrace/unshare


def test_broker_refuses_what_a_confined_run_never_asks(monkeypatch, tmp_path):
    monkeypatch.setenv("MAID_STATE_DIR", str(tmp_path))
    assert "refused" in confine.broker_answer({"op": "require_user", "action": "trust-target"}, set())
    assert "refused" in confine.broker_answer({"op": "require_user", "action": "execute-sample"}, set())
    assert "refused" in confine.broker_answer({"op": "require_user", "action": "remote-endpoint",
                                               "for_": "http://evil:1/v1"}, {"http://ok:1/v1"})
    assert confine.broker_answer({"op": "require_user", "action": "remote-endpoint",
                                  "for_": "http://ok:1/v1"}, {"http://ok:1/v1"}) == {"ok": True}
    assert confine.broker_answer({"op": "nope"}, set()).get("refused")


def test_clean_strips_control_characters():
    assert confine._clean("a\x1b[2Jb\nc") == "a?[2Jb?c"


PROBE = r'''
import json, os, socket, sys, errno
r = {}
def t(name, f):
    try:
        f(); r[name] = "ok"
    except OSError as e:
        r[name] = errno.errorcode.get(e.errno, str(e.errno))
t("read_home_secret", lambda: open(sys.argv[1]).read())
t("read_sample", lambda: open(sys.argv[2]).read())
t("write_out", lambda: open(os.path.join(sys.argv[3], "x"), "w").write("x"))
t("write_beside_sample", lambda: open(sys.argv[2] + ".evil", "w").write("x"))
t("net", lambda: socket.create_connection(("1.1.1.1", 53), timeout=2))
t("tty", lambda: os.open("/dev/tty", os.O_RDWR))
if hasattr(os, "unshare"):  # Python 3.12+
    t("unshare", lambda: os.unshare(os.CLONE_NEWUSER))
else:
    r["unshare"] = "n/a"
r["ifaces"] = sorted(n for _, n in socket.if_nameindex())
r["home_listing"] = os.listdir(os.path.expanduser("~"))
print(json.dumps(r))
'''


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_escape_probe_linux(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    secret = home / ".ssh" / "id_ed25519"
    secret.write_text("SECRET")
    monkeypatch.setenv("HOME", str(home))
    work = tmp_path / "work"
    work.mkdir()
    sample = work / "sample"
    sample.write_bytes(b"MZ")
    out = home / "runs" / "out"
    out.mkdir(parents=True)
    run_dir = tempfile.mkdtemp()
    prog = confine.seccomp_program()
    sf = tempfile.TemporaryFile()
    sfd = None
    if prog:
        sf.write(prog)
        sf.flush()
        sf.seek(0)
        sfd = sf.fileno()
    argv = confine.bwrap_argv(shutil.which("bwrap"), confine._python_paths() + [str(sample)], [str(out)], [],
                              run_dir, str(work), sfd, trace=False)
    p = subprocess.run([*argv, sys.executable, "-s", "-c", PROBE, str(secret), str(sample), str(out)],
                       capture_output=True, text=True, pass_fds=[sfd] if sfd else [], env={"HOME": str(home)})
    if p.returncode and "namespace" in p.stderr.lower():
        pytest.skip(f"this host refuses user namespaces: {p.stderr.strip()}")
    r = json.loads(p.stdout)
    assert r["read_home_secret"] == "ENOENT"
    assert r["read_sample"] == "ok"
    assert r["write_out"] == "ok" and (out / "x").exists()
    assert not (work / "sample.evil").exists()  # it may land in the sandbox's own tmpfs, never on disk
    assert r["net"] in ("ENETUNREACH", "EHOSTUNREACH")
    assert r["tty"] != "ok"
    assert r["ifaces"] == ["lo"]
    assert r["home_listing"] == ["runs"]
    if prog:
        assert r["unshare"] in ("EPERM", "n/a")


class _Echo(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers["Content-Length"])
        body = json.dumps({"auth": self.headers.get("Authorization"), "path": self.path,
                           "got": self.rfile.read(n).decode()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_relay_adds_the_key_the_child_never_sees(tmp_path):
    import requests
    up = HTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{up.server_address[1]}"
    sock = str(tmp_path / "m.sock")
    srv = confine._serve_unix(sock, confine._proxy_handler(confine._Upstream(base, {"Authorization": "Bearer K"})))
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    port = lsock.getsockname()[1]
    lsock.close()
    confine._relay(("127.0.0.1", port), sock)
    r = requests.post(f"http://127.0.0.1:{port}/v1/chat/completions", json={"x": 1},
                      headers={"Authorization": "Bearer from-child"}, timeout=10).json()
    assert r == {"auth": "Bearer K", "path": "/v1/chat/completions", "got": '{"x": 1}'}
    srv.shutdown()
    up.shutdown()


def test_memory_safe_state_is_not_forwarded(monkeypatch):
    """A MAID_MEMORY_SAFE_STATE in the user's environment must not turn safety off inside the fence:
    only the supervisor's confirmed answer (in the confinement settings) does."""
    monkeypatch.setenv("MAID_MEMORY_SAFE_STATE", "off-flagged")
    env = confine._child_env({"memory_safe": "on"})
    assert "MAID_MEMORY_SAFE_STATE" not in env
    assert json.loads(env[confine.ENV_INSIDE])["memory_safe"] == "on"


def test_memory_safe_inside_needs_the_supervisors_answer(monkeypatch, capsys):
    from maid import unsafe
    monkeypatch.delenv(unsafe.ENV, raising=False)
    monkeypatch.setenv(confine.ENV_INSIDE, json.dumps({"memory_safe": "on"}))
    assert confine.memory_safe_inside(_ns(memory_safe="off"), None) == 3
    assert not unsafe.enabled()
    monkeypatch.setenv(confine.ENV_INSIDE, json.dumps({"memory_safe": "off"}))
    assert confine.memory_safe_inside(_ns(memory_safe="off"), None) == 0
    assert unsafe.mode() == "off"
    monkeypatch.delenv(unsafe.ENV)


def test_memory_safe_inside_keeps_flagged_samples_safe(monkeypatch, tmp_path, elf_pair):
    """The flagged-sample rule parses the sample, so it runs in the fence: a sample on the malware
    list keeps memory safety on with mode off."""
    from maid import unsafe
    from maid.binary import open_binary
    from maid.risk import _hash_lists
    full, _ = elf_pair
    sha = open_binary(full).sha256
    lst = tmp_path / "bad.txt"
    lst.write_text(sha + "\n")
    monkeypatch.setenv("MAID_MALWARE_HASHES", str(lst))
    monkeypatch.setenv("MAID_STATE_DIR", str(tmp_path / "state"))
    unsafe._flag_cache.clear()
    monkeypatch.setenv(confine.ENV_INSIDE, json.dumps({"memory_safe": "off"}))
    assert confine.memory_safe_inside(_ns(memory_safe="off", binary=full), open_binary) == 0
    assert not unsafe.enabled()  # turned back on for the flagged sample
    assert str(lst) in _hash_lists()
    ro, _ = confine._paths(_ns(binary=full))
    assert str(lst) in ro  # the list is visible inside the fence


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_memory_safe_off_with_confinement_end_to_end(tmp_path, monkeypatch, elf_pair):
    """--memory-safe off asks the user once, in the supervisor (a grant here), and the confined run
    reports the mode it was given."""
    from maid import authority
    state = tmp_path / "state"
    monkeypatch.setenv("MAID_STATE_DIR", str(state))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("MAID_KB", str(tmp_path / "kb" / "kb.sqlite"))  # its folder becomes writable
    monkeypatch.delenv("MAID_MEMORY_SAFE_STATE", raising=False)
    monkeypatch.setattr(authority, "confirm_on_terminal", lambda *a, **k: True)
    authority.grant("memory-safe-off")
    full, _ = elf_pair
    out = tmp_path / "work" / "out"
    env = {k: v for k, v in os.environ.items() if k != "MAID_MEMORY_SAFE_STATE"}
    p = subprocess.run([sys.executable, "-m", "maid", "--memory-safe", "off", "run", full, "--out", str(out)],
                       capture_output=True, text=True, env=env, timeout=600, stdin=subprocess.DEVNULL)
    if p.returncode == 4:
        pytest.skip(p.stderr[-600:])
    assert p.returncode == 0, p.stderr[-2000:]
    assert p.stderr.count("memory safety is OFF") == 1  # asked and warned once, by the supervisor
    assert authority.grants_left("memory-safe-off") == 0  # the grant was spent by the supervisor
    import sqlite3
    con = sqlite3.connect(out / "maid.db")
    meta = dict(con.execute("select k, v from meta"))
    assert json.loads(meta["memory_safe"])["memory_safe"] == "off"


FAKE_SYSTEMD_RUN = r'''#!/bin/sh
# stands in for systemd-run --user: fails without the session bus, as the real one does
[ -n "$XDG_RUNTIME_DIR" ] && [ -n "$DBUS_SESSION_BUS_ADDRESS" ] || { echo "Failed to connect to user scope bus" >&2; exit 1; }
echo called >> "$XDG_RUNTIME_DIR/calls"
while [ $# -gt 0 ]; do
  case "$1" in -p) shift 2 ;; -*) shift ;; *) break ;; esac
done
exec "$@"
'''

PRINT_ENV = "import os, sys; print(','.join(k for k in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS') if k in os.environ))"


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_systemd_user_session(tmp_path, monkeypatch, elf_pair):
    """With a user systemd (simulated), the scope gets the session bus variables it needs, the
    confined run does not see them, and a failing systemd-run is named as the cause."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    sr = bin_ / "systemd-run"
    sr.write_text(FAKE_SYSTEMD_RUN)
    sr.chmod(0o755)
    rt = tmp_path / "rt"
    rt.mkdir()
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={rt}/bus")
    monkeypatch.delenv("MAID_CONFINE_CGROUP", raising=False)
    from maid import procs
    wrap = procs.cgroup_wrapper(1.0)
    assert wrap and wrap[0] == str(sr)
    # systemd-run gets the session variables; bwrap removes them before the confined process starts
    seen = {}

    class P:
        def __init__(self, argv, env=None, **kw):
            seen.update(argv=argv, env=env)
            self.returncode = 0

        def wait(self, timeout=None):
            return 0

    real = procs.subprocess.Popen
    procs.subprocess.Popen = P
    try:
        procs.run_confined([shutil.which("bwrap"), "--die-with-parent", sys.executable, "-s", "-c", "pass"],
                           {"PATH": "/usr/bin"}, "/", None, False, wrap)
    finally:
        procs.subprocess.Popen = real
    assert seen["env"]["XDG_RUNTIME_DIR"] == str(rt) and seen["env"]["DBUS_SESSION_BUS_ADDRESS"]
    a = seen["argv"][len(wrap):]
    assert a[0] == shutil.which("bwrap")
    for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        assert a[a.index(k) - 1] == "--unsetenv"
    # a real confined run through the scope
    full, _ = elf_pair
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("MAID_KB", str(tmp_path / "kb" / "kb.sqlite"))
    p = subprocess.run([sys.executable, "-m", "maid", "run", full, "--out", str(tmp_path / "w" / "out")],
                       capture_output=True, text=True, env=dict(os.environ), timeout=600, stdin=subprocess.DEVNULL)
    assert p.returncode == 0, p.stderr[-1500:]
    assert (rt / "calls").read_text().count("called") >= 2  # the probe and the run
    # systemd-run that fails at run time (bus gone between probe and run) is named, nothing runs
    sr.write_text(FAKE_SYSTEMD_RUN.replace('echo called >> "$XDG_RUNTIME_DIR/calls"',
                                           '[ -f "$XDG_RUNTIME_DIR/calls" ] && { echo bus gone >&2; exit 1; }; '
                                           'echo called >> "$XDG_RUNTIME_DIR/calls"'))
    (rt / "calls").unlink()
    p = subprocess.run([sys.executable, "-m", "maid", "run", full, "--out", str(tmp_path / "w" / "out2")],
                       capture_output=True, text=True, env=dict(os.environ), timeout=600, stdin=subprocess.DEVNULL)
    assert p.returncode == 4 and "systemd-run" in p.stderr, p.stderr[-1500:]
    assert not (tmp_path / "w" / "out2" / "maid.db").exists()


class _Slow(_Echo):
    def do_POST(self):
        import time
        time.sleep(0.5)
        super().do_POST()


def test_relay_is_quiet_when_the_confined_side_hangs_up(tmp_path, capfd):
    """A run that times out leaves model calls open; the relay used to end the log with a
    BrokenPipeError traceback when it answered one (rebuild bench, roman, 2026-12-17)."""
    import time
    up = HTTPServer(("127.0.0.1", 0), _Slow)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    sock = str(tmp_path / "m.sock")
    srv = confine._serve_unix(sock, confine._proxy_handler(
        confine._Upstream(f"http://127.0.0.1:{up.server_address[1]}", {})))
    c = socket.socket(socket.AF_UNIX)
    c.connect(sock)
    c.sendall(b"POST /v1/chat/completions HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}")
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
    c.close()                                   # reset, as a killed process leaves it
    time.sleep(1.2)
    srv.shutdown()
    up.shutdown()
    err = capfd.readouterr().err
    assert "Traceback" not in err and "BrokenPipe" not in err and "ConnectionReset" not in err


def test_one_big_model_pass_grant_covers_every_confined_run(monkeypatch, tmp_path):
    """maid frontier runs each program as its own confined child: the supervisor asks for the big-model
    pass once (cli._allow_synth), and the broker then answers the children without a second grant."""
    import argparse
    import re

    from maid import authority, cli

    class User(authority.Terminal):
        def ask(self, prompt):
            return re.search(r"Type (\d{6})", prompt)[1]

    monkeypatch.setenv("MAID_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(cli, "_SYNTH_ALLOWED", set())
    authority.grant("big-model-pass", User())
    args = argparse.Namespace(synth_provider="anthropic", synth_endpoint=None, synth_model_name="m", model_name="x")
    for _ in range(4):  # four programs, one grant
        assert cli._allow_synth(args)
    assert authority.grants_left("big-model-pass", None) == 0
    ask = {"op": "require_user", "action": "big-model-pass", "detail": "d"}
    assert confine.broker_answer(ask, set(), terminal=False, synth_ok=True) == {"ok": True}
    assert "refused" in confine.broker_answer(ask, set(), terminal=False)  # not asked in the supervisor
    assert not cli._allow_synth(argparse.Namespace(synth_provider=None, synth_endpoint=None))
