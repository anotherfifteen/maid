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

from maid import confine, relay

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


def test_folders_come_in_the_same_order_whatever_the_hash_seed():
    names = [f"/usr/lib/{a}{b}" for a in "abcdef" for b in "xyz"]
    assert confine._dedupe([*names[::-1], "/usr/lib/ax/under", "/opt"]) == ["/opt", *names]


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
    srv = confine._serve_unix(sock, relay.handler(relay.Upstream(base, {"Authorization": "Bearer K"}, token="t")))
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    port = lsock.getsockname()[1]
    lsock.close()
    confine._relay(("127.0.0.1", port), sock)
    ask = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    r = requests.post(f"http://127.0.0.1:{port}/v1/chat/completions", json=ask,
                      headers={"Authorization": "Bearer t"}, timeout=10).json()
    assert r == {"auth": "Bearer K", "path": "/v1/chat/completions", "got": json.dumps(ask)}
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
    srv = confine._serve_unix(sock, relay.handler(relay.Upstream(f"http://127.0.0.1:{up.server_address[1]}", {})))
    c = socket.socket(socket.AF_UNIX)
    c.connect(sock)
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi"}]}).encode()
    c.sendall(b"POST /v1/chat/completions HTTP/1.0\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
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


# ---------------------------------------------------------------- review 4 (docs/DECISIONS.md, 2026-12-25)

@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".config" / "systemd" / "user").mkdir(parents=True)
    (h / "runs" / "out").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return h


def test_a_planted_link_is_not_followed(home, tmp_path):
    """S2: an earlier confined run could leave a link in its output folder; followed by the supervisor, it
    gave the next run the folder it points to."""
    out = home / "runs" / "out"
    target = home / ".config" / "systemd" / "user"
    (out / "maid.db").symlink_to(target / "x.db")
    (out / "sub").symlink_to(target)
    (out / "hop").symlink_to(out / "sub")
    (out / "up").symlink_to("../../..")
    for db in (out / "maid.db", out / "sub" / "maid.db", out / "hop" / "maid.db", out / "up" / "x" / "maid.db"):
        with pytest.raises(confine.ConfineError, match="symbolic link"):
            confine._paths(_ns(cmd="report", db=str(db)))
    secret = home / ".ssh_key"
    secret.write_text("k")
    (out / "payload.bin").symlink_to(secret)  # an input is read, and its evidence goes to a model
    with pytest.raises(confine.ConfineError, match="symbolic link"):
        confine._paths(_ns(cmd="report", binary=str(out / "payload.bin")))
    (out / "loop").symlink_to("loop")
    with pytest.raises(confine.ConfineError, match="too many"):
        confine.resolve(str(out / "loop"))


def test_links_that_give_nothing_away_are_followed(home, tmp_path, monkeypatch):
    lib = home / "build" / "libx.so.1"
    lib.parent.mkdir()
    lib.write_bytes(b"x")
    (home / "build" / "libx.so").symlink_to("libx.so.1")  # beside the link: whoever planted it could read that
    assert confine.resolve(str(home / "build" / "libx.so")) == str(lib)
    disk = tmp_path / "disk"
    disk.mkdir()
    (home / "big").symlink_to(disk)  # directly in ~, where no analysis can write
    assert confine.resolve("~/big/out") == str(disk / "out")
    monkeypatch.chdir(home / "build")
    assert confine.resolve("../runs/./new/maid.db") == str(home / "runs" / "new" / "maid.db")
    assert confine.resolve("/usr/bin/env") == os.path.realpath("/usr/bin/env")


@pytest.mark.parametrize("folder", [".config", ".config/systemd/user", ".ssh", ".local", ".local/share", ".local/bin",
                                    ".cache", "bin", "bin/x", ".local/state/maid", "."])
def test_folders_no_analysis_may_write(home, folder):
    with pytest.raises(confine.ConfineError, match="write access"):
        confine._check_writable([str((home / folder).resolve())])


def test_folders_an_analysis_may_write(home, tmp_path, monkeypatch):
    confine._check_writable([str(home / p) for p in ("runs/x", ".cache/maid", ".local/share/maid", ".maid-runs/a",
                                                     "work/.hidden/out")])
    with pytest.raises(confine.ConfineError, match="system folder"):
        confine._check_writable(["/etc/cron.d"])
    monkeypatch.setenv("MAID_STATE_DIR", str(tmp_path / "elsewhere" / "state"))  # the grant key lives there
    for p in ("elsewhere", "elsewhere/state", "elsewhere/state/x"):
        with pytest.raises(confine.ConfineError, match="keys and records"):
            confine._check_writable([str(tmp_path / p)])


def test_code_and_git_hooks_inside_an_output_folder_stay_readonly(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".git" / "hooks").mkdir(parents=True)
    assert confine._keep_readonly([str(repo)], [str(repo / "src")]) == [str(repo / ".git"), str(repo / "src")]
    profile = confine.sbpl_profile([], [str(repo)], "/", "/", [], [str(repo / ".git")])  # macOS: the last rule wins
    assert profile.index("(deny file-write*") > profile.index("(allow file-write*")
    for rw, python in ((tmp_path, repo / "src"), (repo / "src" / "maid", repo / "src"), (repo / "src", repo / "src")):
        with pytest.raises(confine.ConfineError, match="write access"):
            confine._keep_readonly([str(rw)], [str(python)])
    with pytest.raises(confine.ConfineError, match="git repository"):
        confine._keep_readonly([str(repo / ".git" / "hooks")], [])


def test_words_are_not_paths(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "report").mkdir()
    (tmp_path / "local").mkdir()
    ro, _ = confine._paths(_ns(cmd="report", provider="local"))
    assert not any(p.startswith(str(tmp_path)) for p in ro)


def test_mcp_roots_never_hold_the_home_folder(home, tmp_path, monkeypatch):
    """S7: a client that starts the server in / or ~ offered it the whole disk."""
    for v in ("MAID_MCP_ROOTS", "MAID_ROOTS"):
        monkeypatch.delenv(v, raising=False)
    for cwd in ("/", str(home), str(tmp_path)):
        monkeypatch.chdir(cwd)
        with pytest.raises(confine.ConfineError, match="MAID_MCP_ROOTS"):
            confine._paths(_ns(cmd="mcp"))
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setenv("MAID_ROOTS", str(samples))  # the name maid_open always read
    ro, _ = confine._paths(_ns(cmd="mcp"))
    assert str(samples) in ro
    monkeypatch.setenv("MAID_MCP_ROOTS", str(home))
    with pytest.raises(confine.ConfineError, match="home folder"):
        confine._paths(_ns(cmd="mcp"))


def test_an_input_folder_that_holds_home_is_refused(home):
    with pytest.raises(confine.ConfineError, match="home folder"):
        confine._paths(_ns(cmd="report", samples="/"))


def test_only_a_trusted_file_loosens_the_filter(tmp_path, monkeypatch):
    """S4: --no-risky alone, on a file nobody vouched for, ran the whole analysis with ptrace, mount and
    nested namespaces allowed."""
    from maid import authority, risk
    f = tmp_path / "prog"
    f.write_bytes(b"\x7fELF")
    assert not confine.tracing(_ns(binary=str(f)))
    assert not confine.tracing(_ns(binary=str(f), risky=False))
    assert not confine.tracing(_ns(cmd="trace", binary=str(f), risky=False))
    monkeypatch.setattr(authority, "confirm_on_terminal", lambda *a, **k: True)
    risk.trust(argparse.Namespace(path=str(f), sha256=risk.file_sha256(str(f))), blocks=[])
    assert confine.tracing(_ns(binary=str(f), risky=False))
    assert confine.tracing(_ns(cmd="trace", binary=str(f), risky=False))
    for cmd in ("eval", "compare-agents"):  # these name the file they run otherwise
        assert confine.tracing(_ns(cmd=cmd, stripped=str(f), risky=False))
        assert not confine.tracing(_ns(cmd=cmd, stripped=str(f)))
    other, db = tmp_path / "other", tmp_path / "maid.db"
    other.write_bytes(b"\x7fELF other")
    db.write_bytes(b"SQLite format 3\0" + bytes(84))
    assert confine.tracing(_ns(cmd="diff", old=str(f), new=str(db), risky=False))
    assert not confine.tracing(_ns(cmd="diff", old=str(f), new=str(other), risky=False))
    assert not confine.tracing(_ns(cmd="diff", old=str(db), new=str(db), risky=False))
    assert not confine.tracing(_ns(cmd="bench", binary=None, risky=False))
    assert not confine.tracing(_ns(cmd="trace", binary=str(f), risky=True)) and not confine.tracing(_ns(binary=str(f)))
    lst = tmp_path / "bad.txt"
    lst.write_text(risk.file_sha256(str(f)))
    monkeypatch.setenv("MAID_MALWARE_HASHES", str(lst))
    assert not confine.tracing(_ns(binary=str(f), risky=False))
    monkeypatch.delenv("MAID_MALWARE_HASHES")
    f.write_bytes(b"\x7fELF changed")
    assert not confine.tracing(_ns(binary=str(f), risky=False))
    assert not confine.tracing(_ns(binary=str(tmp_path / "gone"), risky=False))


def test_trust_add_parses_the_file_inside_the_fence(tmp_path, monkeypatch, capsys):
    """docs/CONFINE.md said `maid trust` only hashes the file; `add` and `check` also took it apart, as you,
    with everything in reach."""
    from maid import authority, cli
    f = tmp_path / "prog"
    f.write_bytes(b"\x7fELF")
    monkeypatch.setattr(cli, "open_binary", lambda p: pytest.fail("parsed outside the fence"))
    monkeypatch.setattr(authority, "confirm_on_terminal", lambda *a, **k: True)
    ran = []
    code = [0]
    monkeypatch.setattr(confine, "launch", lambda args, argv: ran.append((args.action, argv)) or code[0])
    assert cli.main(["trust", "add", str(f)]) == 0
    assert ran[0][0] == "signals" and ran[0][1][-3:] == ["trust", "signals", str(f)]
    assert cli.main(["trust", "check", str(f)]) == 0 and ran[1][0] == "check"
    assert cli.main(["trust", "remove", str(f)]) == 0 and len(ran) == 2
    for code[0], word in ((cli.SIGNS_FOUND, "will not trust"), (4, "could not be checked")):
        assert cli.main(["trust", "add", str(f)]) == 2
        assert word in capsys.readouterr().err
    from maid import risk
    assert not risk.trusted_list()


def _relay_args(**kw):
    d = dict(cmd="run", endpoint="http://127.0.0.1:8080/v1", provider="local", model_name="q", judge_endpoint=None,
             judge_provider=None, judge_model_name=None, fallback_endpoint=None, fallback_model_name=None,
             synth_endpoint=None, synth_provider=None, synth_model_name=None)
    return argparse.Namespace(**{**d, **kw})


def test_relays_for_each_model_of_a_run(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "K")
    relays, rewrites, hosted, approved = confine._relays(_relay_args(
        provider="anthropic", endpoint="https://api.anthropic.com", model_name=None))
    r, = relays
    assert r["paid"] and r["headers"] == {"x-api-key": "K"} and r["policy"].models == {"claude-opus-5-5"}
    assert "https://api.anthropic.com" in approved  # else the confined side is refused its own model
    # a gateway in front of the provider: the relay goes there, not to the provider's own address
    (r,), _, hosted, _ = confine._relays(_relay_args(provider="anthropic", endpoint="https://gw.example/claude"))
    assert r["base"] == "https://gw.example" and r["policy"].paths == {"/claude"}
    assert hosted["anthropic"].endswith("/claude")
    # a local writer, a hosted judge, a server elsewhere as the fallback
    relays, rewrites, hosted, _ = confine._relays(_relay_args(
        judge_provider="anthropic", judge_endpoint="https://api.anthropic.com", judge_model_name="claude-haiku-5-5",
        fallback_endpoint="http://10.1.2.3:80/v1", fallback_model_name="f"))
    here, there, api = relays
    assert here["local"] and here["policy"].models is None and here["port"] == 8080
    assert not there["local"] and {"q", "f"} <= there["policy"].models and there["policy"].paths == {"/v1"}
    assert api["policy"].models == {"claude-haiku-5-5"}
    new = rewrites["http://10.1.2.3:80"]
    assert confine._rewrite(["http://10.1.2.3:80/v1", "--x=http://10.1.2.3:80/v1", "http://10.1.2.3:8000/v1"],
                            rewrites) == [f"{new}/v1", f"--x={new}/v1", "http://10.1.2.3:8000/v1"]
    monkeypatch.setenv("MAID_FALLBACK_ENDPOINT", "http://10.1.2.3:80/v1")
    env = confine._child_env({"token": "t"}, rewrites)
    assert env["MAID_FALLBACK_ENDPOINT"] == f"{new}/v1" and env["MAID_API_KEY"] == "t" and "ANTHROPIC_API_KEY" not in env
    with pytest.raises(confine.ConfineError, match="two addresses"):
        confine._relays(_relay_args(provider="anthropic", endpoint="https://gw.example", judge_provider="anthropic",
                                    judge_endpoint="https://api.anthropic.com"))


def test_the_broker_answers_only_with_the_token(tmp_path):
    sock = str(tmp_path / "b.sock")
    srv = confine._serve_unix(sock, confine._broker_handler({"http://ok:1/v1"}, threading.Lock(), False, token="t"))
    ask = {"op": "require_user", "action": "remote-endpoint", "for_": "http://ok:1/v1"}

    def call(extra):
        with socket.socket(socket.AF_UNIX) as c:
            c.connect(sock)
            c.sendall(json.dumps({**ask, **extra}).encode() + b"\n")
            return c.makefile("rb").readline()
    assert call({}) == call({"token": "x"}) == call({"token": 1}) == b""
    assert json.loads(call({"token": "t"})) == {"ok": True}
    srv.shutdown()


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_kept_folders_are_readonly_in_the_fence(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / "src").mkdir()
    keep = confine._keep_readonly([str(repo)], [str(repo / "src")])
    argv = confine.bwrap_argv(shutil.which("bwrap"), confine._python_paths(), [str(repo)], [], tempfile.mkdtemp(),
                              str(repo), None, trace=False, keep=keep)
    code = """
import os, sys
def t(f):
    try: f(); return 1
    except OSError: return 0
r = sys.argv[1]
print(t(lambda: open(r + "/x", "w")), t(lambda: open(r + "/.git/hooks/pre-commit", "w")), t(lambda: open(r + "/src/x.py", "w")),
      t(lambda: os.rename(r + "/src", r + "/old")), t(lambda: os.rename(r + "/.git", r + "/g")))
"""
    p = subprocess.run([*argv, sys.executable, "-s", "-c", code, str(repo)], capture_output=True, text=True)
    if p.returncode and "namespace" in p.stderr.lower():
        pytest.skip(p.stderr.strip())
    assert p.stdout.split() == ["1", "0", "0", "0", "0"], p.stderr


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_a_planted_link_stops_the_real_command(home, elf_pair):
    out = home / "runs" / "out"
    (out / "maid.db").symlink_to(home / ".config" / "systemd" / "user" / "x.db")
    p = subprocess.run([sys.executable, "-m", "maid", "run", elf_pair[0], "--db", str(out / "maid.db")],
                       capture_output=True, text=True, timeout=100, env=dict(os.environ, MAID_CONFINE_CGROUP="0"))
    assert p.returncode == 4 and "symbolic link" in p.stderr
    assert not list((home / ".config" / "systemd" / "user").iterdir())


class _Claude(_Echo):
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.seen.append((self.path, self.headers.get("x-api-key")))
        self._send({"id": "m", "type": "message", "role": "assistant", "model": body["model"], "stop_reason": "end_turn",
                    "content": [{"type": "text", "text": "{}"}], "usage": {"input_tokens": 20000, "output_tokens": 5000}})

    def do_GET(self):
        self.seen.append((self.path, self.headers.get("x-api-key")))
        self._send({"id": "claude-opus-5-5", "type": "model", "display_name": "x", "created_at": "2026-01-01T00:00:00Z"})

    def _send(self, obj):
        d = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_a_confined_hosted_run_end_to_end(home, tmp_path, elf_pair):
    """The real command against a stand-in for the provider: the key is added outside, only the two calls maid
    makes arrive, and the run stops paying at --max-usd."""
    pytest.importorskip("anthropic")
    from http.server import ThreadingHTTPServer
    api = ThreadingHTTPServer(("127.0.0.1", 0), _Claude)
    _Claude.seen = []
    threading.Thread(target=api.serve_forever, daemon=True).start()
    env = {k: v for k, v in os.environ.items() if k not in ("MAID_API_KEY", "MAID_MAX_USD")}
    env |= {"ANTHROPIC_API_KEY": "REAL", "MAID_CONFINE_CGROUP": "0"}
    p = subprocess.run([sys.executable, "-m", "maid", "run", elf_pair[0], "--provider", "anthropic", "--endpoint",
                        f"http://127.0.0.1:{api.server_address[1]}", "--out", str(home / "runs" / "out"),
                        "--max-usd", "0.9", "--model-wait", "1"], capture_output=True, text=True, timeout=300, env=env)
    api.shutdown()
    if "user namespaces" in p.stderr:
        pytest.skip(p.stderr.strip())
    assert p.returncode == 0, p.stderr[-2000:]
    assert {k for _, k in _Claude.seen} == {"REAL"}
    paths = [path for path, _ in _Claude.seen]
    assert set(paths) == {"/v1/models/claude-opus-5-5", "/v1/messages?beta=true"} or \
        set(paths) == {"/v1/models/claude-opus-5-5", "/v1/messages"}
    assert "the limit was reached" in p.stderr and 1 <= sum("messages" in x for x in paths) <= 5  # $0.18 a call


def _bpf(prog: bytes, nr: int, *args: int) -> int:
    """What a seccomp program answers for one x86-64 system call."""
    import struct
    data = struct.pack("<iIQ6Q", nr, 0xC000003E, 0, *(list(args) + [0] * 6)[:6])
    ins = list(struct.iter_unpack("<HBBI", prog))
    acc = pc = 0
    while True:
        code, jt, jf, k = ins[pc]
        pc += 1
        if code == 0x06:
            return k
        if code == 0x20:
            acc = int.from_bytes(data[k:k + 4], "little")
        else:
            pc += jt if {0x15: acc == k, 0x35: acc >= k, 0x45: bool(acc & k)}[code] else jf


@pytest.mark.skipif(confine.seccomp_program() is None, reason="x86-64 only")
def test_only_the_sockets_an_analysis_needs():
    """S11: a deny list of system calls says nothing about socket families, each its own kernel code."""
    prog = confine.seccomp_program()
    allow, refuse = 0x7FFF0000, 0x00050061
    unix, inet, inet6, netlink, vsock, packet, alg, bluetooth = 1, 2, 10, 16, 40, 17, 38, 31
    for args in ((unix, 1, 0), (inet, 1, 0), (inet, 1, 6), (inet, 2, 17), (inet6, 1, 0), (inet6, 2, 17), (netlink, 3, 0)):
        assert _bpf(prog, 41, *args) == allow, args
    for args in ((vsock, 1, 0), (packet, 3, 0), (alg, 5, 0), (bluetooth, 1, 0), (inet, 1, 132), (inet, 1, 262),
                 (inet6, 3, 58), (netlink, 3, 12), (netlink, 3, 16), (0, 1, 0)):
        assert _bpf(prog, 41, *args) == refuse, args
    assert _bpf(prog, 53, unix, 1, 0) == allow and _bpf(prog, 53, inet, 1, 0) == refuse
    # the rules around them still hold
    assert _bpf(prog, 0) == _bpf(prog, 42) == _bpf(prog, 56, 0x1200011) == allow  # read, connect, fork
    assert _bpf(prog, 101) == _bpf(prog, 56, 0x10000000) == 0x00050001  # ptrace, clone into a user namespace
    assert _bpf(prog, 435) == 0x00050026
    assert _bpf(confine.seccomp_program(trace=True), 41, packet, 3, 0) == allow


FULL = r"""
import os, socket, sys
def t(f):
    try: f(); return "ok"
    except OSError as e: return e.strerror.split()[0]
def fill(p):
    n = 0
    try:
        with open(p, "wb") as f:
            while n < 1400:
                f.write(bytes(1 << 20)); n += 1
    except OSError: pass
    os.unlink(p)
    return n
import multiprocessing
multiprocessing.Lock()
print(t(lambda: open("/x", "w")), t(lambda: open("/dev/x", "w")), t(lambda: open("/dev/null", "w").write("x")),
      t(lambda: open(sys.argv[1] + "/y", "w")), t(lambda: socket.socket(socket.AF_VSOCK)),
      len(socket.if_nameindex()), fill("/tmp/f"), fill(os.path.expanduser("~/f")), fill("/dev/shm/f"), sep="|")
"""


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_memory_backed_folders_are_bounded(tmp_path, home):
    """S6: /tmp, the empty home, /dev and the root itself lay in memory without a limit."""
    out = home / "runs" / "out"
    argv, env = confine.bwrap_argv(shutil.which("bwrap"), confine._python_paths(), [str(out)], [], tempfile.mkdtemp(),
                                   str(out), None, trace=False), {"HOME": str(home)}
    prog = confine.seccomp_program()
    with tempfile.TemporaryFile() as f:
        if prog:
            f.write(prog)
            f.seek(0)
            argv += ["--seccomp", str(f.fileno())]
        p = subprocess.run([*argv, sys.executable, "-s", "-c", FULL, str(out)], capture_output=True, text=True,
                           pass_fds=[f.fileno()], env=env)
    if p.returncode and "namespace" in p.stderr.lower():
        pytest.skip(p.stderr.strip())
    root, dev, null, y, vsock, ifaces, tmp, hm, shm = p.stdout.strip().split("|")
    assert (root, dev, null, y, ifaces) == ("Read-only", "Read-only", "ok", "ok", "1"), p.stderr
    assert vsock == "Address" or not prog  # "Address family not supported"
    if confine._bwrap_has(shutil.which("bwrap"), "--size"):
        assert int(tmp) <= 1024 and int(hm) <= 64 and int(shm) <= 64


def test_the_knowledge_base_is_readonly_for_an_analysis(tmp_path, monkeypatch):
    """S8: a run that a sample took over could plant labels that later runs cite."""
    from maid import kb
    p = tmp_path / "know" / "kb.sqlite"
    monkeypatch.setenv("MAID_KB", str(p))
    assert not any("know" in x for x in sum(confine._paths(_ns(cmd="run")), []))  # none yet: nothing to show
    kb.connect(create=True).close()
    for cmd in ("run", "worker", "eval", "bench", "diff", "compare-agents"):
        ro, rw = confine._paths(_ns(cmd=cmd))
        assert str(p) in ro and str(p.parent) not in rw
    for cmd in ("kb", "feedback"):
        assert str(p.parent) in confine._paths(_ns(cmd=cmd))[1]


@pytest.mark.skipif(not LINUX_BWRAP, reason="needs Linux and bubblewrap")
def test_a_confined_run_reads_the_knowledge_base(tmp_path, elf_pair, home, monkeypatch):
    import sqlite3

    from maid import kb
    from maid.binary import open_binary
    b = open_binary(elf_pair[0])
    p = tmp_path / "know" / "kb.sqlite"
    con = kb.connect(str(p), create=True)
    lo = next(f.lo for f in __import__("maid.inventory", fromlist=["inventory"]).inventory(b) if f.name == "checksum")
    hi = next(f.hi for f in __import__("maid.inventory", fromlist=["inventory"]).inventory(b) if f.lo == lo)
    with kb.revision(con, "test"):
        kb.add(con, "known_checksum", kb.describe(b, lo, hi), "libx", "1", "symbols", {})
    con.execute("DROP TABLE analyst_bands")  # as an older maid would have left it
    con.commit()
    con.close()
    before = p.read_bytes()
    env = dict(os.environ, MAID_KB=str(p), MAID_CONFINE_CGROUP="0")
    r = subprocess.run([sys.executable, "-m", "maid", "run", elf_pair[1], "--out", str(home / "runs" / "out"), "--quiet"],
                       capture_output=True, text=True, timeout=200, env=env)
    if "user namespaces" in r.stderr:
        pytest.skip(r.stderr.strip())
    assert r.returncode == 0, r.stderr[-2000:]
    texts = [t for t, in sqlite3.connect(home / "runs" / "out" / "maid.db").execute(
        "SELECT text FROM evidence WHERE tool = 'kb.match'")]
    assert any("known_checksum" in t for t in texts)
    assert p.read_bytes() == before


def test_an_unconfirmed_memory_safe_state_is_dropped(monkeypatch, tmp_path, elf_pair):
    """S9: the variable alone turned memory safety off in an unconfined run, with no question asked."""
    from maid import authority, cli, unsafe
    seen = []
    monkeypatch.setattr(cli, "cmd_xcheck", lambda a: 0)

    def state():
        seen.append(unsafe.mode())
        return 0
    monkeypatch.setattr(cli, "cmd_trust", lambda a: state())
    monkeypatch.setenv(confine.ENV_OFF, "1")
    monkeypatch.setenv(unsafe.ENV, "off-flagged")
    monkeypatch.delenv(unsafe.PROOF_ENV, raising=False)
    cli.main(["trust", "list"])
    monkeypatch.setenv(unsafe.ENV, "off")
    monkeypatch.setenv(unsafe.PROOF_ENV, json.dumps({"body": {"memory_safe": "off", "pid": os.getpid()}, "mac": "0" * 64}))
    cli.main(["trust", "list"])
    assert seen == ["on", "on"]
    monkeypatch.setattr(authority, "confirm_on_terminal", lambda *a, **k: True)
    authority.grant("memory-safe-off")
    unsafe.turn_off("off", "test")
    cli.main(["trust", "list"])  # this process asked the user
    assert seen[-1] == "off"
    code = "import os; from maid import unsafe; unsafe.settle(); print(unsafe.mode())"
    run = [sys.executable, "-c", code]
    env = dict(os.environ)
    assert subprocess.run(run, capture_output=True, text=True, env=env).stdout.strip() == "off"  # a --procs worker
    far = subprocess.run([sys.executable, "-c", "import subprocess, sys; subprocess.run(sys.argv[1:])", *run],
                         capture_output=True, text=True, env=env)
    assert far.stdout.strip() == "on"  # anything further away
    unsafe.turn_on()
    assert unsafe.ENV not in os.environ and unsafe.PROOF_ENV not in os.environ
    # inside the fence (`maid mcp` with a grant) there is no key to sign with, and none is needed
    monkeypatch.setenv(confine.ENV_INSIDE, json.dumps({"memory_safe": "on"}))
    monkeypatch.setattr(authority, "require_user", lambda *a, **k: None)
    monkeypatch.setattr(authority, "_key", lambda: pytest.fail("read the grant key inside the fence"))
    unsafe.turn_off("off", "test")
    assert unsafe.mode() == "off" and unsafe.PROOF_ENV not in os.environ
    unsafe.turn_on()


def test_a_knowledge_base_that_cannot_be_read_is_skipped(tmp_path, monkeypatch, capsys):
    from maid import kb
    p = tmp_path / "kb.sqlite"
    p.write_bytes(b"not a database at all" * 100)
    monkeypatch.setattr(kb.os, "access", lambda *a: False)
    assert kb.connect(str(p)) is None and "cannot be read" in capsys.readouterr().err
