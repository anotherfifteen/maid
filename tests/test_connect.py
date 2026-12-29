"""maid connect: Hermes Agent as a client of maid's MCP server, Magnitude as maid's model server."""

import json
import math
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from maid import connect
from maid.cli import main
from maid.llm import ModelError, OpenAICompatModel, json_object

ENTRY = connect.hermes_entry("/venv/bin/python", ["/samples"], connect.MAGNITUDE_URL, "qwen4-35b-a3b")


class Magnitude:
    """A server that behaves as Magnitude's documentation says: the API under /inference/v1, /health at
    the root, no /props, and only the exact ids it lists. schema: "enforce" (replies are the JSON asked
    for), "ignore" (prose around the JSON) or "refuse" (a 400 naming response_format)."""

    def __init__(self, ids=("qwen4-35b-a3b",), schema="enforce", probs=True, think=False):
        self.seen = seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                out = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self):
                if self.path == "/inference/v1/models":
                    return self._send(200, {"data": [{"id": i} for i in ids]})
                self._send(200 if self.path == "/health" else 404, {})

            def do_POST(self):
                b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(b)
                if self.path != "/inference/v1/chat/completions" or b.get("model") not in ids:
                    return self._send(404, {"error": {"message": f"model {b.get('model')!r} not found"}})
                if "chat_template_kwargs" in b:
                    return self._send(400, {"error": {"message": "unknown field chat_template_kwargs"}})
                if "response_format" in b and schema == "refuse":
                    return self._send(400, {"error": {"message": "response_format json_schema is not supported"}})
                if b.get("max_tokens") == 1:
                    c = {"message": {"content": "Yes"}, "finish_reason": "length"}
                    if probs:
                        c["logprobs"] = {"content": [{"token": "Yes", "top_logprobs": [
                            {"token": "Yes", "logprob": math.log(0.9)}, {"token": "No", "logprob": math.log(0.1)}]}]}
                else:
                    answer = json.dumps({"sum": 42, "even": True})
                    if schema != "enforce" or "response_format" not in b:
                        answer = ("<think>19 + 23</think>\n" if think else "") + f"Here it is:\n```json\n{answer}\n```"
                    c = {"message": {"content": answer}, "finish_reason": "stop"}
                self._send(200, {"choices": [c], "usage": {"prompt_tokens": 30, "completion_tokens": 9}})

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}/inference/v1"

    def model(self, name="qwen4-35b-a3b"):
        m = OpenAICompatModel(self.url, name)
        m.retry_delays = ()
        return m


@pytest.fixture()
def magnitude():
    made = []

    def make(**kw):
        made.append(Magnitude(**kw))
        return made[-1]
    yield make
    for s in made:
        s.srv.shutdown()


# ------------------------------------------------------------------ endpoint names
def test_magnitude_is_a_name_for_its_local_address():
    url = connect.MAGNITUDE_URL
    assert connect.expand_argv(["run", "x", "--endpoint", "magnitude", "--judge-endpoint=Magnitude"]) == \
        ["run", "x", "--endpoint", url, f"--judge-endpoint={url}"]
    # only as an endpoint: a file or a model of that name stays what it is
    assert connect.expand_argv(["run", "magnitude", "--model-name", "magnitude"]) == ["run", "magnitude", "--model-name", "magnitude"]
    env = {"MAID_ENDPOINT": "magnitude", "MAID_MCP_ENDPOINTS": "http://127.0.0.1:9/v1,magnitude", "MAID_MODEL": "magnitude"}
    connect.expand_env(env)
    assert env == {"MAID_ENDPOINT": url, "MAID_MCP_ENDPOINTS": f"http://127.0.0.1:9/v1,{url}", "MAID_MODEL": "magnitude"}


# ------------------------------------------------------------------ the model server
def test_a_server_that_ignores_the_schema_is_asked_in_words(magnitude):
    s = magnitude(schema="ignore", think=True)
    m = s.model()
    assert m._chat(connect.PROBE_ASK, connect.PROBE_SCHEMA) == {"sum": 42, "even": True}
    assert m.plain and "response_format" not in s.seen[-1] and "JSON schema" in s.seen[-1]["messages"][-1]["content"]
    assert m._refused == ("chat_template_kwargs",)
    n = len(s.seen)
    m._chat(connect.PROBE_ASK, connect.PROBE_SCHEMA)  # decided once: one request from now on
    assert len(s.seen) == n + 1


def test_a_server_that_refuses_the_schema_is_asked_in_words(magnitude):
    s = magnitude(schema="refuse")
    m = s.model()
    assert m._chat(connect.PROBE_ASK, connect.PROBE_SCHEMA) == {"sum": 42, "even": True} and m.plain


def test_a_server_that_enforces_the_schema_is_asked_as_before(magnitude):
    s = magnitude()
    m = s.model()
    assert m._chat(connect.PROBE_ASK, connect.PROBE_SCHEMA) == {"sum": 42, "even": True} and not m.plain
    assert s.seen[-1]["messages"] == connect.PROBE_ASK and "response_format" in s.seen[-1]


def test_words_do_not_loosen_the_schema(magnitude):
    m = magnitude(schema="ignore").model()
    strict = {**connect.PROBE_SCHEMA, "properties": {"sum": {"type": "string"}, "even": {"type": "boolean"}}}
    with pytest.raises(ModelError, match="breaks the schema"):
        m._chat(connect.PROBE_ASK, strict)


def test_json_object_drops_thinking_and_fences():
    assert json_object('<think>{"no": 1}</think>\n```json\n{"a": 1}\n```') == '{"a": 1}'
    assert json_object('{"a": 1}') == '{"a": 1}' and json_object("no json") == "no json"


def test_the_one_served_model_is_used_when_none_is_named(magnitude, capsys):
    m = magnitude().model("qwen3.5-9b")
    assert connect.settle_model(m, given=False) is None
    assert m.model == "qwen4-35b-a3b" and m.name == "openai-compat:qwen4-35b-a3b"
    assert "serves one model" in capsys.readouterr().err


def test_a_named_model_is_never_swapped(magnitude):
    m = magnitude().model("mine")
    assert connect.settle_model(m, given=True) is None and m.model == "mine"


def test_several_models_and_none_named_is_an_error_with_the_list(magnitude):
    m = magnitude(ids=("a", "b")).model("qwen3.5-9b")
    why = connect.settle_model(m, given=False)
    assert "--model-name" in why and "a, b" in why and m.model == "qwen3.5-9b"


def test_llama_server_keeps_the_name_it_was_asked_under(magnitude, monkeypatch):
    m = magnitude().model("qwen3.5-9b")
    monkeypatch.setattr(m, "props", lambda: {"model_path": "/m/Qwen3.5-9B-Q4_K_M.gguf"})
    assert connect.settle_model(m, given=False) is None and m.model == "qwen3.5-9b"


def test_a_server_that_lists_nothing_is_left_alone():
    m = OpenAICompatModel("http://127.0.0.1:9/v1", "qwen3.5-9b")
    assert connect.settle_model(m, given=False) is None and m.model == "qwen3.5-9b"


def test_probe_reports_what_the_server_does(magnitude):
    rows = {w: (s, d) for s, w, d in connect.probe(magnitude(schema="ignore", probs=False).model())}
    assert rows["JSON replies"][0] == "ok" and "in words" in rows["JSON replies"][1]
    assert rows["token probabilities"][0] == "warn" and rows["token counts"][0] == "ok"
    assert "chat_template_kwargs" in rows["request fields"][1] and rows["context"][0] == "warn"
    rows = {w: (s, d) for s, w, d in connect.probe(magnitude().model())}
    assert "constrained by the server" in rows["JSON replies"][1] and rows["token probabilities"][0] == "ok"


def test_connect_magnitude_lists_models_and_probes(magnitude, capsys):
    s = magnitude(ids=("a", "b"))
    assert main(["connect", "magnitude", "--endpoint", s.url]) == 0
    out = capsys.readouterr().out
    assert "serves 2 models" in out and f"--endpoint {s.url} --model-name MODEL" in out and not s.seen
    assert main(["connect", "magnitude", "--endpoint", s.url, "--probe"]) == 2  # which of the two?
    assert main(["connect", "magnitude", "--endpoint", s.url, "--probe", "--model-name", "c"]) == 2
    assert main(["connect", "magnitude", "--endpoint", s.url, "--probe", "--model-name", "b"]) == 0
    assert "JSON replies" in capsys.readouterr().out and s.seen[0]["model"] == "b"


def test_connect_magnitude_says_when_nothing_answers(capsys):
    assert main(["connect", "magnitude", "--endpoint", "http://127.0.0.1:9/inference/v1"]) == 2
    assert "Open Magnitude" in capsys.readouterr().err


def test_naming_an_endpoint_asks_for_its_model(magnitude, tmp_path, capsys):
    """`maid run PROGRAM --endpoint URL` uses the model there, under the id the server serves."""
    from maid.cli import _author_model, resolve_providers
    import argparse
    s = magnitude()

    def args(**kw):
        a = argparse.Namespace(provider="local", model=None, endpoint=None, model_name=None, judge_provider=None,
                               judge_model_name=None, judge_endpoint=None)
        vars(a).update(kw)
        resolve_providers(a)
        return a
    a = args(endpoint=s.url)
    assert a.model == "openai" and not a.name_given
    assert _author_model(a).model == "qwen4-35b-a3b" and a.model_name == "qwen4-35b-a3b" and a.name_given
    assert args().model == "heuristic"
    assert args(endpoint=s.url, judge_model_name="j").model == "heuristic"  # judgebench: the server is the judge's
    assert args(endpoint=s.url, model="heuristic").model == "heuristic"
    # a hosted judge has its own server, so the endpoint is the writer's
    assert args(endpoint=s.url, judge_provider="anthropic", judge_model_name="j").model == "openai"
    # the writer's name is settled before it is compared with the judge's (--judge-self refuse)
    from maid.cli import _same_judge, _settle_author
    b = args(endpoint=s.url, judge_model_name="qwen4-35b-a3b", strict=False, judge="all")
    b.model = "openai"
    assert not _same_judge(b)
    _settle_author(b)
    assert b.model_name == "qwen4-35b-a3b" and _same_judge(b)


# ------------------------------------------------------------------ Hermes
def test_the_hermes_entry_starts_this_python_confined_to_the_roots():
    text = "\n".join(ENTRY)
    assert 'command: "/venv/bin/python"' in text and 'args: ["-m", "maid", "mcp"]' in text
    assert 'MAID_MCP_ROOTS: "/samples"' in text and 'cwd: "/samples"' in text
    assert f'MAID_ENDPOINT: "{connect.MAGNITUDE_URL}"' in text and 'MAID_MODEL: "qwen4-35b-a3b"' in text
    assert "MAID_ENDPOINT" not in "\n".join(connect.hermes_entry("p", ["/s"]))


def _load(text):
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load(text)


@pytest.mark.parametrize("before", [
    "",
    "model:\n  default: x\n",
    "model:\n  default: x",
    "mcp_servers:\n  fs:\n    command: npx\n    args: [a]\nmodel:\n  default: x\n",
    "mcp_servers:\n    fs:\n        command: npx\n\n# end\nmodel:\n  default: x\n",
    "mcp_servers: {}\nmodel:\n  default: x\n",
    "mcp_servers:   # none yet\n",
    "mcp_servers:\n  maid:\n    command: old\n    env:\n      A: b\n\n  fs:\n    command: npx\n",
    "mcp_servers:\n  fs:\n    command: npx\n  \"maid\":\n    command: old\n",
])
def test_merge_keeps_everything_else(before):
    after = connect.merge_yaml(before, ENTRY)
    assert connect.merge_yaml(after, ENTRY) == after  # writing twice changes nothing
    assert after.count("maid:") == 1 and "command: old" not in after
    for line in before.split("\n"):
        if line.strip() and "old" not in line and "A: b" not in line and "maid" not in line and "env:" not in line \
                and not line.startswith("mcp_servers"):
            assert line in after.split("\n")
    got = _load(after)
    assert got["mcp_servers"]["maid"]["command"] == "/venv/bin/python"
    assert got["mcp_servers"]["maid"]["env"]["MAID_MCP_ROOTS"] == "/samples"
    was = _load(before) or {}
    assert {k: v for k, v in got.items() if k != "mcp_servers"} == {k: v for k, v in was.items() if k != "mcp_servers"}
    others = {k: v for k, v in ((was.get("mcp_servers") or {}).items()) if k != "maid"}
    assert {k: v for k, v in got["mcp_servers"].items() if k != "maid"} == others


@pytest.mark.parametrize("before", ["mcp_servers: {fs: {command: npx}}\n", "mcp_servers: *shared\n",
                                    "mcp_servers:\n\tfs:\n\t\tcommand: npx\n", "mcp_servers:\n- a\n"])
def test_merge_refuses_what_it_cannot_edit_safely(before):
    with pytest.raises(connect.CannotMerge):
        connect.merge_yaml(before, ENTRY)


def test_connect_hermes_prints_by_default_and_writes_with_a_backup(tmp_path, capsys):
    cfg = tmp_path / "hermes" / "config.yaml"
    roots = tmp_path / "samples"
    argv = ["connect", "hermes", "--config", str(cfg), "--roots", str(roots), "--endpoint", "magnitude", "--model-name", "m"]
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert "mcp_servers:" in out and sys.executable in out and connect.MAGNITUDE_URL in out and not cfg.exists()
    assert main(argv + ["--write"]) == 0
    first = cfg.read_text()
    assert first.startswith("mcp_servers:\n  maid:\n") and roots.is_dir() and not os.path.exists(str(cfg) + ".maid-backup")
    cfg.write_text("model:\n  default: x\n" + first)
    os.chmod(cfg, 0o600)
    assert main(argv + ["--write"]) == 0
    assert cfg.read_text() == "model:\n  default: x\n" + first and os.stat(cfg).st_mode & 0o777 == 0o600
    assert (tmp_path / "hermes" / "config.yaml.maid-backup").read_text() == "model:\n  default: x\n" + first
    assert "maid_open" in capsys.readouterr().out
    skill = tmp_path / "hermes" / "skills" / "security" / "maid-dissect-binary" / "SKILL.md"
    assert "maid_validate" in skill.read_text()  # the steps for the agent, beside the config


def test_connect_hermes_refuses_the_home_folder_and_remote_servers(tmp_path, capsys):
    assert main(["connect", "hermes", "--roots", os.path.expanduser("~")]) == 2
    assert main(["connect", "hermes", "--roots", str(tmp_path), "--endpoint", "http://192.0.2.1:1/v1"]) == 2
    assert "only model servers on this machine" in capsys.readouterr().err


def test_the_entry_hermes_gets_starts_a_working_server(tmp_path):
    """What Hermes does with the entry: start the command with the env, speak MCP on its pipes."""
    import subprocess
    roots = tmp_path / "samples"
    roots.mkdir()
    env = {**os.environ, "MAID_MCP_ROOTS": str(roots), "MAID_HOME": str(tmp_path / "home"), "MAID_NO_CONFINE": "1"}
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "maid_open", "arguments": {"path": "/etc/hostname"}}}]
    r = subprocess.run([sys.executable, "-m", "maid", "mcp"], input="\n".join(map(json.dumps, msgs)) + "\n",
                       capture_output=True, text=True, env=env, cwd=roots, timeout=120)
    out = [json.loads(ln) for ln in r.stdout.splitlines()]
    assert [o["id"] for o in out] == [1, 2, 3], r.stderr
    assert any(t["name"] == "maid_open" for t in out[1]["result"]["tools"])
    assert out[2]["result"]["isError"] and "outside the folders" in out[2]["result"]["content"][0]["text"]


def test_a_remote_servers_relay_keeps_the_name_the_run_started_with(magnitude, monkeypatch):
    # confined, a server on another machine is reached through a relay that passes only the names
    # the run was started with (confine._relays): a name found inside would be refused on every request
    s = magnitude()
    m = s.model("qwen3.5-9b")
    port = int(s.url.split(":")[2].split("/")[0])
    monkeypatch.setenv("MAID_CONFINED", json.dumps({"named": [port]}))
    assert connect.settle_model(m, given=False) is None and m.model == "qwen3.5-9b"
    monkeypatch.setenv("MAID_CONFINED", json.dumps({"named": []}))
    assert connect.settle_model(m, given=False) is None and m.model == "qwen4-35b-a3b"


def test_merge_replaces_an_entry_with_comments_at_any_indent():
    import yaml
    old = ("mcp_servers:\n  maid:\n    command: old\n  # a note at the server level\n    env:\n"
           "      MAID_MCP_ROOTS: /old\n# at the margin\n    timeout: 5\n\n  # about other\n  other:\n    command: x\n")
    entry = connect.hermes_entry("/usr/bin/python3", ["/new"], None, None, None)
    out = connect.merge_yaml(old, entry)
    got = yaml.safe_load(out)["mcp_servers"]
    assert got["maid"]["env"]["MAID_MCP_ROOTS"] == "/new" and got["maid"]["timeout"] == 600
    assert got["other"] == {"command": "x"} and "# about other\n  other:" in out and "/old" not in out


@pytest.mark.parametrize("key", ['"mcp_servers"', "'mcp_servers'"])
def test_merge_extends_a_quoted_key_and_never_adds_a_second_one(key):
    import yaml
    entry = connect.hermes_entry("/usr/bin/python3", ["/new"], None, None, None)
    out = connect.merge_yaml(f"{key}:\n  other:\n    command: x\n", entry)
    assert out.count("mcp_servers") == 1 and set(yaml.safe_load(out)["mcp_servers"]) == {"other", "maid"}
    with pytest.raises(connect.CannotMerge):
        connect.merge_yaml("{model: a, mcp_servers: {other: {command: x}}}\n", entry)
