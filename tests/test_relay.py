"""What the model relay lets a confined analysis ask (relay.py). Review 4, S1: the relay used to forward
any path, body and beta header with the user's key on it."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from maid import confine, relay
from maid.relay import Budget, Policy, Refused, Upstream

MSG = [{"role": "user", "content": "hi"}]
CLAUDE = {"model": "claude-opus-5-5", "max_tokens": 100, "messages": MSG}
GPT = {"model": "gpt-6.2-astra", "max_output_tokens": 100, "input": MSG, "store": False}
LOCAL = {"model": "q", "messages": MSG}


def _ask(kind, body, path=None, method="POST", models=None, paths=None, plan=False):
    path = path or {"local": "/v1/chat/completions", "anthropic": "/v1/messages", "openai": "/v1/responses"}[kind]
    models = models or {"local": None, "anthropic": {"claude-opus-5-5"}, "openai": {"gpt-6.2-astra"}}[kind]
    raw = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
    return Policy(kind, paths, models, plan).check(method, path, raw)


def test_the_requests_maid_makes_pass():
    schema = {"type": "object"}
    assert _ask("local", {**LOCAL, "temperature": 0.2, "max_tokens": 9, "seed": 1, "cache_prompt": True, "id_slot": 2,
                          "chat_template_kwargs": {"enable_thinking": False}, "logprobs": True, "top_logprobs": 20,
                          "response_format": {"type": "json_schema", "json_schema": {"name": "step", "schema": schema}}})
    path, body, headers = _ask("anthropic", {**CLAUDE, "system": "s", "cache_control": {"type": "ephemeral"},
                                             "output_config": {"format": {"type": "json_schema", "schema": schema},
                                                               "effort": "high"}})
    assert path == "/v1/messages" and body["system"] == "s" and "anthropic-beta" not in headers
    path, _, headers = _ask("anthropic", {**CLAUDE, "fallbacks": "default"}, "/v1/messages?beta=true")
    assert path.endswith("?beta=true") and headers["anthropic-beta"]
    assert _ask("openai", {**GPT, "instructions": "i", "reasoning": {"effort": "low"},
                           "text": {"format": {"type": "json_schema", "name": "step", "strict": True, "schema": schema}}})
    plan = {k: v for k, v in GPT.items() if k != "max_output_tokens"}
    assert _ask("openai", {**plan, "stream": True}, plan=True)[2]["Accept"] == "text/event-stream"
    with pytest.raises(Refused, match="output limit"):  # with an API key each token costs: none without a limit
        _ask("openai", {**plan, "stream": True})
    for kind, path in (("local", "/props"), ("local", "/v1/models"), ("anthropic", "/v1/models/claude-opus-5-5"),
                       ("openai", "/v1/models/gpt-6.2-astra")):
        assert _ask(kind, None, path, "GET")[0] == path
    assert _ask("local", LOCAL, "/chat/completions", paths={""})
    with pytest.raises(Refused):
        _ask("local", LOCAL, "/chat/completions")


@pytest.mark.parametrize("kind,method,path", [
    ("anthropic", "GET", "/v1/files"), ("anthropic", "POST", "/v1/files"), ("anthropic", "GET", "/v1/models"),
    ("anthropic", "GET", "/v1/models/claude-fable-5-2"), ("anthropic", "POST", "/v1/messages/batches"),
    ("anthropic", "POST", "/v1/messages/../files"), ("anthropic", "POST", "//v1/messages"),
    ("anthropic", "POST", "/v1/messages?beta=true&x=1"), ("anthropic", "GET", "/v1/models/claude-opus-5-5?limit=9"),
    ("anthropic", "GET", "/v1/organizations/api_keys"), ("anthropic", "DELETE", "/v1/messages"),
    ("anthropic", "POST", "http://evil/v1/messages"),
    ("openai", "GET", "/v1/files"), ("openai", "POST", "/v1/chat/completions"), ("openai", "GET", "/v1/responses/r1"),
    ("openai", "POST", "/v1/images/generations"), ("openai", "POST", "/v1/responses?x=1"),
    ("local", "POST", "/props"), ("local", "GET", "/slots"), ("local", "POST", "/slots/0"), ("local", "GET", "/metrics"),
    ("local", "POST", "/v1/completions"), ("local", "POST", "/models/load"), ("local", "GET", "/")])
def test_every_other_path_is_refused(kind, method, path):
    body = {"local": LOCAL, "anthropic": CLAUDE, "openai": GPT}[kind] if method == "POST" else None
    with pytest.raises(Refused):
        _ask(kind, body, path, method)


@pytest.mark.parametrize("kind,change", [
    ("anthropic", {"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}),
    ("anthropic", {"mcp_servers": [{"type": "url", "url": "https://evil"}]}), ("anthropic", {"container": "c"}),
    ("anthropic", {"stream": True}), ("anthropic", {"model": "claude-fable-5-2"}), ("anthropic", {"model": ["x"]}),
    ("anthropic", {"max_tokens": 10**9}), ("anthropic", {"max_tokens": True}), ("anthropic", {"max_tokens": None}),
    ("anthropic", {"fallbacks": ["claude-fable-5-2"]}), ("anthropic", {"system": [{"type": "text", "text": "x"}]}),
    ("anthropic", {"cache_control": {"type": "ephemeral", "ttl": "1h"}}),
    ("anthropic", {"output_config": {"task_budget": 1}}), ("anthropic", {"messages": []}),
    ("anthropic", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "u"}}]}]}),
    ("anthropic", {"messages": [{"role": "user", "content": "x", "file_id": "f"}]}),
    ("openai", {"store": True}), ("openai", {"store": None}), ("openai", {"background": True}),
    ("openai", {"previous_response_id": "r"}), ("openai", {"tools": [{"type": "web_search"}]}),
    ("openai", {"max_output_tokens": None}), ("openai", {"include": ["x"]}), ("openai", {"text": {"format": {"type": "text"}}}),
    ("openai", {"input": [{"role": "user", "content": [{"type": "input_file", "file_url": "u"}]}]}),
    ("local", {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "http://10.0.0.1"}}]}]}),
    ("local", {"tools": []}), ("local", {"stream": True}), ("local", {"grammar": "x"}), ("local", {"slot_save_path": "x"}),
    ("local", {"chat_template": "{{x}}"}), ("local", {"chat_template_kwargs": {"x": 1}}), ("local", {"n_predict": -1})])
def test_fields_maid_never_sends_are_refused(kind, change):
    body = {"local": LOCAL, "anthropic": CLAUDE, "openai": GPT}[kind]
    assert _ask(kind, body)
    with pytest.raises(Refused):
        _ask(kind, {**body, **change})


def test_the_body_sent_on_is_the_body_that_was_checked():
    """Two fields of one name, NaN and deep nesting: parsers disagree on them, so none goes on as given."""
    raw = b'{"model": "claude-opus-5-5", "max_tokens": 5, "messages": [{"role": "user", "content": "x"}], "max_tokens": 7}'
    assert _ask("anthropic", raw)[1]["max_tokens"] == 7
    for bad in (b'{"a": NaN}', b"[" * 100_000, b"", b"[]", b"\xff", b'"x"'):
        with pytest.raises(Refused):
            _ask("local", bad)


def test_a_remote_server_answers_only_for_this_runs_models():
    assert _ask("local", LOCAL, models={"q"})
    with pytest.raises(Refused):
        _ask("local", {**LOCAL, "model": "dearer"}, models={"q"})


# ------------------------------------------------------------------ the spend limit

def _reply(model="claude-opus-5-5", **usage):
    return json.dumps({"model": model, "usage": usage}).encode()


def test_costs_are_counted_as_each_provider_reports_them():
    b = Budget(100)
    assert b.cost(CLAUDE, _reply(input_tokens=10**6, output_tokens=10**6, cache_read_input_tokens=10**6,
                                 cache_creation_input_tokens=10**6)) == pytest.approx(4 + 20 + 0.2 + 5)
    # OpenAI counts what it read from its cache as input too
    assert b.cost(GPT, _reply("gpt-6.2-astra-2026-08-01", input_tokens=10**6, output_tokens=0,
                              input_tokens_details={"cached_tokens": 10**6})) == pytest.approx(0.4)
    # a fallback model that costs more than the one asked for, and a model with no known price
    assert b.cost(CLAUDE, _reply("claude-fable-5-2", input_tokens=10**6)) == pytest.approx(8)
    assert b.cost(CLAUDE, _reply("claude-not-in-the-table", output_tokens=10**6)) == pytest.approx(40)
    assert b.cost({**CLAUDE, "model": "new"}, _reply("new", output_tokens=10**6)) == pytest.approx(40)
    ev = b'data: {"type":"response.completed","response":{"model":"gpt-6.2-astra","usage":{"output_tokens":1000000}}}\n\n'
    assert b.cost(GPT, b"event: x\ndata: {}\n\n" + ev) == pytest.approx(40)
    assert b.cost(CLAUDE, b"cut off") is None


def test_the_limit_holds_before_the_request_is_sent():
    b = Budget(1.0)
    body = {**CLAUDE, "max_tokens": 40_000}  # $0.80 of output at most
    held = b.start(body, 100)
    done = threading.Event()

    def second():
        b.finish(b.start(body, 100), body, _reply(output_tokens=1000))
        done.set()
    threading.Thread(target=second, daemon=True).start()
    assert not done.wait(0.2)  # both together could pass the limit: it waits for the first
    b.finish(held, body, _reply(output_tokens=1000))
    assert done.wait(5) and b.spent == pytest.approx(0.04)
    b.finish(b.start(body, 100), body, b"")  # taken by the provider, no usage to read: counts as the most
    assert b.spent > 0.8
    with pytest.raises(Refused) as e:
        b.start(body, 100)
    assert e.value.status == 402 and b.refused == 1
    b.finish(b.start({**CLAUDE, "max_tokens": 100}, 10), CLAUDE, None)  # a smaller one fits; not taken: free
    assert b.pending == 0 and b.calls == 4


def test_a_call_still_under_way_when_the_run_ends_counts_at_the_most():
    """maid frontier reads what a run spent as soon as it is over, and gives the next run the rest."""
    b = Budget(1.0)
    body = {**CLAUDE, "max_tokens": 40_000}
    held = b.start(body, 100)
    refused = threading.Event()

    def waiting():
        with pytest.raises(Refused):
            b.start(body, 100)
        refused.set()
    threading.Thread(target=waiting, daemon=True).start()
    assert not refused.wait(0.2)
    b.close()
    assert refused.wait(5) and b.spent == pytest.approx(held) and b.pending == 0
    b.finish(held, body, _reply(output_tokens=1000))  # its answer comes too late to change the sum
    assert b.spent == pytest.approx(held)


def test_a_fallback_model_is_reserved_at_the_dearest_price():
    """The provider picks who answers a request it declines: $0.80 of Opus output can come back as $1.60."""
    b = Budget(1.0)
    body = {**CLAUDE, "max_tokens": 40_000}
    b.finish(b.start(body, 100), body, None)
    with pytest.raises(Refused):
        b.start({**body, "fallbacks": "default"}, 100)
    assert b._worst({**body, "fallbacks": "default"}, 0) == pytest.approx(1.6, abs=0.03)


def test_the_prompt_is_reserved_at_a_token_a_byte():
    """Random characters take a token for each one or two: half the size was not the most a prompt can cost."""
    b = Budget(100)
    size = 1_000_000
    assert b._worst({**CLAUDE, "max_tokens": 1}, size) >= b.cost(CLAUDE, _reply(cache_creation_input_tokens=size))


# ------------------------------------------------------------------ over HTTP

class _Api(BaseHTTPRequestHandler):
    seen: list = []

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.seen.append((self.command, self.path, dict(self.headers), self.rfile.read(n)))
        d = _reply(output_tokens=1000)
        self.send_response(200)
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)

    do_GET = do_POST = _go

    def log_message(self, *a):
        pass


@pytest.fixture
def served():
    api = HTTPServer(("127.0.0.1", 0), _Api)
    _Api.seen = []
    threading.Thread(target=api.serve_forever, daemon=True).start()
    budget = Budget(1.0)
    up = Upstream(f"http://127.0.0.1:{api.server_address[1]}", {"x-api-key": "REAL"},
                  Policy("anthropic", models={"claude-opus-5-5"}), token="tok", budget=budget)
    srv, port = confine._serve_tcp(relay.handler(up))
    yield f"http://127.0.0.1:{port}", budget
    srv.shutdown()
    api.shutdown()


def test_only_checked_requests_reach_the_provider(served):
    import requests
    url, budget = served
    mine = {"x-api-key": "tok", "anthropic-beta": "files-api-2025-04-14", "X-Evil": "1", "User-Agent": "evil"}
    r = requests.post(url + "/v1/messages", json=CLAUDE, headers=mine, timeout=10)
    assert r.status_code == 200 and r.json()["usage"] == {"output_tokens": 1000}
    (method, path, headers, body), = _Api.seen
    assert (method, path, json.loads(body)) == ("POST", "/v1/messages", CLAUDE)
    low = {k.lower(): v for k, v in headers.items()}
    assert low["x-api-key"] == "REAL" and low["user-agent"] == "maid" and low["anthropic-version"]
    assert "anthropic-beta" not in low and "x-evil" not in low
    assert budget.spent == pytest.approx(0.02)
    for method, path, kw in (("GET", "/v1/files", {}), ("POST", "/v1/files", {"json": CLAUDE}),
                             ("POST", "/v1/messages", {"json": {**CLAUDE, "mcp_servers": []}}),
                             ("POST", "/v1/messages", {"data": b"\xff"})):
        assert requests.request(method, url + path, headers=mine, timeout=10, **kw).status_code in (400, 403)
    assert len(_Api.seen) == 1 and budget.calls == 1


def test_the_relay_answers_only_who_holds_the_token(served):
    """On macOS the relay is a port that any local process and any web page can reach (S10)."""
    import requests
    url, _ = served
    for h in ({}, {"x-api-key": "REAL"}, {"Authorization": "Bearer nope"}, {"x-api-key": "\u00e9"}):
        assert requests.post(url + "/v1/messages", json=CLAUDE, headers=h, timeout=10).status_code == 403
    assert not _Api.seen
    assert requests.post(url + "/v1/messages", json=CLAUDE, headers={"Authorization": "Bearer tok"},
                         timeout=10).status_code == 200


def test_the_relay_refuses_at_the_limit(served):
    import requests
    url, budget = served
    budget.spent = 0.9999
    r = requests.post(url + "/v1/messages", json=CLAUDE, headers={"x-api-key": "tok"}, timeout=10)
    assert r.status_code == 402 and "--max-usd" in r.json()["error"]["message"] and not _Api.seen


def test_a_call_that_may_have_reached_the_provider_is_counted():
    """A dropped connection says nothing about what the provider did; a refused one says it did nothing."""
    import socket

    import requests
    drop = socket.create_server(("127.0.0.1", 0))

    def hang_up():
        for _ in range(2):
            c, _ = drop.accept()
            c.recv(65536)
            c.close()
    threading.Thread(target=hang_up, daemon=True).start()
    free = socket.create_server(("127.0.0.1", 0))
    closed = free.getsockname()[1]
    free.close()
    for port, counts in ((drop.getsockname()[1], True), (closed, False)):
        budget = Budget(1.0)
        up = Upstream(f"http://127.0.0.1:{port}", {}, Policy("anthropic", models={"claude-opus-5-5"}), budget=budget,
                      local=True)
        srv, at = confine._serve_tcp(relay.handler(up))
        r = requests.post(f"http://127.0.0.1:{at}/v1/messages", json={**CLAUDE, "max_tokens": 10_000}, timeout=10)
        srv.shutdown()
        assert r.status_code == 502 and budget.pending == 0
        assert (budget.spent > 0.2) is counts, (port, budget.spent)
    drop.close()


def test_near_the_limit_a_call_goes_without_the_fallback(served):
    import requests
    url, budget = served
    body = {**CLAUDE, "max_tokens": 40_000, "fallbacks": "default"}
    r = requests.post(url + "/v1/messages?beta=true", json=body, headers={"x-api-key": "tok"}, timeout=10)
    assert r.status_code == 200 and budget.refused == 0
    _, _, headers, sent = _Api.seen[-1]
    assert "fallbacks" not in json.loads(sent) and "anthropic-beta" not in {k.lower() for k in headers}
    body["max_tokens"] = 1000
    assert requests.post(url + "/v1/messages?beta=true", json=body, headers={"x-api-key": "tok"}, timeout=10).ok
    assert json.loads(_Api.seen[-1][3])["fallbacks"] == "default"


def test_too_many_requests_at_once_are_dropped(monkeypatch):
    import socket
    monkeypatch.setattr(confine, "MAX_REQUESTS", 2)
    srv, port = confine._serve_tcp(relay.handler(Upstream("http://127.0.0.1:1", {})))
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
    try:
        extra = socket.create_connection(("127.0.0.1", port), timeout=5)
        assert extra.recv(1) == b""  # closed at once: no third thread
    finally:
        for s in held:
            s.close()
        srv.shutdown()
