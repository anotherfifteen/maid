"""What the supervisor's model relay lets a confined analysis ask (confine.py, docs/CONFINE.md).

The relay adds the user's API key to requests that come from a process the sample may have taken over.
So it is not a proxy: it forwards the one inference call maid makes to each kind of server and the
lookups maid makes before a run, and answers 403 to everything else. For each request it

- matches method and path against a short list (no other path of the provider's API is reachable);
- parses the body here, refuses any field maid never sends (tools, MCP servers, containers, files,
  stored or background responses, remote images: each could reach another host or the account's data),
  and sends on its own encoding of what it parsed, not the bytes it was given;
- writes the headers itself, the beta header included; nothing the confined side put in a header but
  its own relay token is read;
- for a hosted provider, allows only the models this run was started with, and stops at the run's
  spend limit (`--max-usd`), counted here from the provider's own usage figures.
"""

from __future__ import annotations

import hmac
import json
import re
import threading
from typing import Callable, Iterable
from urllib.parse import urlsplit

MAX_BODY = 8 << 20
MAX_REPLY = 64 << 20
MAX_OUTPUT_TOKENS = 64_000  # one hosted reply: maid asks for its own cap plus the thinking room (hosted.py)
CONCURRENT = 64
DEFAULT_MAX_USD = 25.0
FRAME_TOKENS = 2000  # what a provider adds to a request: roles, its own words about the reply's schema

LOCAL_KEYS = frozenset({"model", "messages", "temperature", "max_tokens", "response_format", "chat_template_kwargs",
                        "seed", "cache_prompt", "logprobs", "top_logprobs", "id_slot"})
ANTHROPIC_KEYS = frozenset({"model", "max_tokens", "messages", "output_config", "cache_control", "system", "fallbacks"})
OPENAI_KEYS = frozenset({"model", "input", "max_output_tokens", "store", "reasoning", "text", "instructions", "stream"})


class Refused(Exception):
    """This request is not one maid makes. status: what the confined side is told."""

    def __init__(self, why: str, status: int = 403):
        super().__init__(why)
        self.status = status


def _need(ok: object, why: str) -> None:
    if not ok:
        raise Refused(why)


def _keys(obj: object, allowed: frozenset[str] | set[str], what: str) -> dict:
    _need(isinstance(obj, dict), f"{what} is not an object")
    extra = sorted(str(k) for k in set(obj) - set(allowed))  # type: ignore[call-overload]
    _need(not extra, f"{what} has a field maid does not send: {', '.join(extra)[:120]}")
    return obj  # type: ignore[return-value]


def _messages(v: object, roles: tuple[str, ...]) -> None:
    """Plain text turns only: a content part can name a URL or a file for the server to fetch."""
    _need(isinstance(v, list) and v, "no messages")
    for m in v:  # type: ignore[union-attr]
        m = _keys(m, {"role", "content"}, "a message")
        _need(m.get("role") in roles and isinstance(m.get("content"), str), "a message is not plain text")


def _positive(v: object, what: str, most: int) -> None:
    _need(isinstance(v, int) and not isinstance(v, bool) and 0 < v <= most, f"{what} is not between 1 and {most}")


def _schema_format(v: object, allowed: set[str], what: str) -> None:
    f = _keys(v, allowed, what)
    _need(f.get("type") == "json_schema", f"{what} is not a JSON schema")


class Policy:
    """What one upstream may be asked. kind: "local" (an OpenAI-compatible server, wherever it runs),
    "anthropic" or "openai". paths: where the API sits on that server ("/v1"; "" for Anthropic's, whose
    SDK adds it). models: the names this run was started with, None where any name will do (a server on
    this machine). plan: the requests draw on a ChatGPT plan, whose flow is streamed and takes no output
    limit; one that costs money must name its limit, or the spend limit could not hold."""

    def __init__(self, kind: str, paths: set[str] | None = None, models: set[str] | None = None, plan: bool = False):
        if kind not in ("local", "anthropic", "openai"):
            raise ValueError(f"no relay policy for {kind!r}")
        self.kind = kind
        self.paths = {p.rstrip("/") for p in (paths or {"" if kind == "anthropic" else "/v1"})}
        self.models = models
        self.plan = plan

    def check(self, method: str, target: str, raw: bytes | None) -> tuple[str, dict | None, dict[str, str]]:
        """(path to ask the upstream, body to send or None, headers), or Refused."""
        path, _, query = target.partition("?")
        if method == "GET":
            _need(not raw and not query, "a lookup carries nothing")
            _need(path in self._lookups(), "not a lookup maid makes")
            return path, None, {"Accept": "application/json", **self._headers(None)}
        _need(method == "POST" and path in self._calls(), "not a call maid makes")
        _need(not query or (self.kind == "anthropic" and query == "beta=true"), "a query maid does not send")
        body = self._body(raw)
        getattr(self, "_" + self.kind)(body)
        if self.models is not None:
            _need(isinstance(body.get("model"), str) and body["model"] in self.models, "not a model this run was started with")
        return target, body, {"Content-Type": "application/json", **self._headers(body)}

    def _lookups(self) -> set[str]:
        if self.kind == "local":  # llama-server's /props is at the root of the /v1 it serves
            return {p + "/models" for p in self.paths} | {p.removesuffix("/v1") + "/props" for p in self.paths}
        v1 = "/v1" if self.kind == "anthropic" else ""
        return {f"{p}{v1}/models/{m}" for p in self.paths for m in self.models or ()}

    def _calls(self) -> set[str]:
        call = {"local": "/chat/completions", "anthropic": "/v1/messages", "openai": "/responses"}[self.kind]
        return {p + call for p in self.paths}

    def _headers(self, body: dict | None) -> dict[str, str]:
        h = {"User-Agent": "maid"}
        if self.kind == "anthropic":
            from .hosted import FALLBACK_BETA
            h["anthropic-version"] = "2023-06-01"
            if body and "fallbacks" in body:
                h["anthropic-beta"] = FALLBACK_BETA
        if body is not None:
            h["Accept"] = "text/event-stream" if body.get("stream") else "application/json"
        return h

    @staticmethod
    def _body(raw: bytes | None) -> dict:
        def no_constant(name: str):
            raise ValueError(name)
        try:
            body = json.loads(raw or b"", parse_constant=no_constant)
        except (ValueError, RecursionError) as e:
            raise Refused("the body is not JSON", 400) from e
        _need(isinstance(body, dict), "the body is not an object")
        return body

    @staticmethod
    def _local(b: dict) -> None:
        _keys(b, LOCAL_KEYS, "the request")
        _messages(b.get("messages"), ("system", "user", "assistant"))
        if "response_format" in b:
            _schema_format(b["response_format"], {"type", "json_schema"}, "response_format")
        if "chat_template_kwargs" in b:
            _keys(b["chat_template_kwargs"], {"enable_thinking"}, "chat_template_kwargs")

    @staticmethod
    def _anthropic(b: dict) -> None:
        _keys(b, ANTHROPIC_KEYS, "the request")
        _messages(b.get("messages"), ("user", "assistant"))
        _need(isinstance(b.get("system", ""), str), "the system prompt is not plain text")
        _need(b.get("fallbacks", "default") == "default", "a fallback maid does not ask for")
        _need(b.get("cache_control", {"type": "ephemeral"}) == {"type": "ephemeral"}, "a cache setting maid does not use")
        _positive(b.get("max_tokens"), "max_tokens", MAX_OUTPUT_TOKENS)
        if "output_config" in b:
            o = _keys(b["output_config"], {"format", "effort"}, "output_config")
            if "format" in o:
                _schema_format(o["format"], {"type", "schema"}, "output_config.format")

    def _openai(self, b: dict) -> None:
        _keys(b, OPENAI_KEYS, "the request")
        _messages(b.get("input"), ("user", "assistant"))
        _need(b.get("store") is False, "the request must say store: false")
        _need(isinstance(b.get("instructions", ""), str), "the instructions are not plain text")
        _need(isinstance(b.get("stream", False), bool), "stream is not true or false")
        if "max_output_tokens" in b:
            _positive(b["max_output_tokens"], "max_output_tokens", MAX_OUTPUT_TOKENS)
        else:
            _need(self.plan and b.get("stream") is True, "no output limit")
        if "reasoning" in b:
            _keys(b["reasoning"], {"effort"}, "reasoning")
        if "text" in b:
            t = _keys(b["text"], {"format"}, "text")
            _schema_format(t.get("format"), {"type", "name", "strict", "schema"}, "text.format")


class Budget:
    """The run's spend on hosted models, counted in the supervisor from the provider's usage figures at
    maid's list prices (hosted.PRICES; a model without one counts at the dearest). A call starts only if
    the most it could cost still fits beside what is spent and what is under way."""

    def __init__(self, max_usd: float = DEFAULT_MAX_USD):
        self.max_usd = max_usd
        self.spent = 0.0
        self.pending = 0.0
        self.calls = 0
        self.refused = 0
        self.closed = False
        self._cv = threading.Condition()

    @staticmethod
    def _price(model: object) -> tuple[float, float, float, float]:
        from .hosted import PRICES, price_of
        return price_of(str(model)) or _dearest(PRICES.values())

    def _worst(self, body: dict, size: int) -> float:
        from .hosted import PRICES
        p = self._price(body.get("model"))
        if "fallbacks" in body:  # the provider picks the model that answers when this one declines
            p = _dearest([p, *(v for k, v in PRICES.items() if k.startswith("claude-"))])
        out = body.get("max_tokens") or body.get("max_output_tokens") or MAX_OUTPUT_TOKENS
        # a token holds at least one byte: ordinary text has three or four, a sample's could be made not to
        return ((size + FRAME_TOKENS) * max(p[0], p[3]) + out * p[1]) / 1e6

    def fits(self, body: dict, size: int) -> bool:
        """Would this call fit if no other were under way?"""
        return self.spent + self._worst(body, size) <= self.max_usd

    def start(self, body: dict, size: int) -> float:
        worst = self._worst(body, size)
        with self._cv:
            while not self.closed and self.pending and self.spent + self.pending + worst > self.max_usd >= self.spent + worst:
                self._cv.wait(timeout=1800)
            if self.closed:
                raise Refused("this run is over", 410)
            if self.spent + self.pending + worst > self.max_usd:
                self.refused += 1
                raise Refused(f"this run's limit for hosted models is reached (${self.spent:,.2f} spent, the limit is "
                              f"${self.max_usd:,.2f}: --max-usd)", 402)
            self.pending += worst
            self.calls += 1
        return worst

    def finish(self, held: float, body: dict, reply: bytes | None) -> None:
        """held: what start returned. reply: the provider's answer, None when it did not take the request."""
        cost = 0.0 if reply is None else self.cost(body, reply)
        with self._cv:
            if self.closed:
                return
            self.pending = max(0.0, self.pending - held)
            self.spent += held if cost is None else cost  # an answer without readable usage counts as the most
            self._cv.notify_all()

    def close(self) -> None:
        """The run is over: a call still under way (its process was killed) counts at the most it can cost, and
        none starts after this. So `spent` no longer changes."""
        with self._cv:
            self.closed = True
            self.spent, self.pending = self.spent + self.pending, 0.0
            self._cv.notify_all()

    def cost(self, body: dict, reply: bytes) -> float | None:
        """What an answer cost, or None when it carries no usage. A fallback model's answer is priced as the
        dearer of the two."""
        r = _final(reply) or {}
        u = r.get("usage")
        if not isinstance(u, dict):
            return None

        def n(d: object, k: str) -> int:
            v = d.get(k) if isinstance(d, dict) else 0
            return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0
        asked, served = str(body.get("model")), str(r.get("model") or "")
        p = self._price(asked)
        if served and not re.fullmatch(re.escape(asked) + r"(-\d{8}|-\d{4}-\d\d-\d\d)?", served):  # a dated name is the same model
            p = _dearest([p, self._price(served)])
        write = n(u, "cache_creation_input_tokens")
        if "input_tokens_details" in u:  # OpenAI counts what it read from its cache as input too
            read = n(u["input_tokens_details"], "cached_tokens")
            fresh = max(0, n(u, "input_tokens") - read)
        else:
            read, fresh = n(u, "cache_read_input_tokens"), n(u, "input_tokens")
        return (fresh * p[0] + n(u, "output_tokens") * p[1] + read * p[2] + write * p[3]) / 1e6


def _dearest(prices: Iterable[tuple[float, float, float, float]]) -> tuple[float, float, float, float]:
    a, b, c, d = (max(k) for k in zip(*prices, strict=True))
    return a, b, c, d


def _final(reply: bytes) -> dict | None:
    """The response object of a JSON reply, or of the last event of a streamed one that has the usage."""
    try:
        r = json.loads(reply)
        return r if isinstance(r, dict) else None
    except (ValueError, RecursionError):
        pass
    for line in reversed(reply.splitlines()):
        if line.startswith(b"data:"):
            try:
                r = json.loads(line[5:]).get("response")
            except (ValueError, AttributeError, RecursionError):
                continue
            if isinstance(r, dict) and r.get("usage"):
                return r
    return None


class Upstream:
    """One server the relay speaks to. base: its root ("https://host:port"). headers: what carries the
    user's key, or a function that returns it (a sign-in token is renewed while a run goes on). token:
    what the confined side must present, None for no check (tests). local: it runs on this machine."""

    def __init__(self, base: str, headers: dict[str, str] | Callable[[], dict[str, str]], policy: Policy | None = None,
                 token: str | None = None, budget: Budget | None = None, local: bool | None = None):
        u = urlsplit(base)
        self.origin = f"{u.scheme}://{u.netloc}"
        self._headers = headers
        self.policy = policy or Policy("local")
        self.token = token
        self.budget = budget
        self.local = u.hostname in ("127.0.0.1", "::1", "localhost") if local is None else local

    def headers(self) -> dict[str, str]:
        return self._headers() if callable(self._headers) else self._headers

    def knows(self, header) -> bool:
        """Does the request carry the relay token? As the key each client library sends."""
        if self.token is None:
            return True
        bearer = (header("Authorization") or "").removeprefix("Bearer ").strip()
        return any(hmac.compare_digest(v.encode(), self.token.encode()) for v in (bearer, header("x-api-key") or "") if v)


def _never_sent(e: Exception) -> bool:
    """Did this request fail before the provider could have read it: no sign-in, no connection, no trust in
    its certificate?"""
    import requests
    import urllib3
    if not isinstance(e, requests.ConnectionError):
        return not isinstance(e, (requests.Timeout, requests.exceptions.ChunkedEncodingError))
    why = e.args[0] if e.args else None
    why = getattr(why, "reason", None) or why
    return (isinstance(e, (requests.ConnectTimeout, requests.exceptions.ProxyError))
            or isinstance(why, (urllib3.exceptions.NewConnectionError, urllib3.exceptions.ConnectTimeoutError,
                                urllib3.exceptions.ProxyError)) or "CERTIFICATE_VERIFY_FAILED" in str(why))


def handler(up: Upstream):
    """The relay's HTTP handler for one upstream (supervisor side)."""
    from http.server import BaseHTTPRequestHandler

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def address_string(self):
            return "confined"

        def log_message(self, *a):
            pass

        def _refuse(self, status: int, why: str) -> None:
            msg = json.dumps({"type": "error", "error": {"type": "maid_relay", "message": f"maid's relay: {why}"}}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            try:
                self.end_headers()
                self.wfile.write(msg)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def _go(self):
            if not up.knows(self.headers.get):
                return self._refuse(403, "no relay token")
            if self.headers.get("Transfer-Encoding"):
                return self._refuse(411, "send a Content-Length")
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._refuse(413 if n > 0 else 411, "the body is too large" if n > 0 else "bad Content-Length")
            held = None
            try:
                path, body, headers = up.policy.check(self.command, self.path, self.rfile.read(n) if n else None)
                data = json.dumps(body, allow_nan=False).encode() if body is not None else None
                if up.budget is not None and body is not None:
                    if "fallbacks" in body and not up.budget.fits(body, len(data or b"")):
                        # near the limit: without a second, perhaps dearer, model the call may still fit
                        body = {k: v for k, v in body.items() if k != "fallbacks"}
                        data = json.dumps(body, allow_nan=False).encode()
                        headers = {k: v for k, v in headers.items() if k != "anthropic-beta"}
                    held = up.budget.start(body, len(data or b""))
            except Refused as e:
                return self._refuse(e.status, str(e))
            except (ValueError, RecursionError):
                return self._refuse(400, "the body is not JSON")
            self._forward(path, body, data, headers, held)

        def _forward(self, path, body, data, headers, held) -> None:
            import requests
            import urllib3
            reply: bytes | None = None
            s = requests.Session()
            s.trust_env = not up.local  # no proxy from the environment in front of a server on this machine
            try:
                try:
                    r = s.request(self.command, up.origin + path, data=data, headers={**headers, **up.headers()},
                                  stream=True, timeout=(10, 1800), allow_redirects=False)
                except (requests.RequestException, RuntimeError) as e:  # RuntimeError: the sign-in is gone
                    if not _never_sent(e):  # a timeout, a dropped connection: the provider may have done the work
                        reply = b""
                    return self._refuse(502, str(e)[:200])
                try:
                    if held is not None and r.status_code == 200:
                        reply = b""  # the provider took it: from here on it costs, whatever happens below
                    self.send_response(r.status_code)
                    counted = held is not None
                    for k, v in r.headers.items():
                        if k.lower() not in ("connection", "transfer-encoding", "keep-alive", "set-cookie",
                                             *(("content-encoding", "content-length") if counted else ())):
                            self.send_header(k, v)
                    self.end_headers()
                    gone = False
                    while chunk := r.raw.read(65536, decode_content=counted):
                        if reply is not None and len(reply) < MAX_REPLY:
                            reply += chunk
                        try:
                            if not gone:
                                self.wfile.write(chunk)
                        except (BrokenPipeError, ConnectionResetError):
                            if not counted:
                                raise
                            gone = True  # paid for: read on to its usage figures
                except (BrokenPipeError, ConnectionResetError, urllib3.exceptions.HTTPError):
                    # the confined side hung up first: its run ended (a timeout) while a model call was open.
                    # Nothing to answer; closing the upstream lets the model server stop that request.
                    # It used to end the run's log with a BrokenPipeError traceback (rebuild bench, 2026-12-17)
                    self.close_connection = True
                finally:
                    r.close()
            finally:
                s.close()
                if held is not None:
                    up.budget.finish(held, body, reply)

        do_GET = do_POST = _go

    return H
