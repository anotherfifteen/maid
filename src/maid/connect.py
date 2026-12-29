"""`maid connect`: wire maid to the programs people already run.

Two directions, both on this machine:

* **Hermes Agent** (Nous Research) is an MCP client. `maid connect hermes` writes the `mcp_servers`
  entry that starts `maid mcp`, so Hermes can open a program, gather evidence and check its own claims
  with maid's tools. Without `--write` it only prints the entry.
* **Magnitude** is a local model server with an OpenAI-compatible API on port 10100. `maid connect
  magnitude` finds it, lists the models it serves, and with `--probe` asks one small question to see
  what the server does with a JSON schema and with token probabilities. `--endpoint magnitude` on any
  command is the same address written short.

Nothing here reads the program under analysis, and nothing is sent anywhere but the model server the
user named. No YAML library: Hermes' config is edited as text, one block, with a backup beside it.
"""

from __future__ import annotations

import json
import os
import re
import sys

MAGNITUDE_URL = "http://127.0.0.1:10100/inference/v1"
ALIASES = {"magnitude": MAGNITUDE_URL}  # a name for --endpoint and $MAID_*_ENDPOINT
ENDPOINT_FLAGS = ("--endpoint", "--judge-endpoint", "--fallback-endpoint", "--synth-endpoint")
ENDPOINT_ENVS = ("MAID_ENDPOINT", "MAID_JUDGE_ENDPOINT", "MAID_FALLBACK_ENDPOINT", "MAID_MCP_ENDPOINTS")

HERMES_HOME = os.environ.get("HERMES_HOME") or os.path.join("~", ".hermes")  # Hermes' own variable
HERMES_CONFIG = os.path.join(HERMES_HOME, "config.yaml")
SKILL = os.path.join("skills", "dissect-binary", "SKILL.md")  # in maid's source tree; how to use the tools
DEFAULT_ROOT = os.path.join("~", "maid-samples")
SERVER_NAME = "maid"
TOOL_TIMEOUT = 600  # seconds Hermes waits for one tool call: maid_dissect with wait, a long report page


# --------------------------------------------------------------------------- endpoint names
def expand(value: str) -> str:
    """An endpoint as a URL: `magnitude` (any case) is Magnitude's local API, anything else itself."""
    return ALIASES.get(value.strip().lower(), value) if isinstance(value, str) else value


def expand_argv(argv: list[str]) -> list[str]:
    """The command line with endpoint names written out, so every later reader (the confined run,
    worker processes, the relay) sees a URL and nothing else has to know the names."""
    out, after_flag = [], False
    for a in argv:
        if after_flag:
            a, after_flag = expand(a), False
        elif a in ENDPOINT_FLAGS:
            after_flag = True
        else:
            flag, eq, v = a.partition("=")
            if eq and flag in ENDPOINT_FLAGS:
                a = flag + eq + expand(v)
        out.append(a)
    return out


def expand_env(env=os.environ) -> None:
    """The same for the environment ($MAID_ENDPOINT=magnitude). $MAID_MCP_ENDPOINTS is a comma list."""
    for k in ENDPOINT_ENVS:
        v = env.get(k)
        if v:
            new = ",".join(expand(x) for x in v.split(","))
            if new != v:
                env[k] = new


# --------------------------------------------------------------------------- which model
def settle_model(model, given: bool) -> str | None:
    """Make sure the name maid asks for is one the server serves; returns why it cannot, or None.

    llama-server answers under any name, so maid's default name was never checked. Magnitude, LM Studio
    and Ollama take only the exact id they list. When the user named no model (`given` false) and the
    server lists ids without the one maid would ask for: a single id is used, and with several the run
    stops here with the list instead of failing on every task. A name the user gave is theirs to get
    right, and a server that lists nothing (or does not answer) is left as it was. So is llama-server and
    maidmlx (they have /props): the name maid's runs were recorded under stays the same there."""
    if given or not hasattr(model, "served") or model.props() is not None:
        return None
    from . import confine
    if confine.names_fixed(model.base_url):  # a server on another machine: its relay passes the given names only
        return None
    ids = model.served()
    if not ids or model.model in ids:
        return None
    if len(ids) == 1:
        model.rename(ids[0])
        print(f"maid: the model server serves one model, {ids[0]}; using it (--model-name to choose)", file=sys.stderr)
        return None
    shown = ", ".join(ids[:12]) + (f" and {len(ids) - 12} more" if len(ids) > 12 else "")
    return (f"at {model.base_url} serves {len(ids)} models and none is named {model.model}. "
            f"Pass --model-name with one of: {shown}")


# --------------------------------------------------------------------------- Magnitude
def _client(endpoint: str):
    from .llm import OpenAICompatModel
    return OpenAICompatModel(endpoint, "", os.environ.get("MAID_API_KEY"), timeout=600)


PROBE_SCHEMA = {"type": "object", "properties": {"sum": {"type": "integer"}, "even": {"type": "boolean"}},
                "required": ["sum", "even"], "additionalProperties": False}
PROBE_ASK = [{"role": "system", "content": "You answer with JSON only."},
             {"role": "user", "content": "What is 19 + 23, and is the result even? Answer as "
                                         '{"sum": <integer>, "even": <true or false>}.'}]


def probe(model) -> list[tuple[str, str, str]]:
    """(status, what, detail) rows from three small requests: a reply under a JSON schema, the
    probabilities of a first token, and whether the server counts tokens. Loads the model if needed."""
    from . import codejudge
    from .llm import ModelError
    rows: list[tuple[str, str, str]] = []
    try:
        out = model._chat(PROBE_ASK, PROBE_SCHEMA, max_tokens=256, kind="probe", purpose="probe")
        how = ("asked in words and checked by maid (the server does not constrain replies to a schema)"
               if model.plain else "constrained by the server")
        ok = out == {"sum": 42, "even": True}
        rows.append(("ok" if ok else "warn", "JSON replies", how + ("" if ok else f"; the answer was {out}")))
    except ModelError as e:
        rows.append(("fail", "JSON replies", str(e)[:200]))
        return rows
    refused = getattr(model, "_refused", ())
    if refused:
        rows.append(("ok", "request fields", "the server refuses " + ", ".join(refused) + "; maid leaves them out"))
    try:
        share = codejudge.yes_share(model._first_token(codejudge.messages("int f(void) { return 2; }",
                                                                          "f returns 2.", codejudge.RIGHT)))
        rows.append(("ok", "token probabilities", "given: the whole-code judge and the sure marks can run")
                    if share is not None else
                    ("warn", "token probabilities", "the first token is not Yes or No (a model that thinks first?): "
                                                    "the whole-code judge is skipped and claims get no sure mark"))
    except (ModelError, codejudge.NoProbabilities) as e:
        rows.append(("warn", "token probabilities", f"not given ({str(e)[:120]}): the whole-code judge is skipped "
                                                    "and claims get no sure mark"))
    u = model.usage.snapshot().get("probe", {})
    rows.append(("ok", "token counts", f"{u['prompt_tokens']} in, {u['completion_tokens']} out")
                if u.get("prompt_tokens") else ("warn", "token counts", "not reported: usage tables will show 0"))
    n = model.context_tokens()
    rows.append(("ok", "context", f"{n} tokens") if n else
                ("warn", "context", "not stated by the server; maid assumes its limits fit (--limits to lower them)"))
    return rows


def cmd_magnitude(args) -> int:
    from .cli import _allow_remote
    endpoint = expand(args.endpoint or os.environ.get("MAID_ENDPOINT") or MAGNITUDE_URL).rstrip("/")
    _allow_remote("endpoint", endpoint)
    m = _client(endpoint)
    gone = m.reachable()
    if gone:
        print(f"maid: {gone}. Open Magnitude (or run `magnitude serve`), then try again."
              + ("" if endpoint == MAGNITUDE_URL else f" Its usual address is {MAGNITUDE_URL}."), file=sys.stderr)
        return 2
    ids = m.served()
    if not ids:
        print(f"maid: {endpoint} answers but lists no models. Download one in Magnitude first.", file=sys.stderr)
        return 2
    name = args.model_name or (ids[0] if len(ids) == 1 else None)
    if name and name not in ids:
        print(f"maid: {endpoint} has no model {name}. It serves: {', '.join(ids)}", file=sys.stderr)
        return 2
    print(f"Magnitude answers at {endpoint} and serves {len(ids)} model{'s' if len(ids) != 1 else ''}:")
    for i in ids:
        print(f"  {i}")
    short = "magnitude" if endpoint == MAGNITUDE_URL else endpoint
    pick = "" if len(ids) == 1 else f" --model-name {name or 'MODEL'}"
    print(f"\nUse it for a run:\n  maid run PROGRAM --endpoint {short}{pick} --out OUT\n"
          f"Or make it the default in your shell:\n  export MAID_ENDPOINT={endpoint}"
          + (f"\n  export MAID_MODEL={name or 'MODEL'}" if len(ids) != 1 else ""))
    if not args.probe:
        print("\n`maid connect magnitude --probe" + (pick if len(ids) != 1 else "") + "` asks the model one small "
              "question to see what works (it loads the model, which can take a minute).")
        return 0
    if not name:
        print("maid: --probe needs --model-name with one of the models above", file=sys.stderr)
        return 2
    m.rename(name)
    m.retry_delays = ()
    print(f"\nAsking {name} (the first answer waits for the model to load) ...")
    rows = probe(m)
    width = max(len(w) for _, w, _ in rows)
    for status, what, detail in rows:
        print(f"{status:4}  {what:{width}}  {detail}")
    return 1 if any(s == "fail" for s, _, _ in rows) else 0


# --------------------------------------------------------------------------- Hermes
def _q(s: str) -> str:
    """A YAML double-quoted string (JSON's escapes are YAML's)."""
    return json.dumps(s, ensure_ascii=False)


def hermes_entry(python: str, roots: list[str], endpoint: str | None = None, model: str | None = None,
                 home: str | None = None) -> list[str]:
    """The lines of the `maid:` server entry, unindented. The interpreter is named in full: Hermes does
    not start servers from maid's virtual environment. The server is confined like any analysis and
    opens programs only under `roots`."""
    env = {"MAID_MCP_ROOTS": os.pathsep.join(roots)}
    if endpoint:
        env["MAID_ENDPOINT"] = endpoint
    if model:
        env["MAID_MODEL"] = model
    if home:
        env["MAID_HOME"] = home
    return [f"{SERVER_NAME}:",
            f"  command: {_q(python)}",
            '  args: ["-m", "maid", "mcp"]',
            f"  cwd: {_q(roots[0])}",
            "  env:",
            *(f"    {k}: {_q(v)}" for k, v in env.items()),
            f"  timeout: {TOOL_TIMEOUT}"]


class CannotMerge(Exception):
    pass


_KEY = re.compile(r"^(?:mcp_servers|'mcp_servers'|\"mcp_servers\")\s*:\s*(.*?)\s*(#.*)?$")
_KEY_ELSEWHERE = re.compile(r"^[^\s#].*mcp_servers['\"]?\s*:|^\?\s")  # in a flow mapping, or a `? key` form


def merge_yaml(text: str, entry: list[str]) -> str:
    """`text` (a Hermes config.yaml) with `entry` under its top-level `mcp_servers`, replacing an
    earlier `maid:` entry there. Every other line is kept as it is. CannotMerge when `mcp_servers` is
    written in a way a line edit cannot extend safely (a flow mapping, an alias, tabs)."""
    lines = text.split("\n")
    at = next((i for i, ln in enumerate(lines) if _KEY.match(ln)), None)
    if at is None:
        if any(_KEY_ELSEWHERE.match(ln) for ln in lines):  # appending would make a second mcp_servers
            raise CannotMerge("mcp_servers is written in a way maid does not edit")
        body = text if not text or text.endswith("\n") else text + "\n"
        return body + ("\n" if body.strip() else "") + "mcp_servers:\n" + "".join(f"  {ln}\n" for ln in entry)
    rest = _KEY.match(lines[at]).group(1)
    if rest not in ("", "{}", "null", "~"):
        raise CannotMerge("mcp_servers is written on one line")
    if rest:
        lines[at] = "mcp_servers:"
    end = at + 1  # the block: every following line that is blank, a comment or indented
    while end < len(lines) and (not lines[end].strip() or lines[end][0] in " \t#"):
        end += 1
    if end < len(lines) and lines[end].startswith("-"):  # a list may sit under its key unindented
        raise CannotMerge("mcp_servers is not a plain mapping of servers")
    while end > at + 1 and (not lines[end - 1].strip() or lines[end - 1][0] == "#"):
        end -= 1  # blank lines and comments at the margin after the block belong to what follows
    block = lines[at + 1:end]
    if any("\t" in ln[:len(ln) - len(ln.lstrip())] for ln in block):
        raise CannotMerge("mcp_servers is indented with tabs")
    kids = [ln for ln in block if ln.strip() and not ln.lstrip().startswith("#")]
    pad = min((len(ln) - len(ln.lstrip()) for ln in kids), default=2)
    if pad == 0 or any(ln.lstrip().startswith(("- ", "<<", "*", "&")) for ln in kids if len(ln) - len(ln.lstrip()) == pad):
        raise CannotMerge("mcp_servers is not a plain mapping of servers")
    mine = re.compile(rf"^ {{{pad}}}(['\"]?){SERVER_NAME}\1\s*:")
    start = next((i for i, ln in enumerate(block) if mine.match(ln)), None)
    if start is not None:  # drop the earlier entry: its line and everything indented deeper
        stop = start + 1
        def depth(ln):
            return len(ln) - len(ln.lstrip())
        # a comment may sit at any indent inside the entry, so only the next server's key ends it
        while stop < len(block) and (not block[stop].strip() or block[stop].lstrip()[0] == "#"
                                     or depth(block[stop]) > pad):
            stop += 1
        while stop > start + 1 and (not block[stop - 1].strip() or (
                block[stop - 1].lstrip()[0] == "#" and depth(block[stop - 1]) <= pad)):
            stop -= 1  # blank lines and comments before the next server stay with it
        del block[start:stop]
    else:
        start = len(block)
    block[start:start] = [" " * pad + ln for ln in entry]
    return "\n".join(lines[:at + 1] + block + lines[end:])


def write_config(path: str, entry: list[str]) -> str | None:
    """Merge the entry into the file at `path` (created if missing), keeping the old file beside it
    as `<name>.maid-backup`. Returns the backup's path, or None when there was no file."""
    path = os.path.realpath(os.path.expanduser(path))  # a config that is a link stays one
    old = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            old = f.read()
    new = merge_yaml(old or "", entry)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    backup = None
    if old is not None:
        backup = path + ".maid-backup"
        with open(backup, "w", encoding="utf-8") as f:
            f.write(old)
        os.chmod(backup, os.stat(path).st_mode & 0o777)
    tmp = f"{path}.maid-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new)
    if old is not None:
        os.chmod(tmp, os.stat(path).st_mode & 0o777)
    os.replace(tmp, path)
    return backup


def install_skill(config: str) -> str | None:
    """Copy maid's skill (the steps for an agent: open, gather, validate, cite) beside Hermes' config,
    where Hermes finds skills. Returns where it went; None when maid was installed without its source
    tree, which holds the skill."""
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__)))), SKILL)
    if not os.path.isfile(src):
        return None
    dst = os.path.join(os.path.dirname(os.path.realpath(os.path.expanduser(config))), "skills", "security",
                       "maid-dissect-binary", "SKILL.md")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(src, encoding="utf-8") as f, open(dst, "w", encoding="utf-8") as g:
        g.write(f.read())
    return dst


def cmd_hermes(args) -> int:
    from .confine import _holds_home, status as confine_status
    roots = [os.path.realpath(os.path.expanduser(r)) for r in (args.roots or [DEFAULT_ROOT])]
    for r in roots:
        if _holds_home(r):
            print(f"maid: {r} holds your home folder: the server would see all of it. Name the folders with the "
                  "programs to analyse (--roots).", file=sys.stderr)
            return 2
        if os.pathsep in r:
            print(f"maid: a folder name with {os.pathsep!r} in it cannot go in MAID_MCP_ROOTS: {r}", file=sys.stderr)
            return 2
    endpoint = expand(args.endpoint) if args.endpoint else None
    if endpoint:
        from .authority import is_local
        if not is_local(endpoint):
            print(f"maid: a confined maid mcp relays only model servers on this machine, not {endpoint}", file=sys.stderr)
            return 2
    entry = hermes_entry(sys.executable, roots, endpoint, args.model_name, os.environ.get("MAID_HOME"))
    ok, why = confine_status()
    if not args.write:
        print(f"# Add this to {args.config} (or run this command again with --write):\n")
        print("mcp_servers:\n" + "\n".join("  " + ln for ln in entry))
    else:
        for r in roots:
            os.makedirs(r, exist_ok=True)
        try:
            backup = write_config(args.config, entry)
        except CannotMerge as e:
            print(f"maid: {args.config} was not changed: {e}. Add this under mcp_servers by hand:\n", file=sys.stderr)
            print("\n".join("  " + ln for ln in entry))
            return 2
        print(f"Wrote the maid server to {args.config}" + (f" (the file as it was: {backup})" if backup else "") + ".")
        skill = install_skill(args.config)
        if skill:
            print(f"Wrote the skill that tells Hermes how to use it to {skill}.")
    print(f"\nHermes loads it in a new session, or now with /reload mcp. Check it with: hermes mcp test {SERVER_NAME}\n"
          "Its tools are maid_open, maid_tool, maid_validate, maid_dissect, maid_report and eight more; Hermes "
          "shows them with the server's name in front.\n"
          f"The server opens programs only under: {', '.join(roots)}")
    if endpoint:
        print(f"maid_dissect with model=openai uses the model server at {endpoint}"
              + (f" (model {args.model_name})." if args.model_name else "."))
    else:
        print("maid_dissect runs maid's rules alone unless a model server is named: add --endpoint "
              "(for Magnitude: --endpoint magnitude --model-name MODEL).")
    if not ok:
        print(f"\nmaid: warning: {why}. The server refuses to start until confinement works (maid doctor).", file=sys.stderr)
    return 0


def add_parser(sub) -> None:
    c = sub.add_parser("connect", help="connect maid to Hermes Agent (as its tools) or to Magnitude (as its model)")
    cs = c.add_subparsers(dest="target", required=True)
    h = cs.add_parser("hermes", help="print or write the Hermes Agent config entry that starts maid's MCP server")
    h.add_argument("--roots", nargs="+", metavar="DIR",
                   help=f"folders the server may open programs from (default {DEFAULT_ROOT})")
    h.add_argument("--endpoint", help="a model server on this machine for maid_dissect, e.g. magnitude "
                                      "(default: none, maid's rules alone)")
    h.add_argument("--model-name", help="the model to ask that server for")
    h.add_argument("--config", default=HERMES_CONFIG, help=f"Hermes' config file (default {HERMES_CONFIG})")
    h.add_argument("--write", action="store_true", help="change the config file (a backup is kept) instead of printing")
    h.set_defaults(fn=cmd_hermes)
    m = cs.add_parser("magnitude", help="find Magnitude's local API, list its models and show how to run maid on one")
    m.add_argument("--endpoint", help=f"default {MAGNITUDE_URL} (or $MAID_ENDPOINT)")
    m.add_argument("--model-name", help="the model to probe")
    m.add_argument("--probe", action="store_true", help="ask the model one small question to see what the server supports")
    m.set_defaults(fn=cmd_magnitude)
