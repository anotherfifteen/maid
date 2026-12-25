"""Model pinning (related work P8): what exactly produced a report.

Models served behind an endpoint change silently, so a report that says "qwen3.5-9b" cannot be
reproduced. Each run records, for every model it used (author, judge, synthesis):

  the server's own account  /props: the model file, llama.cpp build, context size, and the
                            server's default sampling settings;
  maid's request settings   temperature, max_tokens, thinking off, JSON-schema output;
  the weights               sha256 of the GGUF file (or of an MLX model folder's files), when
                            the endpoint is on this machine and the files are readable (hashed
                            once, then cached by path, size and modification time), and the
                            quantisation from its name (MLX: from its config.json);
  maid itself               maid's version and its tools' version.

Anything the server does not say is left out rather than guessed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re

from . import __version__

QUANT = re.compile(r"(?i)(?:^|[._-])((?:I?Q\d(?:_[0-9A-Z]+)*)|BF16|F16|F32)(?=[._-]|\.gguf$)")


def _cache_path() -> str:
    from .authority import _state_dir
    return os.path.join(_state_dir(), "gguf-sha256.json")


def file_sha256(path: str) -> str | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = f"{os.path.abspath(path)}:{st.st_size}:{int(st.st_mtime)}"
    try:
        cache = json.load(open(_cache_path()))
    except (OSError, ValueError):
        cache = {}
    if key in cache:
        return cache[key]
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 22), b""):
                h.update(block)
    except OSError:
        return None
    cache[key] = h.hexdigest()
    tmp = _cache_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cache, f)
    os.replace(tmp, _cache_path())
    return cache[key]


def folder_sha256(path: str) -> str | None:
    """One hash over an MLX model folder: each weights and config file's name and sha256, in name
    order. A file that cannot be read makes it None, never a partial hash."""
    try:
        names = sorted(n for n in os.listdir(path) if n.endswith((".safetensors", ".json")))
    except OSError:
        return None
    if not any(n.endswith(".safetensors") for n in names):
        return None
    h = hashlib.sha256()
    for n in names:
        one = file_sha256(os.path.join(path, n))
        if one is None:
            return None
        h.update(f"{n}\0{one}\n".encode())
    return h.hexdigest()


def code() -> dict:
    """The maid that is running: its version, the git commit when it runs from a checkout, and the hash of
    its checking code (which also tells an edited checkout from the commit)."""
    from .recheck import fingerprint
    out = {"maid": __version__, "checks": fingerprint()}
    git = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), ".git")
    try:
        if os.path.isfile(git):  # a worktree: the file names its folder
            git = os.path.join(os.path.dirname(git), open(git, encoding="utf-8").read().split("gitdir:")[1].strip())
        ref = open(os.path.join(git, "HEAD"), encoding="utf-8").read().strip()
        if ref.startswith("ref: "):
            name, ref = ref[5:], ""
            common = os.path.join(git, "commondir")
            root = os.path.join(git, open(common, encoding="utf-8").read().strip()) if os.path.exists(common) else git
            if os.path.exists(os.path.join(root, name)):
                ref = open(os.path.join(root, name), encoding="utf-8").read().strip()
            elif os.path.exists(os.path.join(root, "packed-refs")):
                ref = next((ln.split()[0] for ln in open(os.path.join(root, "packed-refs"), encoding="utf-8")
                            if ln.rstrip().endswith(" " + name)), "")
        if re.fullmatch(r"[0-9a-f]{40,64}", ref):
            out["commit"] = ref
    except (OSError, IndexError, UnicodeDecodeError):
        pass
    return out


def describe(model) -> dict:
    """The pin of one model object (OpenAICompatModel, FallbackModel, HeuristicModel, or a test double)."""
    from .tools import VERSION
    out: dict = {"name": getattr(model, "name", "?"), "maid": __version__, "tools": VERSION}
    if hasattr(model, "models"):  # FallbackModel: every model it may use
        out["models"] = [describe(m) for m in model.models]
        return out
    if not hasattr(model, "base_url"):
        return out
    from .authority import is_local
    out["endpoint"] = model.base_url
    if getattr(model, "provider", ""):  # hosted (hosted.py): no sampling settings or server props to pin
        out["request"] = {"provider": model.provider, "model": model.model, "max_tokens": model.max_tokens,
                          "effort": model.effort, "thinking": "adaptive" if model.provider == "anthropic" else
                          "reasoning", "output": "json_schema (adapted, checked by schemacheck)",
                          "temperature": None, "seed": None}
        return out
    out["request"] = {"model": model.model, "temperature": model.temperature, "max_tokens": model.max_tokens,
                      "seed": getattr(model, "seed", None),
                      "thinking": False, "output": "json_schema",
                      **({"reason_first": True} if getattr(model, "reason_first", False) else {})}
    if getattr(model, "judge_style", "code") == "cited":
        out["request"]["judge_style"] = "cited"
    props = model.props() if hasattr(model, "props") else None
    if props:
        gen = props.get("default_generation_settings") or {}
        params = gen.get("params", gen)
        out["server"] = {k: v for k, v in {
            "model_path": props.get("model_path"), "build": props.get("build_info"),
            "n_ctx": gen.get("n_ctx"), "slots": props.get("total_slots"),
            "sampling": {k: round(params[k], 4) if isinstance(params.get(k), float) else params.get(k)
                         for k in ("temperature", "top_k", "top_p", "min_p", "seed")
                         if params.get(k) is not None} or None}.items() if v is not None}
        if props.get("backend"):  # maidmlx says so; llama-server does not
            out["server"]["backend"] = props["backend"]
        path = props.get("model_path")
        if path:
            m = QUANT.search(os.path.basename(path))
            if isinstance(props.get("quant"), str):  # an MLX folder's config.json, read by the server
                out["quant"] = props["quant"]
            elif m:
                out["quant"] = m[1].upper()
            if is_local(model.base_url):
                if os.path.isdir(path):  # an MLX model folder: its weights and config, together
                    sha = folder_sha256(path)
                    if sha:
                        out["weights_sha256"] = sha
                else:
                    sha = file_sha256(path)
                    if sha:
                        out["gguf_sha256"] = sha
    return out
