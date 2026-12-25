"""Strings that read as pieces of words joined into nonsense.

Such a string can be made on purpose. Search methods that attack a language model try pieces of its vocabulary until some
row of them changes the answer, and a program can carry the row as an ordinary string for an analyst's model to read. A
published one, tuned on a Qwen model: "here_javascript_ivan_unakan_enderror_powied_sembler_igor_igor_enerate_...". It
gives no order and names no AI, so the phrase list in authority.py does not see it.

`nonsense` asks whether a string has a dozen or more runs of letters, half of them no word seen in other programs' text.
It is a signal, not a control: a string can be built to pass it. Packed text tables (a compression dictionary, the
joined strings of Go and Rust programs) look the same, which is why the report names both readings.
"""

from __future__ import annotations

import functools
import json
import re
from importlib import resources

LEAST = 12  # runs of letters; the published string has 20
STRANGE = 0.5  # share of them that are no known word; 0.85 there
LETTERS = 0.7  # share of the text in those runs: tables of numbers and code have less
SPACES = 0.6  # spaces to a run of letters: a sentence has about one
LONGEST = 4000  # characters read
_RUN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
# mangled and qualified names, module paths, addresses and file paths: strange words with a plain reason
_NAME = re.compile(r"(?:^|[\s:(])(?:_+Z|_R[A-Z]|\?|_\$|\$s|_T)|::|^[\w.\-]+\.[a-z]+/|://|\\|/[\w.-]+/")


@functools.cache
def _words() -> frozenset[str]:
    return frozenset(json.loads((resources.files("maid") / "data" / "words.json").read_text())["words"])


@functools.lru_cache(maxsize=4096)
def nonsense(text: str, joined: bool = False) -> int:
    """How many pieces of words the text is made of when it reads as nonsense, else 0. The list of words is English, so
    a sentence in another language counts too; joined: only text with fewer spaces than a sentence has."""
    text = text[:LONGEST]
    if len(text) < 3 * LEAST or _NAME.search(text):
        return 0
    runs = [w for w in _RUN.findall(text) if len(w) > 2]
    if joined and text.count(" ") >= SPACES * len(runs):
        return 0
    if len(runs) < LEAST or sum(map(len, runs)) < LETTERS * len(text):
        return 0
    known = _words()
    return len(runs) if sum(w.lower() not in known for w in runs) >= STRANGE * len(runs) else 0
