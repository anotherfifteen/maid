"""Claim validator: the only gate between model output and the report. No model is involved.

Rules, in order (from the design doc):
 0. Shape: the claim matches the schema (kind, confidence, 1..8 cites).
 1. Exists: every cited ev ID is in the store for this binary.
 2. In range: every cited addr lies inside the record's address range.
 3. Quote matches: the quote appears in the record's text after whitespace normalisation
    (and, when the record has a line for addr, on that line).
 4. Entities grounded: every address, sub_XXXX, quoted string literal and known symbol name
    written as `name` or name@plt in the claim text appears in at least one cited record.
 5. Kind fits evidence: an identity claim needs a sig.match record, a kb.match record of the same code
    under the name it gives, or a verified identity note; otherwise it is downgraded to hypothesis
    (not dropped). 5b: an identity or behavior
    claim that names an algorithm on a table other algorithms share (the AES S-box is also ARIA's
    and Square's) without a cue only that algorithm has is downgraded to a low hypothesis. 5c: a
    claim about a key cites the key bytes and the instruction that loads them. 5d: a claim that
    cites decompiled C must also cite disassembly or data for every address and string it names,
    or it is downgraded to hypothesis (decompilers render strings and constants wrongly).
 1b. Intact: every cited record still hashes to its ID (the store was not edited after the fact).
 3b. Quotes identify a line: a quote under 12 characters is the whole line or holds a name or a
    string, not only mnemonics, registers and numbers ("mov", "0x1").
 4b. Bare names: an identifier-shaped word that is a known symbol or a capability API
    (CreateRemoteThread, my_helper), or any known name right after "calls"/"imports"/"via", must be
    in the cited evidence too, backticks or not.
 5e. Notes do not launder confidence: a claim that cites notes and no code is capped at the
    weakest cited note's confidence, and at hypothesis if a cited note is one.
 6. Bindings hold: "X at 0xADDR" needs X on the cited line for 0xADDR (a real call to strcmp
    cited for a claim about puts fails), "calls X" needs a cited call or jump line naming X, and
    "goes to 0xADDR, which calls X" needs that call in the cited control-flow block at 0xADDR.
    Every entity can be in the evidence while the sentence still pairs them wrongly.
 D1-D3. Dynamic evidence (docs/SANDBOX.md): a dyn.* cite brings its dyn.run; an identity resting only
    on the in-guest monitor is a hypothesis; run-time wording needs a dyn.* record, and a run's silence
    is never stated as "does not".
 7. Readings code can check: fs:[0x28] is named as the stack canary, not program data; "is not called"
    cites an xrefs.to record with no references (data pointers count); "makes no calls" cites no call;
    "0x258 (400 seconds)" fails: a hex number and its decimal must agree. A Windows text conversion goes
    the way its function goes, an A or W function takes the text its letter says, and "calls X" fails
    when the cited code only has X's name in a string (GetProcAddress looked it up; nothing called it).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import purpose, sigs
from .capabilities import CAPABILITIES
from .evidence import EvidenceStore
from .glosses import CANARY_RE, text_form
from .names import algorithms, says

KINDS = ("identity", "behavior", "data", "relation", "hypothesis")
CONFIDENCE = ("low", "medium", "high")
INTERPRETIVE = ("behavior", "identity", "hypothesis")  # kinds that need judgement, not a direct read
CODE_TOOLS = {"disasm.range", "cfg.view", "func.decompile"}
MAX_CITES = 8
KEY_RE = re.compile(r"(?i)\b(?:encryption|decryption|cipher|aes|rc4|des|x?tea|chacha\w*|crypto\w*|session|"
                    r"secret|xor) key\b(?![-\s]schedule)|\bkey (?:material|candidate|schedule input)\b|\b(?:the|its|a) key is\b")
SIG_NAME_RE = re.compile(r"(?:\bmatch |<sig:)([A-Z0-9_]+)\b")

HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
SUB_RE = re.compile(r"\bsub_([0-9a-fA-F]+)\b")
STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
TICK_RE = re.compile(r"`([^`]+)`")
# an import's name; Microsoft C++ names are "?name@class@@codes", with @ and ? inside
_AT = r"(?:(?<![\w?@$])\?[\w?$@]+@|(?<![?@$])\b[A-Za-z_][\w.]*@)(?:plt|got|iat|stub|reloc)\b"
AT_RE = re.compile(f"({_AT})")
_ENTITY = r'(`[^`]+`|"(?:[^"\\]|\\.)*"|' + _AT + r'|\bsub_[0-9a-fA-F]+\b)'
BIND_RE = re.compile(_ENTITY + r" at (0x[0-9a-fA-F]+)\b")
CALLS_RE = re.compile(r"\bcalls " + _ENTITY)
# "goes to 0x1189, which calls sub_11c0": the callee belongs to that block (rule 6c). Every name could be a
# call somewhere in the cited record while the sentence puts it on the wrong side of the branch.
BLOCK_CALLS_RE = re.compile(r"\b(0x[0-9a-fA-F]+), which calls " + _ENTITY)
CALL_LINE_RE = re.compile(r"^(0x[0-9a-fA-F]+): (?:call|jmp|goto|if \()|\bcall\b|\bjmp\b")


LITERAL_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_DATA_ROW_RE = re.compile(r"^(0x[0-9a-fA-F]+: ((?:[0-9a-f]{2} ?)+?))  \|")


def structural(line: str, tool: str) -> str:
    """The part of an evidence line that maid wrote, with the sample's own text taken out: every quoted
    string literal (tools print strings escaped, so a literal cannot close early), a strings.find
    entry's text, and data.read's hex and ASCII columns. Names are already escaped at load time (S1)."""
    if tool == "strings.find":
        m = re.match(r"^0x[0-9a-fA-F]+:", line)
        return m[0] if m else line
    if tool == "data.read":
        m = _DATA_ROW_RE.match(line)
        if m:
            n = len(m[2].split())
            line = m[1].split(":", 1)[0] + ":" + line[m.end() + n + 1:]
    return LITERAL_RE.sub('""', line)


CANARY_WORDS_RE = re.compile(r"(?i)canary|stack[- ]protector|stack[- ]smashing|stack[- ]cookie|security cookie")
# the canary is compiler hardening: graded false on the combo banks when called anti-analysis or the
# program's own defensive programming (3 of 11 false whole-program claims kept, 4B and 9B alike)
CANARY_AS_ANTI_RE = re.compile(r"(?i)anti-?(?:analysis|debug\w*|reversing|tamper\w*)|\bevasion\b|\bevad\w+|"
                               r"defensive programming|\bobfuscat\w+")
NOT_CALLED_RE = re.compile(r"(?i)\b(?:is|are|was) (?:not|never) (?:called|referenced|used|invoked)\b|"
                           r"\bnot (?:called|referenced|invoked) by any\b|\bno (?:callers|references|xrefs)\b|"
                           r"\bnothing (?:calls|references) (?:it|this)\b|\b(?:is )?dead code\b|\bunreferenced\b")
NO_CALLS_RE = re.compile(r"(?i)\b(?:makes|has|with|making) no (?:direct |other |outside |external )?(?:function )?calls?\b|"
                         r"\bwithout (?:making )?any (?:direct |other |outside |external )?(?:function )?calls?\b|"
                         r"\bwithout calling\b|\bcalls nothing\b|\bdoes not call any\b")


# "0x258 (400 seconds)", "600 (0x258)": a hex number and the decimal the claim says it is
# a conversion is the bracket holding only the decimal, or the decimal and a time unit ("0x258 (600 seconds)");
# a size or count in brackets is another fact ("the field at 0x10 (4 bytes)", "0x2004 (10 cases)")
HEX_DEC_RE = re.compile(r"\b(0x[0-9a-fA-F]+)\s*\(\s*(?:=\s*|i\.e\.,?\s*|about\s*|decimal\s*)?(\d[\d,]*)"
                        r"(?:\s*(?:in\s+decimal|decimal|dec|ms|milliseconds?|s|secs?|seconds?|mins?|minutes?|hours?"
                        r"|days?|us|microseconds?|ns|nanoseconds?))?\s*\)")
DEC_HEX_RE = re.compile(r"(?<![\w.])(\d[\d,]*)\s*\(\s*(0x[0-9a-fA-F]+)\s*\)")
# "the first argument (rsi)": an ordinal that the register cannot have in System V (rdi, rsi, rdx, rcx,
# r8, r9) or Windows x64 (rcx, rdx, r8, r9); the graded 4B run swapped inner(3, r)'s arguments this way
ARG_ORDINAL_RE = re.compile(r"(?i)\b(first|1st|second|2nd|third|3rd|fourth|4th|fifth|5th|sixth|6th) "
                            r"(?:argument|arg|parameter)s?\s*\(\s*([re]?[a-z]{2}|r[89][dwb]?|[a-z]{2}l)\s*\)")
_ORDINAL_N = {"first": 1, "1st": 1, "second": 2, "2nd": 2, "third": 3, "3rd": 3, "fourth": 4, "4th": 4,
              "fifth": 5, "5th": 5, "sixth": 6, "6th": 6}
_REG_ORDINALS = {"di": {1}, "si": {2}, "dx": {3, 2}, "cx": {4, 1}, "r8": {5, 3}, "r9": {6, 4}}


# Windows text: MultiByteToWideChar makes UTF-16, WideCharToMultiByte makes 8-bit text. The two names are easy
# to swap (LLM-written malware converts back and forth for no reason, smelly_vx 2026-12-25)
_WIDE = r"(?:UTF-?16(?:-?LE)?|wide(?:[- ]char(?:acter)?s?)?|WCHARs?)"
_NARROW = r"(?:UTF-?8|multi-?byte|8-bit|ANSI|ASCII|narrow)"
_CONVERTS = {"MultiByteToWideChar": (_WIDE, _NARROW, "8-bit text to UTF-16"),
             "WideCharToMultiByte": (_NARROW, _WIDE, "UTF-16 text to 8-bit text")}
CONVERT_NAME_RE = re.compile(r"\b(MultiByteToWideChar|WideCharToMultiByte)\b")
_INTO = r"(?i)\b(?:in)?to\s+(?:an?\s+|the\s+|its\s+)?"
API_WORD_RE = re.compile(r"\b([A-Z][A-Za-z0-9]{3,}[AW])\b")
CALLED_NAME_RE = re.compile(r"(?i)\b(?:calls|calling|invokes|invoking)\s+(?:the\s+)?`?([A-Za-z_]\w{3,})\b")


INDIRECT_CALL_RE = re.compile(r"^0x[0-9a-fA-F]+: call (?:(?:qword |dword )?(?:ptr )?\[|[re]?[a-z]{2}\b|r\d+\b)")


# D3: wording that reports a run, not a reading of the code ("calls" stays a static fact: a call instruction)
OBSERVED_RE = re.compile(r"(?i)\b(?:was|were) observed\b|\bobserved (?:to|in|at|during)\b|"
                         r"\bduring (?:the|a|its) (?:sandbox )?run\b|\bin the sandbox\b|"
                         r"\b(?:it|the sample|the process|the program) (?:connected to|contacted|wrote to|spawned|injected into)\b")
NEVER_RE = re.compile(r"(?i)\b(?:does|did) not\b|\bnever\b|\bno (?:network|file|registry|process)\b|"
                      r"\bis not (?:malicious|active)\b|\binert\b")

MIN_QUOTE = 12  # shorter quotes ("mov", "0x1") are in almost every record: they must be a whole line (V1.2)
API_NAMES = frozenset(n for names in CAPABILITIES.values() for n in names)
WORD_RE = re.compile(r"(?<![\w@.`])([A-Za-z_][A-Za-z0-9_]{2,})(?![\w@`])")
# A lowercase word that is also a symbol ("system", "connect") is a name only after a call verb.
VERB_NAME_RE = re.compile(r"\b(?:calls?|invokes?|imports?|call to|calls to|via|using|through)\s+(?:the\s+)?"
                          r"([A-Za-z_][A-Za-z0-9_]{2,})\b")
IDENT_RE = re.compile(r"[a-z][A-Z]|_|\d")  # CreateRemoteThread, my_helper, md5: plainly identifiers


def _same_code(rec: dict, text: str) -> bool:
    """A kb.match record vouches for the name the claim gives: the function is the same code as the one
    known by that name (kb.py), and, where that code goes by several names, the claim gives them all."""
    return any(isinstance(m, dict) and m.get("grounds") and all(says(text, n) for n in m["names"])
               for m in rec["result"] or [])


def norm(s: str) -> str:
    """Whitespace collapsed, and the fence's stand-ins for <<< and >>> (authority.fence) read back,
    so a model that quotes a line as it was shown matches the record's own text (P3)."""
    return " ".join(s.replace("\u2039\u2039\u2039", "<<<").replace("\u203a\u203a\u203a", ">>>").split())


@dataclass
class Verdict:
    ok: bool
    claim: dict
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _nums(text: str) -> set[int]:
    return {int(h, 16) for h in HEX_RE.findall(text)}


# a decimal number in a claim, with the word after it: "4096 times", "returns 7", "600 seconds". Not part of a
# word or a hex number (x86, sha256, 0x10), not a bit width or an ordinal (64-bit, 2nd), not a version (1.2).
DEC_RE = re.compile(r"(?<![\w.\-+*/\[$#])(\d{1,3}(?:,\d{3})+|\d+)(?![\w.,]\d|[\w]|-bit| ?bits?\b|-byte)"
                    r"(?:\s+(times|iterations?|elements?|entries|items?|characters?|chars|bytes?|words?|"
                    r"ms|milliseconds?|us|microseconds?|seconds?|secs?|s|minutes?|mins?|hours?))?\b")
# words that make the number after them a value in the code: "returns 7", "exits with status 3", "compares
# it with 4096", "a threshold of 10", "loops 16 times" (the unit after it does the same)
VALUE_BEFORE_RE = re.compile(r"(?i)(?:\breturns?(?: the value| value)?|\breturn value (?:is |of )?|"
                             r"\b(?:exit|status|error) (?:code|status|value)(?: of| is)?|\bexits? with(?: status| code)?|"
                             r"\b(?:with|against|than|equals?|equal to)(?: the)?(?: value| constant| limit)?|"
                             r"\bthreshold(?: of)?|\blimit(?: of)?|\bconstant|\bset (?:\w+ )?to|\bloops?(?: exactly)?|"
                             r"\biterates?(?: exactly)?|\brepeats?|\bsleeps?(?: for)?|\bwaits?(?: for)?)\s+$")
_SCALES = {"": (1,), "times": (1,), "ms": (1, 1000), "milli": (1, 1000), "us": (1, 10**6), "micro": (1, 10**6),
           "sec": (1, 1000, 10**6), "s": (1, 1000, 10**6), "min": (60, 60000, 60 * 10**6), "hour": (3600, 3600000)}


SHIFT_RE = re.compile(r"\b(?:shl|sal|shr|sar|rol|ror)\b[^;\n]*,\s*(0x[0-9a-fA-F]+|\d+)\s*(?:;|$)", re.M)


def _shift_amounts(texts) -> set[int]:
    """The constant amounts of the shift instructions in the cited records."""
    return {int(a, 0) for t in texts for a in SHIFT_RE.findall(t)}


def _dec_grounded(n: int, unit: str, nums: set[int], shifts: set[int] | None = None) -> bool:
    """A decimal number is grounded like a hex one: it is in the cited evidence, read in the unit the
    code uses (sleep(600), Sleep(600000) and usleep for "600 seconds"). A count may also be the loop's
    bound (n - 1, `cmp i, 3` for 4 times) or a byte count of 2, 4 or 8-byte elements. A multiplier may
    be a shift (33 is shl 5 plus an add): by an amount some cited shift instruction has, not by any
    number in the evidence. Every record holds a 3 or a 0xc, which grounded "returns 7" and "loops
    4096 times" for any function."""
    if n in nums:
        return True
    if any(n in (1 << k, (1 << k) + 1, (1 << k) - 1) for k in (nums if shifts is None else shifts) if 0 < k < 32):
        return True
    if unit.startswith(("time", "iteration", "element", "entr", "item", "char", "word", "byte")):
        return any(v in nums for v in (n - 1, n * 2, n * 4, n * 8, n * 2 - 2, n * 4 - 4, n * 8 - 8))
    for pre, scales in _SCALES.items():
        if pre and unit.startswith(pre):
            return any(n * k in nums for k in scales)
    return False


class Validator:
    def __init__(self, store: EvidenceStore, known_names: set[str] | None = None):
        self.store = store
        self.known = known_names or set()
        bare = {n.split("@")[0] for n in self.known} | API_NAMES
        self.names = {n for n in bare if len(n) >= 4 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n)}

    def _weak(self, quote: str) -> bool:
        """A short quote made only of numbers, punctuation and mnemonic- or register-like words
        ("mov", "0x1", "rax") is on most lines of most records; a name or a string is not."""
        if re.search(r"<[A-Za-z_][\w.@]*>", quote):  # a symbol reference as the disassembly prints it
            return False
        if re.search(r'"[^"]{2,}"', quote):  # a quoted string literal, as the strings tool prints it
            return False
        for w in re.findall(r"[A-Za-z_][\w@.]*", quote):
            if w in self.names or not re.fullmatch(r"[a-z][a-z0-9]{0,5}", w):
                return False
        return True

    def bare_names(self, text: str) -> set[str]:
        """Names written without backticks that must still be in the cited evidence (V1.1): an
        identifier-shaped word that is a known symbol or API, or any known name right after a call verb."""
        def known(w: str) -> bool:
            return w in self.names or (w[-1:] in "AW" and w[:-1] in self.names)
        found = {w for w in WORD_RE.findall(text) if IDENT_RE.search(w) and known(w) and not SUB_RE.fullmatch(w)}
        found |= {w for w in VERB_NAME_RE.findall(text) if known(w)}
        return found

    def check(self, claim: object) -> Verdict:
        errors = self._shape(claim)
        if errors:
            return Verdict(False, claim if isinstance(claim, dict) else {}, errors)
        assert isinstance(claim, dict)
        claim = dict(claim)
        recs = []
        for i, c in enumerate(claim["cites"]):
            rec = self.store.get(c["ev"])
            if rec is None:  # rule 1
                errors.append(f"cite {i}: {c['ev']} does not exist")
                continue
            if not self.store.intact(rec):  # rule 1b: the stored record no longer matches its ID
                errors.append(f"cite {i}: {c['ev']} was changed after it was stored (its content no longer "
                              f"hashes to its ID)")
                continue
            recs.append(rec)
            text = norm(rec["text"])
            quote = norm(c["quote"])
            addr = c.get("addr")
            a = int(addr, 16) if addr else None
            if a is not None and rec["lo"] is not None and rec["hi"] is not None:  # rule 2
                if not rec["lo"] <= a < rec["hi"]:
                    errors.append(f"cite {i}: addr {addr} is outside {c['ev']} range "
                                  f"[{rec['lo']:#x}, {rec['hi']:#x})")
            if quote not in text:  # rule 3
                errors.append(f"cite {i}: quote not found in {c['ev']}")
            elif (len(quote) < MIN_QUOTE and self._weak(quote)
                  and not any(norm(ln) == quote for ln in rec["text"].splitlines())):
                errors.append(f"cite {i}: quote {quote!r} is too short to identify a line: copy at least "
                              f"{MIN_QUOTE} characters, a name, or the whole line")
            elif a is not None:
                line = next((ln for ln in rec["text"].splitlines() if ln.startswith(f"{a:#x}:")), None)
                if line is not None and quote not in norm(line):
                    errors.append(f"cite {i}: quote is not on the line for {addr} in {c['ev']}")
        if errors:
            return Verdict(False, claim, errors)

        corpus = " ".join(norm(r["text"]) for r in recs)  # rule 4
        corpus_nums = {int(h, 16) for h in HEX_RE.findall(corpus)}
        text = claim["claim"]
        for h in HEX_RE.findall(text):
            if int(h, 16) not in corpus_nums:
                errors.append(f"address {h} in claim text is not in the cited evidence")
        corpus_dec = corpus_nums | {int(d) for d in re.findall(r"(?<![\w.])\d+(?![\w.])", corpus) if len(d) < 19}
        bare = re.sub(r'"(?:[^"\\]|\\.)*"|`[^`]*`', "", text)
        shifts = _shift_amounts(r["text"] for r in recs)
        for m in DEC_RE.finditer(bare):  # rule 4c (review A3): values the code holds, not counts maid made
            d, unit = m[1], (m[2] or "").lower()
            n = int(d.replace(",", ""))
            if not (unit and not unit.startswith(("byte", "element", "entr", "item", "char", "word"))
                    or VALUE_BEFORE_RE.search(bare[max(0, m.start() - 40):m.start()])):
                continue
            if n > 2 and not _dec_grounded(n, unit, corpus_dec, shifts):
                errors.append(f"number {d} in claim text is not in the cited evidence (as {d} or {n:#x})")
        for s in SUB_RE.findall(text):
            if int(s, 16) not in corpus_nums and f"sub_{s}" not in corpus:
                errors.append(f"function sub_{s} in claim text is not in the cited evidence")
        for lit in STR_RE.findall(text):
            if norm(lit) and norm(lit) not in corpus:
                errors.append(f'string "{lit}" in claim text is not in the cited evidence')
        own = STR_RE.sub('""', text)  # the claim's own words: a ` or a key word inside a quoted string is the string's
        for name in set(TICK_RE.findall(own)) | set(AT_RE.findall(text)):
            if norm(name) not in corpus:
                errors.append(f"name {name} in claim text is not in the cited evidence")
        for name in sorted(self.bare_names(text)):
            if name not in corpus:
                errors.append(f"name {name} in claim text is not in the cited evidence")
        if errors:
            return Verdict(False, claim, errors)

        errors += self._bindings(text, recs)  # rule 6
        errors += self._readings(text, recs)  # rule 7
        if claim.get("kind") != "data":
            errors += purpose.check(claim, recs)  # rule 8: a role from the fixed list, with its evidence
        if errors:
            return Verdict(False, claim, errors)

        if KEY_RE.search(own):  # rule 5c: a key claim cites the bytes and the instruction that loads them
            tools = {r["tool"] for r in recs}
            if not tools & {"crypto.keys", "crypto.try", "data.read"} or not tools & CODE_TOOLS:
                return Verdict(False, claim, ["a claim about a key must cite the key bytes (crypto.keys, data.read "
                                              "or crypto.try) and the instruction that loads them"])
        notes = []
        if any(r["tool"] == "func.decompile" for r in recs) and claim["kind"] != "hypothesis":  # rule 5d
            plain = "\n".join(r["text"] for r in recs if r["tool"] != "func.decompile")
            named = HEX_RE.findall(text) + [f'"{s}"' for s in STR_RE.findall(text)]
            loose = [x for x in named if (x.strip('"') not in plain if x.startswith('"') else
                                          int(x, 16) not in _nums(plain))]
            if not plain or loose:
                claim["kind"] = "hypothesis"
                notes.append("rests on decompiled C alone for " + (", ".join(loose[:4]) or "everything")
                             + ": downgraded to hypothesis; cite the disassembly or data for each address and string")
        if claim["kind"] in ("identity", "behavior"):  # rule 5b: a table shared by several algorithms
            rules = {m.removesuffix("_XOR") for r in recs if r["tool"] == "sig.match" or r["tool"] in CODE_TOOLS
                     for m in SIG_NAME_RE.findall(r["text"])}
            bare = text
            for d in sigs.DESCRIPTIONS:  # the table's own name ("AES forward S-box") is not a claim of AES
                bare = bare.replace(d, "")
            alg = sigs.ambiguous(bare, rules) if rules else None
            if alg:
                claim["kind"], claim["confidence"] = "hypothesis", "low"
                notes.append(f"names {alg} on a table other algorithms share; downgraded to hypothesis: cite a "
                             f"cue only {alg} has, or name the family")
        notes_cited = [r["result"] for r in recs if r["tool"] == "note.write" and isinstance(r["result"], dict)]
        if notes_cited and not any(r["tool"] in CODE_TOOLS for r in recs):  # rule 5e: no stronger than its notes
            weakest = min(CONFIDENCE.index(n.get("confidence", "low")) if n.get("confidence") in CONFIDENCE
                          else 0 for n in notes_cited)
            if CONFIDENCE.index(claim.get("confidence", "medium")) > weakest:
                claim["confidence"] = CONFIDENCE[weakest]
                notes.append(f"rests on notes without citing code: confidence capped at {CONFIDENCE[weakest]}")
            if claim["kind"] != "hypothesis" and any(n.get("kind") == "hypothesis" for n in notes_cited):
                claim["kind"] = "hypothesis"
                notes.append("rests on a hypothesis note without citing code: downgraded to hypothesis")
        notes += self._dynamic(claim, text, recs)  # rules D1-D3 (dynamic evidence)
        if notes and notes[-1].startswith("REFUSE: "):
            return Verdict(False, claim, [notes[-1][8:]])
        if claim["kind"] in ("behavior", "relation") and all(r["tool"] in ("kb.match", "note.write")
                                                             and not purpose.conclusion(r) for r in recs):  # rule 5f
            claim["kind"] = "hypothesis"
            notes.append("rests on similar code in the knowledge base alone: downgraded to hypothesis; cite this "
                         "function's own code")
        if claim["kind"] == "identity":  # rule 5
            sig = any((r["tool"] == "sig.match" and re.search(r"(?m)^match ", r["text"]))  # a scan that found
                      or (r["tool"] == "kb.match" and _same_code(r, text)) for r in recs)  # something
            # an identity already verified (a note or proven fact that is one) carries over; two views of the
            # same bytes (a function's disassembly and its CFG) are not two witnesses (review A4)
            known = any(r["tool"] in ("note.write", "rules.proven") and isinstance(r["result"], dict)
                        and r["result"].get("kind") == "identity" for r in recs)
            if not sig and not known:
                claim["kind"] = "hypothesis"
                notes.append("identity claim downgraded to hypothesis: needs a signature match (sig.match), the same "
                             "code under the name it gives (a `match` line of kb.match) or a verified identity note")
            else:  # the match must be for what the claim names: any signature record used to vouch for any name
                vouched = "\n".join(purpose.conclusion(r) for r in recs)
                loose = sorted(algorithms(text) - algorithms(vouched))
                if loose:
                    claim["kind"] = "hypothesis"
                    notes.append(f"identity claim downgraded to hypothesis: it names {', '.join(loose)}, which no "
                                 "cited signature, match or note names")
        claim.pop("lead", None)
        if claim["kind"] == "hypothesis" and not purpose.leads(recs).isdisjoint(
                purpose.quoted_lines(claim, {r["ev_id"]: r for r in recs})):
            claim["lead"] = True  # so that no later claim rests on it (purpose.conclusion)
        return Verdict(True, claim, [], notes)

    @staticmethod
    def _dynamic(claim: dict, text: str, recs: list[dict]) -> list[str]:
        """D1: a dyn.* citation also cites its dyn.run (the report shows the environment and whether
        the run was patched). D2: an identity claim whose only dynamic support is the in-guest monitor
        (which the sample can feed lies) and that cites no code or signature is downgraded. D3: words
        of observation ("was observed", "at run time", "connected to") need a dynamic record, and
        "not observed" is never turned into "does not": a claim that rests on dynamic evidence alone
        and says something never happens is refused. Returns notes; a refusal is "REFUSE: why"."""
        dyn = [r for r in recs if r["tool"].startswith("dyn.")]
        notes: list[str] = []
        if OBSERVED_RE.search(text) and not dyn:
            return ["REFUSE: the claim says something was observed at run time but cites no dynamic (dyn.*) record"]
        if not dyn:
            return notes
        runs = {r["ev_id"] for r in dyn if r["tool"] == "dyn.run"}
        for r in dyn:
            if r["tool"] != "dyn.run" and not set(r.get("derived_from") or []) & runs:
                return [f"REFUSE: {r['ev_id']} is from a sandbox run: cite that run's dyn.run record too (D1)"]
        static = [r for r in recs if not r["tool"].startswith("dyn.")]
        if NEVER_RE.search(text) and not static:
            return ["REFUSE: a sandbox run shows what happened, not what cannot: 'not observed' is not 'does not' "
                    "(D3); say it was not observed in that run, or cite the code"]
        if claim["kind"] == "identity":
            trusted = [r for r in dyn if r["tool"] != "dyn.run" and r["args"].get("source") != "guest"]
            if not trusted and not any(r["tool"] in CODE_TOOLS or r["tool"] == "sig.match" for r in static):
                claim["kind"] = "hypothesis"
                notes.append("identity rests only on the in-guest monitor, which the sample can deceive: "
                             "downgraded to hypothesis (D2)")
        patched = [r for r in dyn if r["tool"] == "dyn.run" and isinstance(r["result"], dict)
                   and r["result"].get("patched")]
        if patched:
            notes.append("cites a run in which a check was forced (patched): behaviour may differ from an "
                         "unmodified run")
        return notes

    @staticmethod
    def _bindings(text: str, recs: list[dict]) -> list[str]:
        """Rule 6: a name a claim puts at an address, in a block or after "calls" must be on that line, in
        that block or on a cited call. Only what maid wrote counts: the sample's own text on a line (a
        string literal, a strings.find entry, data.read's bytes) is taken out first, so a string such as
        "call 0x1030 ; <CreateRemoteThread@plt>" cannot stand in for a call (forged-evidence recheck)."""
        def on_line(entity: str, line: str, tool: str) -> bool:
            if entity.startswith('"'):
                return norm(entity[1:-1]) in norm(line)
            line = structural(line, tool)
            if entity.startswith("`"):
                return entity.strip("`") in line
            if entity.startswith("sub_"):
                return entity in line or f"{int(entity[4:], 16):#x}" in line
            # an import form (`x@plt`) only as a whole name: never inside a longer one the file defined
            return re.search(r"(?<![\w.$?@])" + re.escape(entity) + r"(?![\w$?@])", line) is not None

        def is_call(line: str, tool: str) -> bool:
            return bool(CALL_LINE_RE.search(structural(line, tool)))

        lines: dict[int, list[tuple[str, str]]] = {}
        code_lines: list[tuple[str, str]] = []
        all_lines: list[tuple[str, str]] = []
        for r in recs:
            for ln in r["text"].splitlines():
                all_lines.append((ln, r["tool"]))
                m = re.match(r"^(0x[0-9a-fA-F]+):", ln)
                if m:
                    lines.setdefault(int(m[1], 16), []).append((ln, r["tool"]))
                    if r["tool"] in CODE_TOOLS:
                        code_lines.append((ln, r["tool"]))
        errors = []
        for ent, addr in BIND_RE.findall(text):
            cand = lines.get(int(addr, 16))
            if cand and not any(on_line(ent, ln, tool) for ln, tool in cand):
                errors.append(f"{ent} is not on the cited line for {addr}")
        blocks: dict[int, list[str]] = {}  # rule 6c: a block of a cited cfg.view record -> its lines
        for r in recs:
            if r["tool"] != "cfg.view":
                continue
            cur = None
            for ln in r["text"].splitlines():
                h = re.match(r"^; B\d+ at (0x[0-9a-fA-F]+)", ln)
                if h:
                    cur = blocks.setdefault(int(h[1], 16), [])
                elif cur is not None:
                    cur.append(ln)
        for addr, ent in BLOCK_CALLS_RE.findall(text):
            body = blocks.get(int(addr, 16))
            if body is not None and not any(on_line(ent, ln, "cfg.view") for ln in body if is_call(ln, "cfg.view")):
                errors.append(f"the block at {addr} does not call {ent}: the cited control-flow record shows what it does")
        for ent in CALLS_RE.findall(text):
            if not (ent.startswith(("`", "sub_")) or "@" in ent):
                continue
            if code_lines:
                if not any(on_line(ent, ln, tool) for ln, tool in code_lines if is_call(ln, tool)):
                    errors.append(f"no cited call or jump names {ent}")
            elif not any(on_line(ent, ln, tool) for ln, tool in all_lines):  # cites no code: the name must
                errors.append(f"no cited record names {ent} outside the sample's own text")  # be maid's
        return errors

    @staticmethod
    def _readings(text: str, recs: list[dict]) -> list[str]:
        """Rule 7: misreadings code can see (docs/ACCURACY.md): the stack canary as program data, a
        function called through a pointer as never called, and a function with calls as calling nothing."""
        errors = []
        if CANARY_RE.search(text) and not CANARY_WORDS_RE.search(text):
            errors.append("fs:[0x28] (gs:[0x14] on 32-bit) is the stack-protector canary the compiler inserts, not "
                          "input, a threshold or program data: call it the stack canary or leave it out")
        if CANARY_WORDS_RE.search(text) and CANARY_AS_ANTI_RE.search(text):
            errors.append("the stack canary is hardening the compiler inserts, not anti-analysis, evasion or the "
                          "program's own defensive code: leave it out of that claim")
        for h, d in HEX_DEC_RE.findall(text) + [(h, d) for d, h in DEC_HEX_RE.findall(text)]:
            v, said = int(h, 16), int(d.replace(",", ""))
            # a conversion gone wrong is near the right value ("0x258 (400 seconds)"); a far one is
            # another fact in brackets ("the table at 0x2004 (10 cases)")
            if v != said and said and v and 0.25 <= said / v <= 4:
                errors.append(f"{h} is {v} in decimal, not {d}")
        for word, reg in ARG_ORDINAL_RE.findall(text):
            r = reg.lower()
            key = r[:2] if r[1].isdigit() else {"dl": "dx", "cl": "cx"}.get(r, r.lstrip("re")[:2])
            want = _REG_ORDINALS.get(key)
            if want and _ORDINAL_N[word.lower()] not in want:
                errors.append(f"{reg} is not the {word} argument: arguments go in rdi, rsi, rdx, rcx, r8, r9 "
                              f"(Windows x64: rcx, rdx, r8, r9); the {{args: ...}} note on a call line names them")
        conv = set(CONVERT_NAME_RE.findall(text))
        if len(conv) == 1:
            name = conv.pop()
            into, other, does = _CONVERTS[name]
            if re.search(r"(?i)\b(?:convert|translat|transform|encod|chang|turn)\w*\b[^.;]{0,80}?" + _INTO[4:] + other + r"\b", text) and not re.search(_INTO + into + r"\b", text):
                errors.append(f"{name} converts {does}, not the other way round")
        forms = {n for n in API_WORD_RE.findall(text) if text_form(n)}
        if len(forms) == 1 and not CONVERT_NAME_RE.search(text):
            name = forms.pop()
            wrong = _WIDE if name[-1] == "A" else r"(?:8-bit|ANSI|narrow)"
            api, kind = re.escape(name) + r"(?:@iat)?`?", r"[\s-]+(?:version|variant|form)\b"
            # only the text the function is given, or the letter itself: what an opened file holds is its own matter
            m = re.search(r"(?i)" + api + r"(?: at 0x[0-9a-f]+)?,? (?:with|on|for|given|takes|taking|passing|using) (?:an? |the |its )?"
                          + wrong + r"[\s-]+(?:\w+ )?(?:string|path|(?:file ?)?name|argument|parameter)s?\b|"
                          + wrong + kind + r",? (?:of )?`?" + api + "|" + api + r",? (?:is )?(?:the|an?) " + wrong + kind, text)
            if m and not re.search(r"(?i)\b(?:not|than|instead|converted|converts)\b", text):
                errors.append(f"{name} takes {'8-bit (ANSI)' if name[-1] == 'A' else 'UTF-16'} text, as its last letter "
                              f"says, not \"{m[0]}\"")
        code = [structural(ln, r["tool"]) for r in recs if r["tool"] in CODE_TOOLS for ln in r["text"].splitlines()]
        for name in set(CALLED_NAME_RE.findall(STR_RE.sub('""', text))):
            named = re.compile(r"(?<!\w)" + re.escape(name) + r"(?!\w)")
            if not code or any(named.search(ln) for ln in code):
                continue
            if any(name == s for r in recs for s in STR_RE.findall(r["text"])) and not any(
                    INDIRECT_CALL_RE.match(ln) and not re.search(r"<|\{calls ", ln) for ln in code):
                errors.append(f"the cited code holds {name} only as a string: it looks the function up or passes its "
                              "name on, and no call to it is cited")
        own = STR_RE.sub('""', text)  # "is not used" inside a quoted message is the program's sentence
        if NOT_CALLED_RE.search(own) and not any(
                r["tool"] == "xrefs.to" and "total references=0" in r["text"] for r in recs):
            errors.append("a claim that nothing calls or uses a function must cite its xrefs.to record showing "
                          "total references=0 (a function can also be called through a pointer stored in data)")
        if NO_CALLS_RE.search(own):
            direct_only = "direct" in text.lower()
            calls = [ln for r in recs if r["tool"] in ("disasm.range", "cfg.view") for ln in r["text"].splitlines()
                     if re.match(r"^0x[0-9a-fA-F]+: call\b", ln)
                     and not (direct_only and INDIRECT_CALL_RE.match(ln))]
            if calls:
                errors.append(f"the cited code does make calls ({calls[0].split(';')[0].strip()}): "
                              f"say what it calls instead of that it calls nothing")
        return errors

    @staticmethod
    def _shape(claim: object) -> list[str]:
        if not isinstance(claim, dict):
            return ["claim must be an object"]
        e = []
        text = claim.get("claim")
        if not isinstance(text, str) or not text.strip() or len(text) > 400:
            e.append("claim text must be 1..400 characters")
        elif any(ord(ch) < 0x20 or 0x7F <= ord(ch) < 0xA0 or ch in "\u2028\u2029" for ch in text):
            # a claim becomes a note.write record: a line break in it would add a line that looks like
            # tool output (an address and an instruction) to evidence later tasks cite
            e.append("claim text must be one line, with no control characters")
        if claim.get("kind") not in KINDS:
            e.append(f"kind must be one of {KINDS}")
        if claim.get("confidence", "medium") not in CONFIDENCE:
            e.append(f"confidence must be one of {CONFIDENCE}")
        cites = claim.get("cites")
        if not isinstance(cites, list) or not 1 <= len(cites) <= MAX_CITES:
            e.append(f"cites must have 1..{MAX_CITES} entries")
            return e
        for i, c in enumerate(cites):
            if not isinstance(c, dict) or not isinstance(c.get("ev"), str):
                e.append(f"cite {i}: needs an ev ID")
                continue
            q = c.get("quote")
            if not isinstance(q, str) or len(norm(q)) < 3 or len(q) > 300:
                e.append(f"cite {i}: quote must be 3..300 characters")
            addr = c.get("addr")
            if addr is not None and (not isinstance(addr, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", addr)):
                e.append(f"cite {i}: addr must be a hex string like 0x401000")
        return e
