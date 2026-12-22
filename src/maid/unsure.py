"""Which of the model's claims maid states, and which it only reports as unsure (docs/ACCURACY.md, iteration 9).

A claim that passed every check maid can compute is still the reading of a small model. Two things
predict, on hand-graded claims, that such a claim is wrong, and together they beat either alone:

- the second look (the entailment judge) disputes it;
- where the judge read only the cited lines, it says a lot at once. A claim is false when any part of it is, so a sentence of more than
  MAX_WORDS words has many ways to be wrong, and code or the judge has checked only some of them.
  The judge that reads the whole code (codejudge.py) scores the claim as a whole, so there its score alone
  decides ("sure" on the claim): on unseen programs that was right more often than score and length.

Such a claim stays in the report, with its citations, marked **unsure** and why. Nothing is deleted.
A claim whose every readable part code proved is never unsure, nor one the analyst confirmed, nor a
rule's own fact. The mark is worked out from what the run stored, when the report is written: no
model call, and it applies to older runs too.

At the other end, a claim the whole-code judge scored SURE or more is marked **sure** (is_sure). That is a
measured rate, not a proof: see iteration 11. A claim with neither mark passed, and is less certain.
"""

from __future__ import annotations

MAX_WORDS = 25
# Fixed before the check that measured it (iteration 11): moving it needs that measurement again.
SURE = 0.85


def reason(c: dict) -> str | None:
    """Why maid is unsure of a claim the review kept, or None when it states it."""
    if c.get("by", "model") != "model" or c.get("analyst") == "right":
        return None
    if (c.get("check") or {}).get("result") == "proved":
        return None
    if c.get("judge") == "unjudged":
        return "the entailment check gave no verdict"
    if c.get("sure") is not None:
        return None  # judged on the whole code, and it passed: a disputed claim is not among the kept ones
    n = len(c.get("claim", "").split())
    if n > MAX_WORDS:
        return f"it says many things at once ({n} words), and not every part was checked"
    return None


def is_sure(c: dict) -> bool:
    """Did the whole-code judge score this kept claim high enough to mark it sure?"""
    return (c.get("by", "model") == "model" and c.get("judge") != "unjudged" and c.get("analyst") != "wrong"
            and c.get("sure") is not None and c["sure"] >= SURE and reason(c) is None)
