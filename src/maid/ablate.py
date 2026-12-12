"""Switches for the subsystem ablation study (bench/ablation, docs/ABLATION.md). Measurement only.

MAID_ABLATE is a comma list of subsystems to turn off for one run:

  bottomup     no callee notes in a function's prompt, no leaves-first order, no module tasks
               (the rollup reads the function notes directly, as on a small binary)
  specialists  no per-domain special tasks
  ledger       no refuted claims or open hypotheses shown to later tasks, so nothing is dropped
               as a restatement and no hypothesis is confirmed or refuted

The knowledge base is turned off by pointing MAID_KB at a file that does not exist; the team,
judge, critic, symbolic and blind checks have their own flags (--agents, --judge, --critic,
--symbolic, --blind). Unset, nothing changes.
"""

from __future__ import annotations

import os

KNOWN = frozenset({"bottomup", "specialists", "ledger"})


def off(name: str) -> bool:
    """True when MAID_ABLATE turns this subsystem off."""
    return name in {p.strip() for p in os.environ.get("MAID_ABLATE", "").split(",") if p.strip()}
