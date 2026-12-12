"""The computed API-hash check (hashfn.py): run the program's own hash function on probe names."""

import shutil
import subprocess

import pytest

from maid import apihash, hashfn
from maid.binary import open_binary
from tests.conftest import CC


@pytest.fixture(scope="module")
def resolver(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    out = tmp_path_factory.mktemp("hashfn") / "resolver"
    subprocess.run([CC, "-O2", "-fno-inline", "-o", str(out), "tests/fixtures/resolver.c"], check=True)
    b = open_binary(str(out))
    return b, {n: a for a, (n, _) in b.symbols.items()}


def test_djb2_is_named_by_running_it(resolver):
    b, sym = resolver
    alg, wide, got = hashfn.identify(b, sym["hash_djb2"])
    assert alg == "djb2" and not wide and got["LoadLibraryA"] == apihash.djb2(b"LoadLibraryA")


def test_jenkins_over_the_lower_cased_name(resolver):
    b, sym = resolver
    assert hashfn.identify(b, sym["hash_jenkins_lower"])[0] == "jenkins (lower)"


def test_an_unknown_seed_is_a_hash_without_a_name_and_still_resolves(resolver):
    b, sym = resolver
    alg, wide, got = hashfn.identify(b, sym["hash_odd_seed"])
    assert alg is None and len(set(got.values())) == len(hashfn.PROBES)

    def odd(name):
        h = 0x1337C0DE
        for c in name.encode():
            h = (h * 31 + c) & 0xFFFFFFFF
        return h
    want = {odd("WinExec"), odd("CreateFileW"), 0x12345678}
    found = hashfn.resolve(b, sym["hash_odd_seed"], want, budget=60)
    assert found == {odd("WinExec"): "WinExec", odd("CreateFileW"): "CreateFileW"}


def test_a_constant_function_is_not_a_hash(resolver):
    b, sym = resolver
    assert hashfn.identify(b, sym["not_a_hash"])[0] is None
    assert hashfn.identify(b, sym["not_a_hash"])[2] == {}


def _tools(path, b, on):
    from maid.db import connect, set_meta
    from maid.evidence import EvidenceStore
    from maid.tools import Tools
    con = connect(str(path))
    if on:
        set_meta(con, "emulate", "on")
    return Tools(b, EvidenceStore(con, b.sha256))


def test_the_tool_resolves_its_callers_constant_and_is_gated(resolver, tmp_path):
    from maid.tools import ToolError
    b, sym = resolver
    with pytest.raises(ToolError, match="only the user can turn it on"):
        _tools(tmp_path / "off.db", b, False).call("hash.identify", {"addr": f"{sym['hash_djb2']:#x}"})
    t = _tools(tmp_path / "on.db", b, True)
    rec = t.store.get(t.call("hash.identify", {"addr": f"{sym['hash_djb2']:#x}"})[0])
    assert "every probe matches djb2 computed by maid" in rec["text"], rec["text"]
    odd = t.store.get(t.call("hash.identify", {"addr": f"{sym['hash_odd_seed']:#x}"})[0])["text"]
    assert "no algorithm maid knows" in odd and "0 of 1 large constants" in odd  # 0x9a1b2c3d is no export


def test_rules_claim_from_the_check_passes_the_validator(resolver, tmp_path):
    from maid.heuristic import HeuristicModel
    from maid.roles import KINDS, make_context
    from maid.validator import Validator
    b, sym = resolver
    t = _tools(tmp_path / "rules.db", b, True)
    lo = sym["hash_djb2"]
    from maid.inventory import function_at
    f = function_at(b, lo)
    task = {"id": 1, "kind": "func", "key": f"{lo:#x}", "lo": f.lo, "hi": f.hi, "attempts": 0, "payload": {"domain": None}}
    ctx = make_context(t, task)
    assert any(t.store.get(e)["tool"] == "hash.identify" for e in ctx.evidence)
    claims = HeuristicModel().act([], {}, ctx)["claims"]
    hits = [c for c in claims if "API-name hash" in c["claim"]]
    assert hits and all(Validator(t.store, set()).check(c).ok for c in hits), hits
