from maid import bottomup
from maid.binary import Insn


def call(at, to):
    return Insn(at, 5, f"call {to:#x}", "call", "call", to)


def test_call_edges_map_calls_to_their_functions():
    funcs = [(0x100, 0x110), (0x110, 0x120), (0x120, 0x130)]
    sweep = {".text": [call(0x100, 0x110), call(0x105, 0x120), call(0x112, 0x110), call(0x125, 0x999)]}
    assert bottomup.call_edges(sweep, funcs) == {0x100: {0x110, 0x120}, 0x110: set(), 0x120: set()}


def test_modules_cut_where_no_neighbour_calls_across():
    los = list(range(10))
    edges = {0: {1}, 1: {2}, 2: set(), 3: set(), 4: {5}, 5: {6}, 6: set(), 7: {8}, 8: {9}, 9: set()}
    mods = bottomup.modules(los, edges, lo_size=3, hi_size=16)
    assert sum(mods, []) == los
    assert mods == [[0, 1, 2, 3], [4, 5, 6], [7, 8, 9]]  # the lone function joins its neighbour
    assert all(len(m) >= 3 for m in mods)


def test_modules_split_large_pieces_at_the_weakest_boundary():
    los = list(range(40))
    edges = {i: {i + 1} for i in range(39)}
    edges[39] = set()
    edges[19] = set()  # the chain is broken nowhere, but 19->20 is missing: the cut belongs there
    edges[18] = {19, 20}
    mods = bottomup.modules(los, edges, lo_size=3, hi_size=16)
    assert sum(mods, []) == los
    assert all(3 <= len(m) <= 16 for m in mods)


def test_chunks_and_rank():
    assert bottomup.chunks(list(range(5)), 2) == [[0, 1], [2, 3], [4]]
    order = sorted(["a calls b at 0x1 [kind=relation; cites x]", "a decrypts [kind=behavior; cites x]",
                    "a makes no direct calls [kind=behavior; cites x]", "a is AES [kind=identity; cites x]"],
                   key=bottomup.rank)
    assert order[0].startswith("a is AES") and order[1].startswith("a decrypts")
    assert "no direct calls" in order[-1]


class Store:
    def __init__(self, texts):
        self.t = texts

    def get(self, e):
        return {"ev_id": e, "text": self.t[e]} if e in self.t else None


def test_ranked_lets_members_take_turns_and_drops_mechanical_last():
    st = Store({"a1": "f is AES [kind=identity; c]", "a2": "f decrypts [kind=behavior; c]",
                "a3": "f treats rdi as a pointer to a structure or array [kind=hypothesis; c]",
                "b1": "g sends [kind=behavior; c]", "b2": "In g, when rax == 0 it goes to 0x1 [kind=behavior; c]"})
    assert bottomup.ranked(st, [["a3", "a2", "a1"], ["b2", "b1"]], 3) == ["a1", "a2", "b1"]
    assert bottomup.salient(st.t["b1"]) and not bottomup.salient(st.t["b2"]) and not bottomup.salient(st.t["a3"])


def test_a_quiet_module_does_not_restate_a_key_candidate():
    """A module with nothing notable restates one member note. A key-candidate note restated that way
    cites no key bytes, fails the validator every attempt and blocked runs on grep, tar and find."""
    from maid.heuristic import _summarised
    from maid.validator import KEY_RE
    key = {"ev_id": "ev:1", "text": "sub_1 loads data at 0x7f8 (entropy 1.1 bits per byte); this is a key "
                                       "material candidate, in file byte order. [kind=data]"}
    plain = {"ev_id": "ev:2", "text": "sub_2 makes no direct calls in [0x10, 0x20). [kind=behavior]"}
    c = _summarised("mod_1", [key, plain])
    assert not KEY_RE.search(c["claim"]) and c["cites"][0]["ev"] == "ev:2"
    assert _summarised("mod_1", [key])["cites"][0]["ev"] == "ev:1"  # nothing else to say: as before
