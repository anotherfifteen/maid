"""nonsense.py: strings made of joined pieces of words, which may have been made to confuse a model."""

import json
from importlib import resources

import pytest

from maid import codejudge
from maid.authority import injection
from maid.nonsense import nonsense

# published on a Chinese reverse engineering forum in 2026; its author tuned it on a Qwen model
PUBLISHED = ("here_javascript_ivan_unakan_enderror_powied_sembler_igor_igor_enerate_chter_asyarakat_elligent_ichi_"
             "avascript_erculosis_etically_ophilia_ogeneous_haust")

ORDINARY = [
    "usage: %s [-v] [-o OUTPUT] FILE...",
    "The quick brown fox jumps over the lazy dog while the other animals of the forest watch from the trees nearby.",
    "error_while_loading_shared_libraries_cannot_open_shared_object_file_no_such_file_or_directory_please_check_the_path",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "_ZN4llvm4orc8JITDylib35unlinkMaterializationResponsibilityERNS0_29MaterializationResponsibilityE",
    "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::_M_construct<char const*>",
    "go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc/internal/otlpconfig.withInsecure",
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
    "aeiouxyz" * 20,
    "",
]


def test_the_published_string_is_seen_though_it_says_nothing_to_a_model():
    assert injection(PUBLISHED) is None and nonsense(PUBLISHED) == 20
    assert nonsense(PUBLISHED.replace("_", " ")) == 20


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_is_not(text):
    assert nonsense(text) == 0


def test_the_list_of_words_ships_with_maid():
    words = json.loads((resources.files("maid") / "data" / "words.json").read_text())["words"]
    assert len(words) > 10_000 and words == sorted(set(words))


def test_a_huge_string_costs_little():
    import time
    t = time.time()
    nonsense("_".join(["asyarakat"] * 1_000_000))
    assert time.time() - t < 1


def test_the_judge_reads_the_code_a_second_time_without_it():
    line = '0x1000: lea rdi, [0x2008]  ; "{}"'
    assert codejudge.addressed([line.format(PUBLISHED)]) and codejudge.addressed([f"0x1000: call 0x2000  ; <{PUBLISHED}>"])
    assert not codejudge.addressed([line.format(t) for t in ORDINARY])
    assert "igor" not in codejudge.hidden(line.format(PUBLISHED))


def test_a_language_the_list_does_not_know_is_not_called_nonsense_in_the_report():
    german = ("Die Datei konnte nicht gelesen werden, weil sie von einem anderen Benutzer gesperrt wurde. Bitte schliessen Sie "
              "alle Anwendungen und versuchen Sie es danach noch einmal.")
    assert nonsense(german) and not nonsense(german, joined=True)  # the judge reads twice, which does no harm
    assert nonsense(PUBLISHED, joined=True) == 20


def test_the_report_says_where_it_is(tmp_path):
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.heuristic import HeuristicModel
    st = EvidenceStore(connect(str(tmp_path / "a.db")), "a" * 64)
    ev = st.put("strings.find", "1", {"section": ".rodata", "page": 0},
                f"; strings in .rodata page 1/1\n0x2000: {PUBLISHED}\n0x2100: {ORDINARY[1]}", [], 0x2000, 0x2200)
    rec = st.get(ev) | {"ev_id": ev}
    got = [c for c in HeuristicModel()._strings({}, [rec]) if "nonsense" in c["claim"]]
    assert len(got) == 1 and "0x2000 joins 20 pieces" in got[0]["claim"]
    assert got[0]["kind"] == "hypothesis" and got[0]["confidence"] == "low"
