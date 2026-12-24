"""The command-line interface read by rules (interface.py): getopt strings and tables, option-like
strings, usage text, exit statuses; real-tools bench 2026-12-20."""

import shutil
import subprocess

import pytest
from conftest import CC

from maid import interface
from maid.binary import Binary

SRC = r"""
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int verbose;
static struct option longs[] = {
    {"output", required_argument, 0, 'o'},
    {"verbose", no_argument, &verbose, 1},
    {"level", optional_argument, 0, 'l'},
    {0, 0, 0, 0},
};
__attribute__((noinline)) static void usage(void) {
    fputs("Usage: tool [-o FILE] [-l[N]] [--verbose] [--mode=fast] input\n", stderr);
    fputs("  -h\t\tshow this help, then exit\n", stderr);
    exit(2);
}
int main(int argc, char **argv) {
    int c;
    while ((c = getopt_long(argc, argv, "o:l::h", longs, 0)) != -1) {
        if (c == 'h') usage();
        if (c == '?') exit(64);
    }
    for (int i = optind; i < argc; i++)
        if (strcmp(argv[i], "--mode=fast") == 0) puts(argv[i]);
    return 0;
}
"""


@pytest.fixture(scope="module")
def tool(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    d = tmp_path_factory.mktemp("cli")
    (d / "t.c").write_text(SRC)
    exe = str(d / "t")
    subprocess.run([CC, "-O2", "-s", "-o", exe, str(d / "t.c")], check=True)
    return exe


def test_expand_optstring():
    assert interface.expand_optstring("+ab:c::") == ["-a", "-b <value>", "-c [value]"]


def test_scan_reads_getopt_long_table_options_usage_and_exits(tool):
    text = "\n".join(interface.scan(Binary(tool)))
    assert 'option string "o:l::h"' in text and "-o <value>, -l [value], -h" in text, text
    assert "long option --output (takes a value; getopt returns 'o')" in text, text
    assert "long option --verbose (takes no value; sets the int at" in text, text
    assert "long option --level (takes an optional value" in text, text
    assert 'option-like string "--mode=fast"' in text, text
    assert 'usage/help text at' in text and "Usage: tool [-o FILE]" in text, text
    assert "exit(2) called at" in text and "exit(64) called at" in text, text


def test_rules_claims_pass_the_validator_in_a_run(tool, tmp_path):
    from maid.board import Board
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    c = Coordinator(str(tmp_path / "r.db"), Binary(tool), HeuristicModel(), log=lambda *_: None, timeout=300)
    c.run()
    bd = Board(c.con)
    t = bd.tasks(kind="triage")[0]
    th = bd.thread(t["id"])
    kept = [m["body"]["claim"]["claim"] for m in th if m["kind"] == "claim"]
    assert not [m for m in th if m["kind"] == "rejected"], [m["body"] for m in th if m["kind"] == "rejected"]
    assert any(r'"-h\t\tshow this help, then exit"' in k for k in kept), kept  # a tab is shown escaped: one line
    assert any(k.startswith(interface.CLAIM_MARKS[0]) for k in kept), kept
    assert any(interface.CLAIM_MARKS[1] in k and "--output" in k for k in kept), kept
    assert any(interface.CLAIM_MARKS[4] + "64" in k for k in kept), kept
    md = markdown(collect(c.con))
    assert "Command-line interface, as the code shows it:" in md
