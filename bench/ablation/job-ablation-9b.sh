#!/bin/sh
# Historical: needs maid at 6982c3c or earlier (MAID_ABLATE and the removed subsystems; docs/ABLATION.md).
# mem: 6G
# Subsystem ablation, 9B (docs/ABLATION.md). Six arms on six fresh self-play programs (seeds 9001-9006,
# 18 templates, ~30 functions each, so module tasks and specialists fire): full (seed 1), full2 (seed 2,
# the run-to-run noise floor), single (--agents single: one solo worker, no judge, no critic),
# nobottomup, noledger, nospecial (MAID_ABLATE). Every arm has the knowledge base off (MAID_KB points
# nowhere) so nerv's local KB cannot differ between arms. Gate subsystems (judge, critic, symbolic, blind,
# calibration) are measured afterwards by replay on the full arm's databases: no GPU.
# Needs maid with bench/ablation landed, the 9B server on 127.0.0.1:8081, gcc/strip not needed (prebuilt).
# Programs are only read, never run. Resumable: a build whose done.json exists is skipped. Program-major
# order, so a stopped job leaves complete programs across all arms (paired). ~20-30 min a run, 36 runs.
set -u
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$HOME/Downloads/CLAUDEHOME/maid-eval/ablation-v1}
ep=${ENDPOINT:-http://127.0.0.1:8081/v1}
src=${MAID_SRC:-$HOME/Downloads/CLAUDEHOME/maid}
python3 -c "import maid.ablate" 2>/dev/null || { echo "this maid has no maid.ablate: land bench/ablation first"; exit 2; }
mkdir -p "$out" && [ -d "$out/corpus" ] || tar xzf "$here/ablation-v1-corpus.tar.gz" -C "$out"
up=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do curl -sf "$ep/models" > /dev/null 2>&1 && { up=1; break; }; sleep 10; done
[ "$up" = 1 ] || { echo "model server at $ep did not answer: not running"; exit 1; }
export MAID_KB=$out/no-kb.sqlite  # does not exist: knowledge base off in every arm
sp=$src/bench/selfplay/selfplay.py
arm() {  # arm-name MAID_ABLATE extra-args... ; one program (P) at a time
  name=$1; abl=$2; shift 2
  MAID_ABLATE=$abl python3 "$sp" run "$out/corpus1" --runs "$name" -- --model openai --endpoint "$ep" \
      --timeout 7200 "$@" >> "$out/$name.log" 2>&1
}
for s in 9001 9002 9003 9004 9005 9006; do
  P=sp$s; mkdir -p "$out/corpus1" && ln -sfn "$out/corpus/$P" "$out/corpus1/$P"
  arm full "" ; arm full2 "" --model-seed 2 ; arm single "" --agents single
  arm nobottomup bottomup ; arm noledger ledger ; arm nospecial specialists
  rm -f "$out/corpus1/$P"
done
# upload: the whole $out/corpus folder (each sp*/<arm>/<build>/maid.db, eval.json, report.md) and *.log
