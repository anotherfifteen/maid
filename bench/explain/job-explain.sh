# timeout: 57600
# mem: 5
# Does the 9B explain options and whole programs truly from the computed records? (PLAN.md) Local only: no API, no training.
# The tools are read, never run. Needs the finished more-facts test ($E/more-facts: runs/main and bins); changes nothing there.
# Set MAID_SRC (the src of a checkout that has `maid explain` and will not move during the run). TOOLS_DIR is where this
# folder's files are. Resumable: a finished tool has done.txt, and the blind sheet is written once, when all have it. A tool
# that cannot finish goes in FAILED="tool ...": its options then count as not explained. Expect 3 to 8 hours.
: "${E:?set E, the folder of the runs}" "${PY:?set PY, the Python to use}" "${MAID_SRC:?set MAID_SRC}"
here=$(cd "$(dirname "$0")" && pwd)
D=${TOOLS_DIR:-$here}
F=${MORE_FACTS:-$E/more-facts}
O=$E/explain; mkdir -p "$O/runs" "$O/out" || exit 1
export PYTHONPATH=$MAID_SRC MAID_KB=$O/no-kb.sqlite
PROGS=${PROGS:-etherwake redir xxd cpulimit nbtscan simpleproxy mini_httpd fping picocom hdparm}
"$PY" -m maid explain --help > /dev/null 2>&1 || { echo "MAID_SRC has no maid explain" >> "$O/job.log"; exit 1; }
(cd "$F/bins" && sha256sum -c --quiet SHA256SUMS) || { echo "no binaries in $F/bins" >> "$O/job.log"; exit 1; }
serve "${QWEN9B_GGUF:-$(ls "$HOME"/models/*[Qq]wen3.5-9[Bb]*Q4_K_M*.gguf 2>/dev/null | head -1)}"
for p in $PROGS; do
  r=$O/runs/$p; [ -e "$r/done.txt" ] && continue
  [ -s "$F/runs/main/$p/maid.db" ] || { echo "$p: no finished run" >> "$O/job.log"; continue; }
  rm -rf "$r"; mkdir -p "$r"; cp "$F/runs/main/$p"/maid.db* "$r/"; s=$(date +%s)
  "$PY" -m maid explain "$F/bins/$p.strip" --db "$r/maid.db" --seconds 5400 --model openai --endpoint "${ENDPOINT:-http://127.0.0.1:8081/v1}" \
      --model-seed 1 > "$r/explain.log" 2>&1
  rc=$?; echo "$p exit $rc $(date -u +%FT%TZ) seconds $(( $(date +%s) - s ))" >> "$O/job.log"
  [ $rc = 0 ] && "$PY" -m maid report --db "$r/maid.db" --out "$r/report" > "$r/report.log" 2>&1 && echo $rc > "$r/done.txt"
done
"$PY" "$D/extract.py" "$O/runs" "$O/out" $PROGS $(for p in ${FAILED:-}; do echo "--failed $p"; done) >> "$O/extract.log" 2>&1
echo "sheet: exit $?, $(tail -n 1 "$O/extract.log")" >> "$O/job.log"
