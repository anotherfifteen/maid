#!/bin/bash
# timeout: 172800
# mem: 5
# Real-tools report fixes (2026-12-20), free and local: maid with the 9B on the same 17 binaries and
# time limits as job 97 (rebuild-v2), at this checkout's commit, then the automatic checks side by side
# with v2: whole-program summary written, functions read, interface and effects lists, wiring claims in
# the summary (reportcheck.py), options named (options.py), and the coverage table. No rewriter, no
# Ghidra, nothing leaves the machine. The checkout at $REPO must be at the commit that has the fixes.
# Runs inside the PC queue runner (serve, log, stage, $M9, $E, $PY), or alone with a 9B server on
# $ENDPOINT. Resumable: a finished program is skipped. Run as an ordinary user, never as root.
set -u
REPO=${REBUILD_REPO:-${W:-$HOME}/rebuild}
EV=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}
O=$EV/${REBUILD_OUT:-rebuild-v3}
V2=$EV/rebuild-v2
PY=${PY:-python3}
ENDPOINT=${ENDPOINT:-http://127.0.0.1:8081/v1}
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
B=$REPO/bench/rebuild
mkdir -p "$O"
[ -f "$B/reportcheck.py" ] || { log "rebuild-v3: $REPO has no bench/rebuild/reportcheck.py: check it out at the fixes' commit"; exit 1; }
[ "$(id -u)" = 0 ] && { log "rebuild-v3: refusing to run as root"; exit 1; }
cd "$REPO"
if [ "${MAID_NO_CONFINE:-0}" != 1 ] && ! command -v bwrap > /dev/null; then
  log "rebuild-v3: bubblewrap (bwrap) is not installed, so maid would refuse every run"; exit 1
fi
(cd "$B/build" && sha256sum -c --quiet SHA256SUMS) || { log "rebuild-v3: binaries missing or not job 97's (unpack rebuild-v1-binaries.tar.gz)"; exit 1; }
# the real tools first: the fixes are for them
PROGS_LIST=${PROGS:-"jo xxhsum cmark xq astyle dates huffman lru csvstat stackvm utf8 bigfact glob ledger maze roman bracket"}
big() { case $1 in cmark|xq|astyle|bracket|roman) echo 21600;; *) echo 7200;; esac; }  # job 97's limits

if command -v serve > /dev/null; then serve "$M9" || exit 1; fi
curl -sf "$ENDPOINT/models" > /dev/null 2>&1 || { sleep 60; curl -sf "$ENDPOINT/models" > /dev/null 2>&1; } \
  || { log "rebuild-v3: model server at $ENDPOINT did not answer"; exit 1; }
mkdir -p "$O/maid"
REV=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)
log "rebuild-v3: maid at $REV"
for p in $PROGS_LIST; do
  r=$O/maid/$p
  if [ -s "$r/claims.jsonl" ]; then
    why=$($PY "$B/h2h.py" check "$r") && continue
    log "rebuild-v3: maid run for $p unusable ($why): moved to $r.bad-$(date +%s), run again"
    mv "$r" "$r.bad-$(date +%s)"
  fi
  echo "$REV" > "$r.commit"
  $PY -m maid eval "$B/build/$p.strip" "$B/build/$p.full" --out "$r" --resume --model openai --endpoint "$ENDPOINT" \
      --timeout "$(big $p)" > "$r.log" 2>&1
  [ $? = 3 ] && { log "rebuild-v3: $p model never answered (rerun)"; continue; }
  $PY -m maid accuracy sheet --db "$r/maid.db" --out "$r/claims.jsonl" --size 400 >> "$r.log" 2>&1
  why=$($PY "$B/h2h.py" check "$r") || log "rebuild-v3: maid run for $p still unusable: $why"
  log "rebuild-v3: $p done"
done

{ $PY "$B/reportcheck.py" "$V2/maid" "$O/maid" --programs $PROGS_LIST
  echo; $PY "$B/options.py" score "$V2/maid" "$O/maid"; } > "$O/checks.md" 2>&1
for p in $PROGS_LIST; do $PY "$B/rebuild.py" coverage --run "$O/maid/$p" --prog "$p" --compact; done > "$O/coverage.jsonl" 2>/dev/null
[ -s "$V2/coverage.jsonl" ] && cp "$V2/coverage.jsonl" "$O/coverage-v2.jsonl"
log "rebuild-v3: done ($O/checks.md, coverage.jsonl beside coverage-v2.jsonl)"
stage rebuild-v3 "$O/checks.md" "$O/coverage.jsonl" "$O/coverage-v2.jsonl"
# upload for grading: maid/<p>/{claims.jsonl,report.json,report.md}
