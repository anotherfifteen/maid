#!/bin/bash
# timeout: 43200
# mem: 2
# Rebuild-and-compare with a hosted rewriter (Claude Sonnet 5.5), PAID: Heather approved a $15 cap
# (2026-12-18). The 9B could not rewrite even from the source (source arm 0.44), so this asks whether
# the material (maid's report, Ghidra's C, arm B's descriptions) is enough for a strong rewriter.
# A separately labelled analysis (PROTOCOL.md, decision rule 4): same material and cases as job 97.
# No GPU and no local model. Sends each program's material (held-out test programs and open-source
# tools only) to api.anthropic.com. Needs the key in $ANTHROPIC_API_KEY or `maid login anthropic`.
# Order: one program at a time, every arm for it, own programs before the real tools, so if the cap stops the
# run the programs done so far have every arm and can be compared. Resumable; the spend file is the
# run's ledger and the cap covers every call in it, across restarts.
set -u
REPO=${REBUILD_REPO:-${W:-$HOME}/rebuild}
O=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}/${REBUILD_OUT:-rebuild-v2}
PY=${PY:-python3}
CAP=${CAP:-15}
MODEL=${MODEL:-claude-sonnet-5-5}
R=$O/rebuilt-sonnet
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
B=$REPO/bench/rebuild
[ -f "$B/rebuild.py" ] || { log "rebuild-sonnet: no bench/rebuild in $REPO"; exit 1; }
[ "$(id -u)" = 0 ] && { log "rebuild-sonnet: refusing to run as root"; exit 1; }
[ -d "$O/maid" ] || { log "rebuild-sonnet: no maid runs in $O (job 97 first)"; exit 1; }
cd "$REPO"
mkdir -p "$R"
PROGS_LIST=${PROGS:-"roman utf8 dates huffman glob stackvm bigfact lru maze csvstat bracket ledger jo xxhsum cmark xq astyle"}
ARMS="none source report code report+code baseline"
stopped=0
for p in $PROGS_LIST; do
  for arm in $ARMS; do
    $PY "$B/rebuild.py" rebuild --arm "$arm" --programs "$p" --runs "$O/maid" --code "$O/ghidra/{p}.json" \
        --baseline "$O/B/{p}/report.md" --endpoint "${ENDPOINT:-https://api.anthropic.com/v1}" --api anthropic --allow-remote \
        --model-name "$MODEL" --out "$R" --prompt-chars 26000 --max-tokens 16000 --ctx 200000 --fix-rounds 1 \
        --timeout 900 --max-dollars "$CAP" --spend-file "$R/spend.json" >> "$R/rebuild-$arm.log" 2>&1
    rc=$?
    [ $rc = 4 ] && { log "rebuild-sonnet: the \$$CAP cap stopped the run at $p ($arm)"; stopped=1; break 2; }
    [ $rc = 0 ] || log "rebuild-sonnet: $arm on $p exited $rc (see rebuild-$arm.log)"
  done
  log "rebuild-sonnet: $p done, spent $($PY -c "import json;print(json.load(open('$R/spend.json'))['dollars'])" 2>/dev/null)"
done
for arm in $ARMS; do
  [ -d "$R/$arm" ] && $PY "$B/rebuild.py" compare --rebuilt "$R/$arm" > "$R/compare-$arm.log" 2>&1
done
$PY "$B/rebuild.py" score $(for a in $ARMS; do [ -s "$R/$a/scores.json" ] && echo "$R/$a"; done) > "$R/score.txt" 2>&1
log "rebuild-sonnet: done (stopped by cap: $stopped), $R/score.txt, spend $R/spend.json"
stage rebuild-sonnet "$R/score.txt" "$R/spend.json" "$R"/compare-*.log
