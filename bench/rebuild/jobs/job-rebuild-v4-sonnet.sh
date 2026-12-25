#!/bin/bash
# timeout: 21600
# mem: 2
# PAID, NOT QUEUED: needs an OK and a cap. After job-rebuild-v4.sh (PLAN-v4.md): the same strong rewriter and settings as
# job-rebuild-v3-sonnet.sh, from the reports with the computed description and from those with explanations too. About $5 for
# 34 rewrites; CAP stops it. Sends the reports of test programs and open-source tools only to api.anthropic.com. Needs the
# key in $ANTHROPIC_API_KEY or `maid login anthropic`. REBUILD_CASES: the folder with the 17 case files job v3 was scored on.
set -u
REPO=${REBUILD_REPO:?set REBUILD_REPO}
EV=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}
O=$EV/rebuild-v4
OLD=${V3:-$EV/rebuild-v3}/rebuilt-sonnet/v3
PY=${PY:-python3}
CAP=${CAP:-6}
MODEL=${MODEL:?set MODEL to the name job-rebuild-v3-sonnet.sh used}
CASES=${REBUILD_CASES:-$REPO/bench/rebuild/build/cases}
R=$O/rebuilt-sonnet
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
B=$REPO/bench/rebuild
[ "$(id -u)" = 0 ] && [ "${ALLOW_ROOT:-0}" != 1 ] && { log "rebuild-v4-sonnet: refusing to run as root"; exit 1; }
n=$(ls "$CASES"/*.jsonl 2>/dev/null | wc -l)
[ "$n" -ge "${NCASES:-17}" ] || { log "rebuild-v4-sonnet: only $n case files in $CASES"; exit 1; }
export PYTHONPATH=$REPO/src
mkdir -p "$R"
stopped=0
for p in ${PROGS:-roman utf8 dates huffman glob stackvm bigfact lru maze csvstat bracket ledger jo xxhsum cmark xq astyle}; do
  for arm in computed explained; do
    [ -s "$O/$arm/$p/report.json" ] || { log "rebuild-v4-sonnet: no $arm report of $p"; continue; }
    mkdir -p "$R/$arm"
    $PY "$B/rebuild.py" rebuild --arm report --programs "$p" --runs "$O/$arm" --endpoint "${ENDPOINT:-https://api.anthropic.com/v1}" \
        --api "${API:-anthropic}" --allow-remote --model-name "$MODEL" --out "$R/$arm" --prompt-chars 26000 --max-tokens 32000 --ctx 200000 \
        --fix-rounds 1 --timeout 1200 --max-dollars "$CAP" --spend-file "$R/spend.json" >> "$R/$arm.log" 2>&1
    rc=$?
    [ $rc = 4 ] && { log "rebuild-v4-sonnet: the \$$CAP cap stopped the run at $p"; stopped=1; break 2; }
    [ $rc = 0 ] || log "rebuild-v4-sonnet: $arm on $p exited $rc"
  done
done
for d in "$R/computed/report" "$R/explained/report"; do
  [ -d "$d" ] && $PY "$B/rebuild.py" compare --rebuilt "$d" --cases "$CASES" > "$d.compare.log" 2>&1
done
$PY "$B/rebuild.py" score $(for d in "$OLD/none" "$OLD/report" "$R/computed/report" "$R/explained/report"; do [ -s "$d/scores.json" ] && echo "$d"; done) \
    > "$R/score.txt" 2>&1
log "rebuild-v4-sonnet: done (stopped by cap: $stopped), $R/score.txt, spend $R/spend.json"
stage rebuild-v4-sonnet "$R/score.txt" "$R/spend.json"
