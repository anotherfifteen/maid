#!/bin/bash
# timeout: 21600
# mem: 2
# PAID, NOT QUEUED: needs an OK and a cap. After job-rebuild-v4.sh (PLAN-v4.md): the same strong rewriter and settings as
# job-rebuild-v3-sonnet.sh, from the reports with the computed description, from those with explanations too, and again from the v3
# reports of the programs in LOST, whose summary job v3 left out whole. About $6 for 40 rewrites; CAP stops it. Sends the reports of test programs and open-source tools only to api.anthropic.com. Needs the
# key in $ANTHROPIC_API_KEY or `maid login anthropic`. BUILD: as for job-rebuild-v4.sh; its cases/ has the case files
# job v3 was scored on (or set REBUILD_CASES to them).
set -u
REPO=${REBUILD_REPO:?set REBUILD_REPO}
EV=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}
O=$EV/rebuild-v4
V3=${V3:-$EV/rebuild-v3}
OLD=$V3/rebuilt-sonnet/v3
PY=${PY:-python3}
CAP=${CAP:-7}
MODEL=${MODEL:?set MODEL to the name job-rebuild-v3-sonnet.sh used}
CASES=${REBUILD_CASES:-${BUILD:-$REPO/bench/rebuild/build}/cases}
PROGS=${PROGS:-roman utf8 dates huffman glob stackvm bigfact lru maze csvstat bracket ledger jo xxhsum cmark xq astyle}
LOST=${LOST:-bigfact dates huffman ledger maze roman}
R=$O/rebuilt-sonnet
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
B=$REPO/bench/rebuild
[ "$(id -u)" = 0 ] && { log "rebuild-v4-sonnet: refusing to run as root"; exit 1; }
gone=$(for p in $PROGS; do [ -s "$CASES/$p.jsonl" ] || echo "$p"; done)  # before anything is paid for
[ -z "$gone" ] || { log "rebuild-v4-sonnet: no cases in $CASES of:" $gone "(set BUILD or REBUILD_CASES)"; exit 1; }
gone=$(for p in $PROGS; do case " $LOST " in
  *" $p "*) [ -s "$V3/maid/$p/report.json" ] || echo "$V3/maid/$p";;
  *) [ -s "$OLD/report/$p/done.json" ] || echo "$OLD/report/$p";;
esac; done)
[ -z "$gone" ] || { log "rebuild-v4-sonnet: job v3 left nothing in:" $gone "(set V3)"; exit 1; }
export PYTHONPATH=$REPO/src
mkdir -p "$R"
stopped=0
for p in $PROGS; do
  for arm in whole computed explained; do
    runs=$O/$arm
    if [ "$arm" = whole ]; then  # the v3 report as job v3 should have shown it: where nothing was lost, that rewrite is the one
      case " $LOST " in
        *" $p "*) runs=$V3/maid;;
        *) [ -d "$R/whole/report/$p" ] || { mkdir -p "$R/whole/report"; cp -r "$OLD/report/$p" "$R/whole/report/"; }; continue;;
      esac
    fi
    [ -s "$runs/$p/report.json" ] || { log "rebuild-v4-sonnet: no $arm report of $p"; continue; }
    mkdir -p "$R/$arm"
    $PY "$B/rebuild.py" rebuild --arm report --programs "$p" --runs "$runs" --endpoint "${ENDPOINT:-https://api.anthropic.com/v1}" \
        --api "${API:-anthropic}" --allow-remote --model-name "$MODEL" --out "$R/$arm" --prompt-chars 26000 --max-tokens 32000 --ctx 200000 \
        --fix-rounds 1 --timeout 1200 --max-dollars "$CAP" --spend-file "$R/spend.json" >> "$R/$arm.log" 2>&1
    rc=$?
    [ $rc = 4 ] && { log "rebuild-v4-sonnet: the \$$CAP cap stopped the run at $p"; stopped=1; break 2; }
    [ $rc = 0 ] || log "rebuild-v4-sonnet: $arm on $p exited $rc"
  done
done
for d in "$R/whole/report" "$R/computed/report" "$R/explained/report"; do
  [ -d "$d" ] && $PY "$B/rebuild.py" compare --rebuilt "$d" --cases "$CASES" > "$d.compare.log" 2>&1
done
$PY "$B/rebuild.py" score $(for d in "$R/explained/report" "$R/computed/report" "$R/whole/report" "$OLD/report" "$OLD/none"; do [ -s "$d/scores.json" ] && echo "$d"; done) \
    > "$R/score.txt" 2>&1
log "rebuild-v4-sonnet: done (stopped by cap: $stopped), $R/score.txt, spend $R/spend.json"
stage rebuild-v4-sonnet "$R/score.txt" "$R/spend.json"
