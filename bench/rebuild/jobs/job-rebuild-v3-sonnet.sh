#!/bin/bash
# timeout: 21600
# mem: 2
# PAID, NOT QUEUED: needs Heather's OK and a cap. After job-rebuild-v3-reports.sh: does the fixed report
# help a strong rewriter? Claude Sonnet 5.5 rewrites each program from maid's report, twice with the
# same settings: from the new (v3) reports and from job 97's (v2) reports, so the pair differs only in
# the report. Arm none is the floor. The output limit is 32,000 tokens (job 99 used 16,000 and 16 of 25
# real-tool rewrites ran out of room). Estimate from job 99 ($8.99 for 6 arms, 17 programs, 16K out):
# about $4-7 for these 3 arms; CAP stops it. Sends the reports of test programs and open-source tools
# only to api.anthropic.com. Needs the key in $ANTHROPIC_API_KEY or `maid login anthropic`.
set -u
REPO=${REBUILD_REPO:-${W:-$HOME}/rebuild}
EV=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}
O=$EV/rebuild-v3
V2=$EV/rebuild-v2
PY=${PY:-python3}
CAP=${CAP:-8}
MODEL=${MODEL:-claude-sonnet-5-5}
R=$O/rebuilt-sonnet
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
B=$REPO/bench/rebuild
[ "$(id -u)" = 0 ] && { log "rebuild-v3-sonnet: refusing to run as root"; exit 1; }
[ -d "$O/maid" ] && [ -d "$V2/maid" ] || { log "rebuild-v3-sonnet: needs $O/maid (job v3) and $V2/maid"; exit 1; }
# job 99 read an empty build/cases in its own checkout: refuse instead of scoring nothing
n=$(ls "$B/build/cases"/*.jsonl 2>/dev/null | wc -l)
[ "$n" -ge 17 ] || { log "rebuild-v3-sonnet: only $n case files in $B/build/cases (run rebuild.py cases there first)"; exit 1; }
cd "$REPO"
mkdir -p "$R"
PROGS_LIST=${PROGS:-"roman utf8 dates huffman glob stackvm bigfact lru maze csvstat bracket ledger jo xxhsum cmark xq astyle"}
one() {  # arm, runs folder, out folder
  $PY "$B/rebuild.py" rebuild --arm "$1" --programs "$p" --runs "$2" --endpoint "${ENDPOINT:-https://api.anthropic.com/v1}" \
      --api anthropic --allow-remote --model-name "$MODEL" --out "$3" --prompt-chars 26000 --max-tokens 32000 --ctx 200000 \
      --fix-rounds 1 --timeout 1200 --max-dollars "$CAP" --spend-file "$R/spend.json" >> "$3-$1.log" 2>&1
}
stopped=0
for p in $PROGS_LIST; do
  for spec in "none $O/maid $R/v3" "report $O/maid $R/v3" "report $V2/maid $R/v2"; do
    set -- $spec
    one "$1" "$2" "$3"; rc=$?
    [ $rc = 4 ] && { log "rebuild-v3-sonnet: the \$$CAP cap stopped the run at $p"; stopped=1; break 2; }
    [ $rc = 0 ] || log "rebuild-v3-sonnet: $1 ($3) on $p exited $rc"
  done
done
for d in "$R/v3/none" "$R/v3/report" "$R/v2/report"; do
  [ -d "$d" ] && $PY "$B/rebuild.py" compare --rebuilt "$d" > "$d.compare.log" 2>&1
done
$PY "$B/rebuild.py" score $(for d in "$R/v3/none" "$R/v3/report" "$R/v2/report"; do [ -s "$d/scores.json" ] && echo "$d"; done) \
    > "$R/score.txt" 2>&1
log "rebuild-v3-sonnet: done (stopped by cap: $stopped), $R/score.txt, spend $R/spend.json"
stage rebuild-v3-sonnet "$R/score.txt" "$R/spend.json"
