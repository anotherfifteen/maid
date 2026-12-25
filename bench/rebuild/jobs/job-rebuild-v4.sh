#!/bin/bash
# timeout: 43200
# mem: 5
# Free and local (PLAN-v4.md): takes the finished maid runs of rebuild-v3, copies each twice, adds the computed description
# (maid spec) to one and the 9B's explanations (maid explain) to the other, and writes their reports. No analysis is
# repeated, no program is run, nothing leaves the machine. Changes nothing in rebuild-v3. Expect 2 to 5 hours.
# REBUILD_REPO: a checkout that has `maid explain` and will not move during the run. BUILD: the folder with job 97's binaries. git does
# not keep it, so a fresh checkout has none: set it to the build folder of the checkout job v3 ran from.
set -u
REPO=${REBUILD_REPO:?set REBUILD_REPO}
EV=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}
V3=${V3:-$EV/rebuild-v3}
O=$EV/rebuild-v4
PY=${PY:-python3}
BUILD=${BUILD:-$REPO/bench/rebuild/build}
ENDPOINT=${ENDPOINT:-http://127.0.0.1:8081/v1}
mkdir -p "$O/computed" "$O/explained"
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
[ "$(id -u)" = 0 ] && [ "${ALLOW_ROOT:-0}" != 1 ] && { log "rebuild-v4: refusing to run as root"; exit 1; }
export PYTHONPATH=$REPO/src MAID_KB=$O/no-kb.sqlite
$PY -m maid explain --help > /dev/null 2>&1 || { log "rebuild-v4: $REPO has no maid explain"; exit 1; }
PROGS=${PROGS:-dates huffman lru csvstat stackvm utf8 bigfact glob ledger maze roman bracket jo xxhsum cmark xq astyle}
gone=$(for p in $PROGS; do [ -s "$BUILD/$p.strip" ] || echo "$p"; done)
[ -z "$gone" ] || { log "rebuild-v4: no binary in $BUILD of:" $gone "(set BUILD to the build folder of the checkout job v3 ran from)"; exit 1; }
if [ "$(type -t serve)" = function ]; then serve "$M9" || exit 1; fi
for p in $PROGS; do
  [ -s "$V3/maid/$p/maid.db" ] || { log "rebuild-v4: no finished v3 run of $p"; continue; }
  for arm in computed explained; do
    r=$O/$arm/$p; [ -s "$r/report.json" ] && [ -e "$r/done.txt" ] && continue
    rm -rf "$r"; mkdir -p "$r"; cp "$V3/maid/$p"/maid.db* "$r/"
    case $arm in
      computed) $PY -m maid spec "$BUILD/$p.strip" --db "$r/maid.db" > "$r/add.log" 2>&1;;
      explained) $PY -m maid explain "$BUILD/$p.strip" --db "$r/maid.db" --seconds 3600 --model openai --endpoint "$ENDPOINT" \
                   --model-seed 1 > "$r/add.log" 2>&1;;
    esac
    rc=$?
    [ $rc = 0 ] && $PY -m maid report --db "$r/maid.db" --out "$r" > "$r/report.log" 2>&1 && echo ok > "$r/done.txt"
    log "rebuild-v4: $arm $p exit $rc"
  done
done
$PY "$REPO/bench/coverscore.py" "$O"/explained/*/ > "$O/coverage.txt" 2>&1
stage rebuild-v4 "$O/coverage.txt"
log "rebuild-v4: done; next job-rebuild-v4-sonnet.sh (paid)"
