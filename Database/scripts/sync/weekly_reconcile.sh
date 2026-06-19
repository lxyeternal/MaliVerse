#!/usr/bin/env bash
# weekly_reconcile.sh
# Full mirror of the local intelliradar DB to the remote, once per week.
# Streams mongodump -> mongorestore --drop, so the remote intelliradar becomes an
# EXACT copy of local: inserts, in-place updates AND deletes are all reconciled.
# Only the intelliradar collections are touched; other remote DBs (e.g. exploitdb)
# are left untouched.
#
# Usage:
#   ./weekly_reconcile.sh            # loop forever, run weekly at $RUN_DOW $RUN_AT
#   ./weekly_reconcile.sh --once     # run a single full reconcile now and exit
#
# Config: shares sync.conf (REMOTE_URI) with daily_sync.sh.
# Override via env: RUN_DOW=Sun  RUN_AT=04:00  CONTAINER=MaliVerse-Database  LOG_DIR=...

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="$SCRIPT_DIR/sync.conf"

CONTAINER="${CONTAINER:-MaliVerse-Database}"
LOCAL_URI="${LOCAL_URI:-mongodb://localhost:27017/intelliradar}"
DBNAME="${DBNAME:-intelliradar}"
LOG_DIR="${LOG_DIR:-/home/dev/MaliVerse/Logs/DBSync}"
RUN_DOW="${RUN_DOW:-Sun}"     # day of week to run
RUN_AT="${RUN_AT:-04:00}"     # time of day to run

[ -f "$CONF" ] || { echo "ERROR: missing $CONF — copy sync.conf.example and set REMOTE_URI"; exit 1; }
# shellcheck disable=SC1090
source "$CONF"
[ -n "${REMOTE_URI:-}" ] || { echo "ERROR: REMOTE_URI not set in $CONF"; exit 1; }
mkdir -p "$LOG_DIR"

run_once() {
  local stamp log rc
  stamp="$(date +%Y-%m-%d_%H-%M-%S)"
  log="$LOG_DIR/reconcile_${stamp}.log"
  echo "[$(date '+%F %T')] full reconcile start (log: $log)" | tee -a "$log"
  # Stream dump->restore inside the container; --drop makes remote == local for each
  # collection in the dump. --gzip keeps the wire transfer small.
  docker exec -e REMOTE_URI="$REMOTE_URI" "$CONTAINER" bash -c '
    set -o pipefail
    mongodump --uri="'"$LOCAL_URI"'" --gzip --archive 2>/dev/null \
      | mongorestore --uri="$REMOTE_URI" --gzip --archive --drop \
          --nsInclude="'"$DBNAME"'.*" --numInsertionWorkersPerCollection=4
  ' 2>&1 | tee -a "$log"
  rc=${PIPESTATUS[0]}
  echo "[$(date '+%F %T')] full reconcile end (exit=$rc)" | tee -a "$log"
  return "$rc"
}

case "${1:-}" in
  --once) run_once; exit $? ;;
esac

echo "weekly reconcile loop started; runs every $RUN_DOW at $RUN_AT. Ctrl-C to stop."
while true; do
  now=$(date +%s)
  # next occurrence of RUN_DOW at RUN_AT (today if it's that day and time hasn't passed)
  target=$(date -d "$RUN_DOW $RUN_AT" +%s)
  [ "$target" -le "$now" ] && target=$(date -d "next $RUN_DOW $RUN_AT" +%s)
  wait_s=$((target - now))
  echo "[$(date '+%F %T')] next reconcile at $(date -d "@$target" '+%F %T') (sleep ${wait_s}s)"
  sleep "$wait_s"
  run_once || echo "[$(date '+%F %T')] WARNING: reconcile exited non-zero; will retry next week"
done
