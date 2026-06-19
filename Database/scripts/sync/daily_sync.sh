#!/usr/bin/env bash
# daily_sync.sh
# Incrementally sync the local intelliradar DB to the remote MongoDB once per day.
# Designed to run in a long-lived tmux session.
#
# Usage:
#   ./daily_sync.sh            # loop forever, run every day at $RUN_AT
#   ./daily_sync.sh --once     # run a single sync now and exit
#   ./daily_sync.sh --dry      # preview (count only, writes nothing) and exit
#
# Config: copy sync.conf.example -> sync.conf and set REMOTE_URI.
# Override defaults via env: RUN_AT=03:00  CONTAINER=MaliVerse-Database  LOG_DIR=...

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="$SCRIPT_DIR/sync.conf"
JS="$SCRIPT_DIR/sync_to_remote.js"

CONTAINER="${CONTAINER:-MaliVerse-Database}"
LOCAL_URI="${LOCAL_URI:-mongodb://localhost:27017/intelliradar}"
LOG_DIR="${LOG_DIR:-/home/dev/MaliVerse/Logs/DBSync}"
RUN_AT="${RUN_AT:-03:00}"

[ -f "$CONF" ] || { echo "ERROR: missing $CONF — copy sync.conf.example and set REMOTE_URI"; exit 1; }
# shellcheck disable=SC1090
source "$CONF"
[ -n "${REMOTE_URI:-}" ] || { echo "ERROR: REMOTE_URI not set in $CONF"; exit 1; }
mkdir -p "$LOG_DIR"

run_once() {
  local dry="${1:-}" stamp log rc
  stamp="$(date +%Y-%m-%d_%H-%M-%S)"
  log="$LOG_DIR/sync_${stamp}.log"
  echo "[$(date '+%F %T')] run start (log: $log)"
  docker exec -i -e REMOTE_URI="$REMOTE_URI" -e DRY="$dry" "$CONTAINER" \
    mongosh "$LOCAL_URI" --quiet --file /dev/stdin < "$JS" 2>&1 | tee -a "$log"
  rc=${PIPESTATUS[0]}
  echo "[$(date '+%F %T')] run end (exit=$rc)" | tee -a "$log"
  return "$rc"
}

case "${1:-}" in
  --dry)  run_once 1; exit $? ;;
  --once) run_once "";  exit $? ;;
esac

echo "daily sync loop started; runs every day at $RUN_AT. Ctrl-C to stop."
while true; do
  now=$(date +%s)
  target=$(date -d "today $RUN_AT" +%s)
  [ "$target" -le "$now" ] && target=$(date -d "tomorrow $RUN_AT" +%s)
  wait_s=$((target - now))
  echo "[$(date '+%F %T')] next run at $(date -d "@$target" '+%F %T') (sleep ${wait_s}s)"
  sleep "$wait_s"
  run_once "" || echo "[$(date '+%F %T')] WARNING: sync exited non-zero; will retry tomorrow"
done
