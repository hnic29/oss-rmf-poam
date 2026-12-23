#!/bin/sh
# Scheduled run for cron: scan, update POAMs, refresh exports. See docs/sop/SOP-03.
# usage: scheduled-scan.sh <folder-to-scan> <scope-name>
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <folder-to-scan> <scope-name>" >&2; exit 2; }
cd "$(dirname "$0")/.."
PY=.venv/bin/python
[ -x "$PY" ] || PY=.venv/Scripts/python.exe   # Git Bash on Windows
mkdir -p logs exports
{
  echo "--- $(date -u +%FT%TZ) scan $1 ($2)"
  "$PY" -m poam scan "$1" --scope "$2"          # set -e: a failed scan stops here, exports untouched
  "$PY" -m poam export --csv exports/poam.csv --oscal exports/poam.oscal.json
} >> logs/scan.log 2>&1
