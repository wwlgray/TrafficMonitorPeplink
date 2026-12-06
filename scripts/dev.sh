#!/bin/sh
# Run the collector straight from the source tree (no Docker), for development.
#   scripts/dev.sh          demo data
#   scripts/dev.sh real     settings from .env
cd "$(dirname "$0")/.." || exit 1
export DATA_DIR="${DATA_DIR:-$PWD/.devdata}" HTTP_PORT="${HTTP_PORT:-8088}" SYSLOG_PORT="${SYSLOG_PORT:-5514}"
if [ "$1" = "real" ]; then
  set -a; . ./.env; set +a
  export DEMO=0 DATA_DIR="$PWD/.devdata-real"
else
  export DEMO=1 UNIFI_URL= PEPLINK_URL= ADMIN_PIN="${ADMIN_PIN:-1234}"
fi
exec .venv/bin/python app/collector.py
