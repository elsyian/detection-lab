#!/bin/sh
# Provision the lab's decoys (once per volume), then run the tripwire listener.
set -eu

DB="${TRIPWIRE_DB:-/data/tripwire.db}"
BASE="${TRIPWIRE_BASE_URL:-http://tripwire.lab.internal:8088}"
URL_DECOY=/decoys/shares/finance/Q3-salary-review.url
AWS_DECOY=/decoys/home/.aws/credentials
ALERT_LOG=/data/tripwire-alerts.jsonl

mkdir -p "$(dirname "$URL_DECOY")" "$(dirname "$AWS_DECOY")"

# Idempotent: a restart reuses the existing tokens instead of minting new ones.
if [ ! -s "$URL_DECOY" ]; then
    tripwire --db "$DB" make url --label "lab: finance share shortcut" \
        --base-url "$BASE" -o "$URL_DECOY"
fi
if [ ! -s "$AWS_DECOY" ]; then
    tripwire --db "$DB" make aws-creds --label "lab: AWS keys left in a home directory" \
        --base-url "$BASE" -o "$AWS_DECOY"
fi
tripwire --db "$DB" list

# tripwire creates its alert log owner-only (0600). The analyst job may run as your
# own uid, so create the log first and let the lab group (gid 10001) read it. The
# token database, which holds the planted secrets, stays private.
touch "$ALERT_LOG"
chmod 0640 "$ALERT_LOG"

exec tripwire --db "$DB" listen --host 0.0.0.0 --port 8088 --log "$ALERT_LOG"
