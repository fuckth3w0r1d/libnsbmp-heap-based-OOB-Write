#!/bin/sh
set -e
cd "$(dirname "$0")"

N=${N:-1024}
CMD=${CMD:-id > /tmp/win.txt}

trap 'docker compose down -v >/dev/null 2>&1 || true' EXIT
docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build

docker compose exec -T -e CMD="$CMD" target sh /opt/poc/remote.sh "$N"

echo "--- /tmp/win.txt (written by netsurf-fb inside the target) ---"
docker compose exec -T target cat /tmp/win.txt
