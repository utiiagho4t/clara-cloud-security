#!/usr/bin/env bash
# Starts CLARA on macOS or Linux without Docker.
#
#   ./scripts/run.sh
#
# The API runs in the foreground; the frontend runs behind it and is stopped
# when you Ctrl+C.

set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "$1 is not installed. $2"; exit 1; }
}
need python3 'Install Python 3.11 or newer.'
need npm     'Install Node 20 or newer.'

# A .env written for Docker points CLARA_DATABASE_URL at the "db" container,
# which does not resolve outside compose. Running locally, SQLite is correct.
if [ -f "$root/.env" ] && grep -qE '^\s*CLARA_DATABASE_URL=.*@db:' "$root/.env"; then
  echo "Your .env points at the Docker database host; using local SQLite for this run."
  export CLARA_DATABASE_URL="sqlite:///./clara.db"
fi

venv="$root/backend/.venv"
[ -d "$venv" ] || python3 -m venv "$venv"
"$venv/bin/pip" install --quiet --disable-pip-version-check -r "$root/backend/requirements-dev.txt"

[ -d "$root/frontend/node_modules" ] || (cd "$root/frontend" && npm install --silent)

(cd "$root/frontend" && npm run dev) &
frontend_pid=$!
trap 'kill $frontend_pid 2>/dev/null || true' EXIT

echo
echo "  CLARA is starting."
echo "  App:  http://localhost:5173"
echo "  API:  http://localhost:8000/docs"
echo "  Sign in as analyst@clara.demo / clara1234"
echo

cd "$root/backend"
exec "$venv/bin/python" -m uvicorn app.main:app --reload --port 8000
