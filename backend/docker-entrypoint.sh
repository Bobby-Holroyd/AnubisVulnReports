#!/bin/sh
set -eu
cd /app/backend
export PYTHONPATH="${PYTHONPATH:-/app/backend}"

echo "Anubis: applying database migrations (alembic upgrade head)"
python -m alembic -c /app/backend/alembic.ini upgrade head

if [ "${ANUBIS_AUTO_SEED:-false}" = "true" ]; then
  echo "Anubis: seeding PoC demo data (idempotent)"
  python -m app.cli seed-demo
fi

exec python -m uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000
