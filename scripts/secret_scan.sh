#!/usr/bin/env bash
# Fail if tracked files include local-only secrets or high-signal credential material.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0

forbidden_re='(^|/)(idea|\.env|seed_credentials[^/]*|\.venv/|node_modules/|__pycache__/|\.pytest_cache/|.*\.db|.*\.sqlite3|.*\.pyc|.*\.pem|.*\.key)$|^data/raw/.+'
if git ls-files | grep -E "$forbidden_re" | grep -v '^data/raw/\.gitkeep$' | grep -v '^\.env\.example$'; then
  echo "SECRET SCAN FAILED: forbidden local-only file is tracked by git." >&2
  status=1
fi

if git ls-files --error-unmatch idea >/dev/null 2>&1; then
  echo "SECRET SCAN FAILED: local 'idea' file must never be committed." >&2
  status=1
fi

patterns=(
  'X-ApiKeys[[:space:]]*[:=][[:space:]]*[^[:space:]]'
  'accessKey=[A-Za-z0-9_-]{16,}'
  'secretKey=[A-Za-z0-9_-]{16,}'
  'AKIA[0-9A-Z]{16}'
  'ghp_[A-Za-z0-9]{30,}'
  'github_pat_[A-Za-z0-9_]{30,}'
  'BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY'
  'xox[baprs]-[A-Za-z0-9-]{12,}'
)

for pattern in "${patterns[@]}"; do
  if hits=$(git grep -nIE -- "$pattern" -- . ':!scripts/secret_scan.sh' 2>/dev/null); then
    echo "SECRET SCAN FAILED: tracked content matches credential pattern: $pattern" >&2
    echo "$hits" | head -10 >&2
    status=1
  fi
done

if [ "$status" -ne 0 ]; then
  exit 1
fi
echo "Secret scan passed: no local-only files tracked and no high-signal credentials in tracked content."
