#!/usr/bin/env bash
set -euo pipefail
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
paths=(data/diagnostic-observations.csv data/successful-fixes.csv data/offline-fixes.csv data/diagnostic-review.csv)

# Each attempt starts from current main and replays source reports. Never force-push
# or rebase stale aggregate counts. A competing writer can only reject our push.
for attempt in 1 2 3 4 5; do
  git fetch origin main
  git reset --hard FETCH_HEAD
  python3 scripts/reconcile_diagnostic_reports.py
  git add -- "${paths[@]}"
  if git diff --cached --quiet -- "${paths[@]}"; then
    echo "No changed unverified diagnostic records."
    exit 0
  fi
  git commit -m "chore: reconcile unverified DLL diagnostic and compatibility reports"
  if git push origin HEAD:main; then
    exit 0
  fi
  echo "Push failed (attempt $attempt); rebuilding from current main."
  sleep "$((attempt * 2))"
done
echo "Reconciliation could not publish; rerun or scheduled reconciliation will retry." >&2
exit 1
