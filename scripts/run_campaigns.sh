#!/usr/bin/env bash
# Run every measurement campaign of the project in the VM and parse the qlogs.
# Called by `make campaigns` / `make reproduce` from the Mac. About 3 hours:
#   S1 ~5 min, S2 ~3 min, S2-sweep ~6 min, S3 ~17 min, S3b (+400 runs/point) ~70 min.
#
#   sudo scripts/run_campaigns.sh            # all campaigns
#   sudo scripts/run_campaigns.sh S2 S3      # a subset
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0 $*" >&2; exit 1; }
CAMPAIGNS=("$@")
[[ ${#CAMPAIGNS[@]} -gt 0 ]] || CAMPAIGNS=(S1 S2 S2-sweep S3 S3b)

for c in "${CAMPAIGNS[@]}"; do
  out=results/raw/$c
  rm -rf "$out"
  case $c in
    S3b) args=(S3 --reps 400 --seed 2) ;;   # pooled with S3 -> 500 runs per point
    *)   args=("$c") ;;
  esac
  echo "== $c ($(date +%H:%M))"
  python3 runner/sweep.py "${args[@]}" --out "$out" > "results/${c}_run.log" 2>&1
  tail -n 1 "results/${c}_run.log"
  sudo -u "${SUDO_USER:-root}" .venv/bin/python analysis/parse_qlog.py "$out" | head -n 1
done
