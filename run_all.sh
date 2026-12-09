#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
python3 scripts/regenerate_results.py "$@"
bash run_proverif.sh
