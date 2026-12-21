#!/usr/bin/env bash
# Run the skill evaluation suite (evals/) with and without the plugin, per model.
#
#   scripts/run_evals.sh                 # haiku, sonnet and opus, 3 runs per case
#   scripts/run_evals.sh haiku 1         # one model, one run per case (quick check)
#
# Each run is a real Claude session on your own account, so it costs money: roughly
# $0.40 per model per run of the suite on haiku, more on larger models. A cost ceiling
# per model is set below. Needs Claude Code, and on Linux the sandbox tools
# (bubblewrap and socat), because the cases give Claude a shell.
set -euo pipefail
cd "$(dirname "$0")/.."

MODELS="${1:-haiku sonnet opus}"
RUNS="${2:-3}"
OUT="evals/results/summary-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"

python3 evals/build_cases.py >/dev/null

# `claude plugin eval` reads cases from below the plugin folder, but the suite stays out
# of plugin/ so it isn't part of what the plugin directory receives. Link it in for the run.
ln -sfn ../evals plugin/evals
trap 'rm -f plugin/evals' EXIT

for model in $MODELS; do
  case "$model" in
    haiku) cap=3 ;; sonnet) cap=15 ;; *) cap=40 ;;
  esac
  echo "== $model ($RUNS run(s) per case, cost ceiling \$$cap)"
  claude plugin eval plugin --scaffold --trust-plugin \
    --allow-tools "Bash" "Write" \
    --model "$model" --runs "$RUNS" -j 4 --max-cost-usd "$cap" \
    --no-publish --json "$OUT/$model.json" \
    --output-dir "$OUT/$model" --report "$OUT/$model.html" || true
done

python3 scripts/eval_summary.py "$OUT"/*.json | tee "$OUT/summary.md"
