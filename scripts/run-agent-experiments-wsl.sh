#!/usr/bin/env bash
# Run the real-case Agent experiments on WSL after the E: data disk is attached.
#
#   bash scripts/run-agent-experiments-wsl.sh          # B3 + oracle, all dev cases
#   bash scripts/run-agent-experiments-wsl.sh b3       # only full-agent B3 runs
#   bash scripts/run-agent-experiments-wsl.sh oracle   # only oracle-diagnosis runs
#
# Logs go to E:\VulnFixLoop\data\private\acceptance-logs, runs to E:\VulnFixLoop\runs.
set -uo pipefail
cd /mnt/d/SE/VulnFixLoop
PY=/var/lib/vulnfixloop/venv/bin/python
DATA=${VFL_DATA_ROOT:-/mnt/e/VulnFixLoop/data}
LOGS=${VFL_LOGS_ROOT:-$DATA/private/acceptance-logs}
ACCEPT=${VFL_ACCEPTANCE_LOGS:-$DATA/private/acceptance-logs}
RUNS=${VFL_RUNS_ROOT:-/mnt/e/VulnFixLoop/runs}
ORACLE=${VFL_ORACLE_ROOT:-$DATA/private/oracle-root-causes}
MODE=${1:-all}
CASES=(case-001 case-002 case-003)
STAMP=$(date +%Y%m%d-%H%M%S)

fail() { echo "ERROR: $*" >&2; exit 1; }

echo "== environment checks =="
test -d "$DATA/public" || fail "E: data disk not mounted or data/public missing (/mnt/e/VulnFixLoop/data)"
command -v docker >/dev/null || fail "docker CLI not found"
docker info >/dev/null 2>&1 || fail "docker daemon not running (see scripts/install-docker-wsl.sh)"
for image in njs.cve-2023-27727 mruby.ossfuzz-42538578 faad2.cve-2018-20196; do
  docker image inspect "hwiwonlee/secb.eval.x86_64.${image}:patch" >/dev/null 2>&1 \
    || fail "missing image hwiwonlee/secb.eval.x86_64.${image}:patch (see scripts/recover-image-layers.py)"
done
mkdir -p "$RUNS" "$LOGS"
echo "== offline tests =="
"$PY" -m unittest discover -s tests > "$LOGS/tests-before-experiments-$STAMP.log" 2>&1 \
  || { tail -5 "$LOGS/tests-before-experiments-$STAMP.log"; fail "offline tests failed"; }
tail -3 "$LOGS/tests-before-experiments-$STAMP.log"

run_b3() {
  for case in "${CASES[@]}"; do
    test -f "$DATA/public/$case/case.json" || { echo "skip $case (public case missing)"; continue; }
    local run_id="b3-$case-$STAMP"
    echo "== B3 $case start $(date -Is) run=$run_id =="
    "$PY" -u -m vulnfixloop.real_run \
      --public-case "$DATA/public/$case/case.json" \
      --private-meta "$DATA/private/$case/meta.json" \
      --logs-root "$LOGS" --runs-root "$RUNS" \
      --max-attempts 3 --max-tool-calls 60 --max-duration-ms 3600000 \
      --diagnosis-tool-cap 30 --run-id "$run_id" \
      > "$LOGS/$run_id-console.log" 2>&1
    echo "B3 $case exit=$?"
    tail -2 "$LOGS/$run_id-console.log" || true
  done
}

run_oracle() {
  for case in "${CASES[@]}"; do
    test -f "$ORACLE/$case.json" || { echo "skip $case (oracle root cause missing)"; continue; }
    local run_id="oracle-$case-$STAMP"
    echo "== oracle $case start $(date -Is) run=$run_id =="
    "$PY" -u -m vulnfixloop.real_run \
      --public-case "$DATA/public/$case/case.json" \
      --private-meta "$DATA/private/$case/meta.json" \
      --logs-root "$LOGS" --runs-root "$RUNS" \
      --root-cause-json "$ORACLE/$case.json" \
      --max-attempts 3 --max-tool-calls 30 --max-duration-ms 1800000 \
      --run-id "$run_id" > "$LOGS/$run_id-console.log" 2>&1
    echo "oracle $case exit=$?"
    tail -2 "$LOGS/$run_id-console.log" || true
  done
}

case "$MODE" in
  b3) run_b3 ;;
  oracle) run_oracle ;;
  all) run_b3; run_oracle ;;
  *) fail "unknown mode: $MODE (use b3|oracle|all)" ;;
esac

echo "== aggregate experiment results =="
"$PY" -m vulnfixloop.experiment_report --runs-root "$RUNS" \
  || echo "experiment_report failed (inspect runs manually)"
echo "== refresh acceptance summary (if acceptance logs exist) =="
if test -d "$ACCEPT" && test -f "$DATA/private/candidate-selection.json"; then
  "$PY" -m vulnfixloop.harness_report --logs-root "$ACCEPT" \
    --selection "$DATA/private/candidate-selection.json" \
    --output /mnt/d/SE/VulnFixLoop/docs/acceptance-report.md \
    || echo "harness_report failed"
else
  echo "skip acceptance summary (no acceptance logs at $ACCEPT)"
fi
echo "DONE $(date -Is)"
