#!/usr/bin/env bash
set -uo pipefail
cd /mnt/d/SE/VulnFixLoop
python=/var/lib/vulnfixloop/venv/bin/python
logs=/mnt/e/VulnFixLoop/data/private/acceptance-logs
dataset=/mnt/e/VulnFixLoop/data/private/dataset/11422e774857272b8f5460c699dca7a64046308b
mkdir -p "$logs"
deadline=$((SECONDS + 1800))
until command -v docker >/dev/null && docker info >/dev/null 2>&1 && "$python" -c 'import langgraph' 2>/dev/null; do
  if (( SECONDS > deadline )); then
    echo 'Docker/Python readiness deadline exceeded' >&2
    exit 1
  fi
  sleep 5
done
docker version > "$logs/docker-version.log"
docker info --format '{{json .}}' > "$logs/docker-info.json"
docker run --rm --network none hello-world > "$logs/hello-world.log" 2>&1 || exit 1
"$python" -m unittest discover -s tests -v > "$logs/tests-python313.log" 2>&1 || exit 1
failures=0
while read -r case_id instance extra; do
  echo "Starting $case_id ($instance)" 
  if "$python" -u -m vulnfixloop.secbench_pilot --dataset-dir "$dataset" \
      --data-root /mnt/e/VulnFixLoop/data --logs-root "$logs" \
      --case-id "$case_id" --instance "$instance" $extra > "$logs/$case_id-console.log" 2>&1; then
    echo "Passed $case_id"
  else
    echo "Failed $case_id; inspect $logs/$case_id-console.log"
    failures=$((failures+1))
  fi
done <<'EOF'
case-001 njs.cve-2023-27727 --negative-checks
case-002 mruby.ossfuzz-42538578
case-003 faad2.cve-2018-20196
EOF
docker system df > "$logs/docker-disk-usage.log"
docker ps -a --filter name=vfl- > "$logs/remaining-containers.log"
echo "Pilot finished; failed cases: $failures"
test "$failures" = 0
