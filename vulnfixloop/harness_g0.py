"""Explicit real-image G0 gate; never substitutes fake output for Docker."""
import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .contracts import PatchCandidate
from .harness import DockerHarness


def main():
    parser = argparse.ArgumentParser(description="真实 SEC-Bench 单例 G0（不调用模型）")
    parser.add_argument("--public-case", type=Path, required=True)
    parser.add_argument("--private-meta", type=Path, required=True)
    parser.add_argument("--logs-root", type=Path, required=True)
    parser.add_argument("--run-id", default="g0")
    parser.add_argument("--build-timeout-s", type=int, default=1200)
    parser.add_argument("--commit-timeout-s", type=int, default=900)
    parser.add_argument("--gold-image", help="Commit the successful gold build for reuse")
    parser.add_argument("--collect-resources", action="store_true")
    args = parser.parse_args()
    harness = DockerHarness(args.public_case, args.private_meta, args.logs_root,
                            run_id=args.run_id, build_timeout_s=args.build_timeout_s,
                            commit_timeout_s=args.commit_timeout_s,
                            collect_resources=args.collect_resources)
    case = harness.load_case()
    gold = (args.private_meta.parent / "gold.diff").read_text(encoding="utf-8")
    if not gold.strip():
        parser.error("G0 需要非空 gold.diff")
    outcomes = {}
    for attempt, (name, diff) in enumerate((("gold", gold), ("empty", "")), 1):
        candidate = PatchCandidate(case.case_id, case.base_commit, 1, diff)
        outcomes[name] = (harness.build_gold_image(args.gold_image)
                          if name == "gold" and args.gold_image
                          else harness.check_candidate(case, candidate, attempt))
    gold_stages = {r.stage: r for r in outcomes["gold"]}
    empty_stages = {r.stage: r for r in outcomes["empty"]}
    passed = (all(stage in gold_stages and gold_stages[stage].status == "ok"
                  for stage in ("apply", "build", "repro"))
              and all(stage in empty_stages and empty_stages[stage].status == "ok"
                      for stage in ("apply", "build"))
              and "repro" in empty_stages
              and empty_stages["repro"].reason_code == "sanitizer_triggered"
              and not any(r.reason_code == "infra_error" for rows in outcomes.values() for r in rows))
    report = {"g0_passed": passed, "case_id": case.case_id,
              "records": {name: [asdict(r) for r in rows] for name, rows in outcomes.items()}}
    destination = harness.logs_root / harness.run_id / "g0.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"g0_passed": passed, "report": str(destination)}, ensure_ascii=False))
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
