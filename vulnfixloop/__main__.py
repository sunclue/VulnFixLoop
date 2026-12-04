import argparse
from pathlib import Path

from .artifacts import save_run
from .diagnosis import analyze
from .graph import build_graph
from .harness import MockHarness
from .patching import propose_patch
from .verification import verify_candidate


FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "config-theme.json"


def run_demo(scenario: str, max_attempts: int):
    harness = MockHarness.from_file(FIXTURE, scenario)
    graph = build_graph(
        harness.load_case, analyze, propose_patch, harness.check_candidate, verify_candidate
    )
    return graph.invoke(
        {"max_attempts": max_attempts},
        config={"recursion_limit": max_attempts * 3 + 4},
    )


def main():
    parser = argparse.ArgumentParser(description="运行 VulnFixLoop 的模拟联调骨架")
    parser.add_argument(
        "--scenario",
        choices=("success", "regression", "root-conflict", "infra-error", "missing-evidence"),
        default="success",
    )
    parser.add_argument("--max-attempts", type=int, default=3, help="案例的候选补丁上限")
    parser.add_argument("--output", type=Path, default=Path("runs"), help="运行工件目录")
    args = parser.parse_args()
    if args.max_attempts < 1:
        parser.error("--max-attempts 必须大于零")
    state = run_demo(args.scenario, args.max_attempts)
    run_dir = save_run(state, args.output, args.scenario)
    print(f"mock {state['status']} {run_dir}")


if __name__ == "__main__":
    main()
