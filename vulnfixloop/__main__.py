import argparse
from pathlib import Path
from uuid import uuid4

from .artifacts import save_run
from .contracts import Budget
from .mock_diagnosis import analyze
from .graph import build_graph
from .harness import MockHarness
from .observability import Tracer, create_tracer
from .patching import propose_patch
from .verification import verify_candidate

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "config-theme.json"
SCENARIOS = (
    "success",
    "regression",
    "repro-retry",
    "root-conflict",
    "infra-error",
    "missing-evidence",
    "not-reproducible",
)


def run_demo(
    scenario: str,
    max_attempts: int = 3,
    max_tool_calls: int = 15,
    max_duration_ms: int = 600_000,
    *,
    tracer: Tracer | None = None,
):
    budget = Budget(
        max_attempts=max_attempts,
        max_tool_calls=max_tool_calls,
        max_duration_ms=max_duration_ms,
    )
    harness = MockHarness.from_file(FIXTURE, scenario)
    active_tracer = tracer or create_tracer(
        run_id=uuid4().hex,
        case_id=harness.fixture["case"]["case_id"],
        metadata={"mode": "mock", "scenario": scenario},
    )
    graph = build_graph(
        harness.load_case,
        analyze,
        propose_patch,
        harness.check_candidate,
        verify_candidate,
        tracer=active_tracer,
    )
    invoke_config: dict = {"recursion_limit": max_attempts * 3 + 4}
    callbacks = active_tracer.langchain_callbacks()
    if callbacks:
        invoke_config["callbacks"] = callbacks
    try:
        return graph.invoke({"budget": budget}, config=invoke_config)
    finally:
        active_tracer.flush()


def main():
    parser = argparse.ArgumentParser(description="运行 VulnFixLoop 的模拟联调骨架")
    parser.add_argument("--scenario", choices=SCENARIOS, default="success")
    parser.add_argument("--max-attempts", type=int, default=3, help="案例的候选补丁上限")
    parser.add_argument("--max-tool-calls", type=int, default=15, help="案例的工具调用上限")
    parser.add_argument(
        "--max-duration-ms", type=int, default=600_000, help="案例的执行时长上限（毫秒）"
    )
    parser.add_argument("--output", type=Path, default=Path("runs"), help="运行工件目录")
    args = parser.parse_args()
    if args.max_attempts < 1 or args.max_tool_calls < 1 or args.max_duration_ms < 1:
        parser.error("预算参数必须全部大于零")
    state = run_demo(
        args.scenario,
        max_attempts=args.max_attempts,
        max_tool_calls=args.max_tool_calls,
        max_duration_ms=args.max_duration_ms,
    )
    run_dir = save_run(state, args.output, args.scenario)
    print(f"mock {state['status']} {run_dir}")


if __name__ == "__main__":
    main()
