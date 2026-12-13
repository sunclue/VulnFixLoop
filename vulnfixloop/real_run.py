"""真实 SEC-Bench 案例的端到端运行：Docker Harness + LLM 根因/补丁 + 规则裁判。

与 `python -m vulnfixloop`（模拟场景、无 Docker、无模型）相对，本入口直接注入
`DockerHarness`、真实 Diagnosis Agent 与 `LLMPatcher`，用于统计 Agent 自动修复
成功率。运行工件写入 `runs_root/<run_id>/`，追加一行机器可读结果到
`runs_root/experiment-log.jsonl`。
"""
import argparse
from dataclasses import asdict, replace
import json
from pathlib import Path
from uuid import uuid4

from .artifacts import save_run
from .contracts import Budget, EvidenceRef, RootCauseReport
from .diagnosis import analyze
from .graph import build_graph
from .harness import DockerHarness
from .llm import LLMConfig, OpenAICompatibleClient
from .observability import create_tracer
from .patching import LLMPatcher
from .verification import verify_candidate


def load_root_cause(path: Path) -> RootCauseReport:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return RootCauseReport(
        case_id=raw["case_id"],
        base_commit=raw["base_commit"],
        version=int(raw.get("version", 1)),
        status=raw["status"],
        claim=raw["claim"],
        evidence_refs=tuple(EvidenceRef(**item) for item in raw.get("evidence_refs", [])),
        repair_targets=tuple(raw.get("repair_targets", [])),
        preserve=tuple(raw.get("preserve", [])),
        alternatives=tuple(raw.get("alternatives", [])),
        open_questions=tuple(raw.get("open_questions", [])),
    )


def run_real_case(
    public_case: Path,
    private_meta: Path,
    logs_root: Path,
    runs_root: Path,
    *,
    run_id: str | None = None,
    max_attempts: int = 3,
    max_tool_calls: int = 30,
    max_duration_ms: int = 1_800_000,
    enable_subagents: bool = True,
    diagnosis_tool_cap: int = 32,
    build_timeout_s: int = 1200,
    commit_timeout_s: int = 900,
    model: str | None = None,
    temperature: float | None = None,
    root_cause: RootCauseReport | None = None,
    tracer=None,
):
    public_case = Path(public_case)
    runs_root = Path(runs_root)
    runs_root.mkdir(parents=True, exist_ok=True)
    case_id = json.loads(public_case.read_text(encoding="utf-8"))["case_id"]
    run_id = run_id or f"e2e-{case_id}-{uuid4().hex[:8]}"

    active_tracer = tracer or create_tracer(
        run_id=run_id, case_id=case_id, metadata={"mode": "real", "harness": "docker"}
    )
    harness = DockerHarness(
        public_case,
        private_meta,
        logs_root,
        run_id=run_id,
        build_timeout_s=build_timeout_s,
        commit_timeout_s=commit_timeout_s,
    )
    config = LLMConfig.from_env()
    if model:
        config = replace(config, model=model)
    if temperature is not None:
        config = replace(config, temperature=temperature)
    client = OpenAICompatibleClient(config, tracer=active_tracer)
    patcher = LLMPatcher(client, tracer=active_tracer)

    def analyze_bound(case, feedback, version, budget, *, previous_report=None):
        if root_cause is not None:
            # 消融/上界实验：注入离线根因（oracle），只让补丁+验证闭环真实执行。
            return replace(root_cause, case_id=case.case_id,
                           base_commit=case.base_commit, version=version)
        # 给根因分析单独设工具/时长上限，保证补丁阶段仍有预算可读源码与自检。
        capped = Budget(
            max_attempts=budget.max_attempts,
            max_tool_calls=min(budget.max_tool_calls, diagnosis_tool_cap),
            max_duration_ms=min(budget.max_duration_ms, 1_200_000),
        )
        return analyze(
            case,
            feedback,
            version,
            capped,
            enable_subagents=enable_subagents,
            client=client,
            previous_report=previous_report,
        )

    def propose_bound(case, root_cause, feedback, budget):
        return patcher(case, root_cause, feedback, budget)

    graph = build_graph(
        harness.load_case,
        analyze_bound,
        propose_bound,
        harness.check_candidate,
        verify_candidate,
        tracer=active_tracer,
    )
    budget = Budget(
        max_attempts=max_attempts,
        max_tool_calls=max_tool_calls,
        max_duration_ms=max_duration_ms,
    )
    invoke_config: dict = {"recursion_limit": max_attempts * 3 + 4}
    callbacks = active_tracer.langchain_callbacks()
    if callbacks:
        invoke_config["callbacks"] = callbacks
    try:
        state = graph.invoke({"budget": budget}, config=invoke_config)
    finally:
        active_tracer.flush()

    run_dir = save_run(state, runs_root, "real", mode="real")
    verify = state.get("verify")
    last_candidate = state["rounds"][-1][0] if state["rounds"] else None
    summary = {
        "run_id": run_id,
        "case_id": case_id,
        "mode": "real",
        "status": state["status"],
        "resolved": state["status"] == "passed",
        "poc_blocked": bool(verify and verify.security_verdict == "blocked"),
        "attempts": len(state["rounds"]),
        "patch_id": last_candidate.patch_id if last_candidate else None,
        "failure_type": verify.failure_type if verify else "none",
        "security_verdict": verify.security_verdict if verify else "inconclusive",
        "regression_status": verify.regression_status if verify else "inconclusive",
        "analysis_versions": len(state["analyses"]),
        "diagnosis_source": "provided" if root_cause is not None else "agent",
        "budget": asdict(budget),
        "usage": asdict(state["usage"]),
        "model": config.model,
        "enable_subagents": enable_subagents,
        "run_dir": str(run_dir),
    }
    with (runs_root / "experiment-log.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(summary, ensure_ascii=False) + "\n")
    return state, run_dir, summary


def main():
    parser = argparse.ArgumentParser(description="真实 SEC-Bench 案例的 Agent 端到端实验")
    parser.add_argument("--public-case", type=Path, required=True)
    parser.add_argument("--private-meta", type=Path, required=True)
    parser.add_argument("--logs-root", type=Path, required=True)
    parser.add_argument("--runs-root", type=Path, default=Path("runs"))
    parser.add_argument("--run-id")
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--max-tool-calls", type=int, default=30)
    parser.add_argument("--max-duration-ms", type=int, default=1_800_000)
    parser.add_argument("--build-timeout-s", type=int, default=1200)
    parser.add_argument("--commit-timeout-s", type=int, default=900)
    parser.add_argument("--model")
    parser.add_argument("--temperature", type=float)
    parser.add_argument("--no-subagents", action="store_true",
                        help="关闭根因分析中的按需只读 subAgent（消融实验）")
    parser.add_argument("--diagnosis-tool-cap", type=int, default=32,
                        help="根因分析单独的工具调用上限（避免吃光补丁阶段预算）")
    parser.add_argument("--root-cause-json", type=Path,
                        help="注入离线根因报告（oracle 上界实验：只真实执行补丁+验证闭环）")
    args = parser.parse_args()
    if args.max_attempts < 1 or args.max_tool_calls < 1 or args.max_duration_ms < 1:
        parser.error("预算参数必须全部大于零")
    root_cause = load_root_cause(args.root_cause_json) if args.root_cause_json else None
    _, run_dir, summary = run_real_case(
        args.public_case,
        args.private_meta,
        args.logs_root,
        args.runs_root,
        run_id=args.run_id,
        max_attempts=args.max_attempts,
        max_tool_calls=args.max_tool_calls,
        max_duration_ms=args.max_duration_ms,
        enable_subagents=not args.no_subagents,
        diagnosis_tool_cap=args.diagnosis_tool_cap,
        build_timeout_s=args.build_timeout_s,
        commit_timeout_s=args.commit_timeout_s,
        model=args.model,
        temperature=args.temperature,
        root_cause=root_cause,
    )
    print(json.dumps({"run_dir": str(run_dir), **summary}, ensure_ascii=False))


if __name__ == "__main__":
    main()
