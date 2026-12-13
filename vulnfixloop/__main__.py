import argparse
from dataclasses import asdict, replace
from pathlib import Path
import re
import shlex
from uuid import uuid4

from .artifacts import save_run
from .contracts import (
    Budget,
    CaseInput,
    EvidenceRef,
    ExecutionRecord,
    PatchCandidate,
    RootCauseReport,
    Usage,
    VerifyReport,
)
from .diagnosis import DiagnosisConfig, LLMDiagnosis, analyze
from .eval_pipeline import PROFILES
from .graph import build_graph
from .harness import MockHarness, SecBenchDockerHarness, verify_public_view_isolation
from .llm import LLMConfig, OpenAICompatibleClient
from .observability import LangfuseSettings, Tracer, attach_local_trace, create_tracer
from .patching import LLMPatcher, PatcherConfig, propose_patch
from .regression import LLMRegressionAgent, RegressionConfig
from .regression_tools import load_public_rules
from .tools import list_files
from .verification import SemanticReviewer, verify_candidate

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


def _passthrough_b0_diagnose(
    case: CaseInput,
    feedback: VerifyReport | None,
    version: int,
    budget: Budget,
) -> RootCauseReport:
    """B0 One-shot 最小直通根因：不跑检索/subAgent，仅透传描述与初始观测。"""
    del feedback, budget
    targets: list[str] = []
    for obs in case.observation_refs:
        if obs.locator and ":" in obs.locator:
            targets.append(obs.locator)
    if not targets:
        repo_root = Path(case.snapshot_ref)
        if repo_root.is_dir():
            listed = list_files(repo_root, max_entries=3)
            targets.extend(listed.files[:1])
    if not targets:
        targets.append("unknown")

    evidence = case.observation_refs or (
        EvidenceRef(
            evidence_id="b0-desc",
            kind="observation",
            artifact_ref="case.json",
            locator="description",
            summary=case.description[:200],
        ),
    )
    return RootCauseReport(
        case_id=case.case_id,
        base_commit=case.base_commit,
        version=version,
        status="ready",
        claim=case.description,
        evidence_refs=evidence,
        repair_targets=tuple(targets),
        preserve=("保持除修复目标漏洞外的既有功能行为。",),
        usage=Usage(tool_calls=0, duration_ms=1),
    )


def _make_profile_check_fn(
    harness: SecBenchDockerHarness,
    *,
    enable_dev_tests: bool,
    enable_dev_repro: bool,
):
    """按 ExperimentProfile 裁剪开发期执行信号（B0/B1/B2/B3 严格对齐）。"""
    if enable_dev_tests and enable_dev_repro:
        return harness.check_candidate

    def _filtered_check(
        case: CaseInput, candidate: PatchCandidate, attempt: int
    ) -> tuple[ExecutionRecord, ...]:
        if not enable_dev_tests and not enable_dev_repro:
            # B0 / B1：开发期不跑验证闭环，仅记录占位通过以便冻结首个候选进入 final 评测
            return (
                ExecutionRecord(
                    patch_id=candidate.patch_id,
                    stage="repro",
                    status="ok",
                    reason_code="none",
                    check_id="dev-skipped",
                    returncode=0,
                    duration_ms=0,
                    log_ref="dev-skipped",
                    detail="当前实验配置关闭开发期验证，候选直接冻结进入最终评测。",
                ),
            )
        records = harness.check_candidate(case, candidate, attempt)
        if not enable_dev_repro:
            # B2：只保留 apply / build / functional（剔除原 PoC repro 反思信号）
            filtered = tuple(rec for rec in records if rec.stage != "repro")
            if filtered and all(rec.status == "ok" for rec in filtered):
                return (
                    *filtered,
                    ExecutionRecord(
                        patch_id=candidate.patch_id,
                        stage="repro",
                        status="ok",
                        reason_code="none",
                        check_id="dev-repro-disabled",
                        returncode=0,
                        duration_ms=0,
                        log_ref="dev-repro-disabled",
                        detail="B2 配置关闭开发期 PoC 反馈，仅依据构建与功能检查放行。",
                    ),
                )
            return filtered or records
        return records

    return _filtered_check


def _invoke_graph(graph, budget: Budget, recursion_limit: int, tracer: Tracer):
    try:
        with tracer.run({"budget": asdict(budget)}) as span:
            state = graph.invoke({"budget": budget}, config={"recursion_limit": recursion_limit})
            span.set_output(
                {
                    "status": state["status"],
                    "attempts_used": len(state["rounds"]),
                    "frozen_patch_id": state["frozen_patch_id"],
                }
            )
            return state
    finally:
        tracer.flush()


def run_demo(
    scenario: str,
    max_loops: int = 3,
    *,
    max_attempts: int | None = None,
    tracer: Tracer | None = None,
    run_id: str | None = None,
):
    resolved_loops = max_attempts if max_attempts is not None else max_loops
    budget = Budget(max_loops=resolved_loops)
    harness = MockHarness.from_file(FIXTURE, scenario)
    active_tracer = tracer or create_tracer(
        run_id=run_id or uuid4().hex,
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
    return _invoke_graph(graph, budget, resolved_loops * 3 + 4, active_tracer)


def _parse_dev_smoke(raw: str) -> tuple[str, str]:
    check_id, command = _parse_command(raw)
    return f"smoke-{check_id}", command


def _parse_command(raw: str) -> tuple[str, str]:
    check_id, _, command = raw.partition("=")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", check_id):
        raise argparse.ArgumentTypeError("检查 ID 只能使用字母、数字、点、横线和下划线")
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if not argv or not argv[0]:
        raise argparse.ArgumentTypeError("检查格式为 ID=命令")
    return check_id, shlex.join(argv)


def _public_r0_inputs(public_dir: Path) -> tuple[tuple[str, Path], ...]:
    directory = public_dir / "r0"
    if directory.is_symlink():
        raise ValueError("公开 r0 目录不能是符号链接")
    if not directory.exists():
        return ()
    if not directory.is_dir():
        raise ValueError("公开 r0 路径必须是目录")
    files = sorted(directory.iterdir())
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError("公开 r0 目录仅允许普通文件")
    violations = verify_public_view_isolation(directory)
    if violations:
        raise ValueError("公开 r0 输入未通过隔离检查：" + "；".join(violations))
    return tuple((f"r0-{index:03d}", path) for index, path in enumerate(files, 1))


def run_case(
    public_case_dir: Path,
    *,
    profile: str = "b3",
    private_case_dir: Path | None = None,
    output_dir: Path = Path("runs"),
    image_tag: str | None = None,
    run_id: str | None = None,
    budget_override: Budget | None = None,
    enable_subagents_override: bool | None = None,
    enable_reviewer_override: bool | None = None,
    client: OpenAICompatibleClient | None = None,
    harness: SecBenchDockerHarness | None = None,
    tracer: Tracer | None = None,
    diagnosis_config: DiagnosisConfig | None = None,
    patcher_config: PatcherConfig | None = None,
    dev_smoke_commands: tuple[tuple[str, str], ...] = (),
    regression_adapters: tuple[tuple[str, str], ...] = (),
    regression_config: RegressionConfig = RegressionConfig(),
):
    """按指定实验配置（b0/b1/b2/b3/b3-no-subagent/b3-no-reviewer）运行单条真实案例并落盘。"""
    if profile not in PROFILES:
        raise ValueError(f"未知实验配置: {profile}，可选: {', '.join(sorted(PROFILES))}")
    exp = PROFILES[profile]
    resolved_run_id = run_id or uuid4().hex

    if harness is not None and (dev_smoke_commands or regression_adapters):
        raise ValueError("注入自定义 Harness 时请在 Harness 上配置冒烟命令与回归适配器")
    if len({check_id for check_id, _ in dev_smoke_commands}) != len(dev_smoke_commands):
        raise ValueError("开发期冒烟检查 ID 重复")
    active_harness = harness or SecBenchDockerHarness(
        public_dir=public_case_dir,
        private_dir=private_case_dir,
        log_root=output_dir / resolved_run_id / "logs",
        run_id=resolved_run_id,
        image_tag=image_tag,
        dev_smoke_commands=dev_smoke_commands,
        regression_adapters=regression_adapters,
        dev_functional_inputs=_public_r0_inputs(public_case_dir) if exp.enable_dev_tests else (),
    )
    preview_case = active_harness.load_case()
    rules = None
    if exp.enable_dev_tests and exp.enable_dev_repro:
        rules = load_public_rules(
            public_case_dir, preview_case, active_harness.static_check_ids,
            tuple(active_harness.regression_adapters),
        )
    if regression_adapters and rules is None:
        raise ValueError("回归适配器需要完整开发闭环和公开 regression.json")
    base_tracer = tracer or create_tracer(
        run_id=resolved_run_id,
        case_id=preview_case.case_id,
        metadata={"mode": "live", "profile": profile},
    )
    active_tracer, local_trace = attach_local_trace(
        base_tracer,
        run_id=resolved_run_id,
        case_id=preview_case.case_id,
        metadata={"mode": "live", "profile": profile},
        capture_content=LangfuseSettings.from_env().capture_content if tracer is None else None,
    )
    active_client = client or OpenAICompatibleClient(
        LLMConfig.from_env(), tracer=active_tracer
    )

    use_subagents = (
        exp.enable_subagents
        if enable_subagents_override is None
        else enable_subagents_override
    )
    use_reviewer = (
        exp.enable_reviewer
        if enable_reviewer_override is None
        else enable_reviewer_override
    )
    budget = budget_override or Budget(max_loops=exp.max_loops)

    if exp.enable_diagnosis:
        diag_cfg = diagnosis_config or DiagnosisConfig(enable_subagents=use_subagents)
        if rules:
            diag_cfg = replace(diag_cfg, public_behaviors=tuple(dict.fromkeys(rule.behavior for rule in rules)))
        diagnose_fn = LLMDiagnosis(active_client, config=diag_cfg, tracer=active_tracer)
    else:
        diagnose_fn = _passthrough_b0_diagnose

    patcher_fn = LLMPatcher(active_client, config=patcher_config, tracer=active_tracer)
    check_fn = _make_profile_check_fn(
        active_harness,
        enable_dev_tests=exp.enable_dev_tests,
        enable_dev_repro=exp.enable_dev_repro,
    )
    reviewer_obj = (
        SemanticReviewer(active_client, tracer=active_tracer) if use_reviewer else None
    )
    regression_agent = (
        LLMRegressionAgent(active_client, rules, active_harness.static_check_ids, regression_config)
        if rules is not None else None
    )

    graph = build_graph(
        active_harness.load_case,
        diagnose_fn,
        patcher_fn,
        check_fn,
        verify_candidate,
        tracer=active_tracer,
        enable_reviewer=use_reviewer,
        reviewer=reviewer_obj,
        regression_agent=regression_agent,
        require_full_verification=exp.enable_dev_tests and exp.enable_dev_repro,
        planned_functional_checks=(
            len(active_harness.dev_smoke_commands) + len(active_harness.dev_functional_inputs)
            if exp.enable_dev_tests else 0
        ),
    )
    state = _invoke_graph(graph, budget, budget.max_loops * 5 + 6, active_tracer)

    run_dir = save_run(
        state,
        output_dir,
        scenario=profile,
        mode="live",
        run_id=resolved_run_id,
        profile=profile,
        trace_payload=local_trace.export_trace(),
    )
    return state, run_dir


def main():
    parser = argparse.ArgumentParser(description="运行 VulnFixLoop 漏洞修复闭环")
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--scenario", choices=SCENARIOS, default="success")
    parser.add_argument("--case-dir", type=Path, default=None, help="live 模式下的公开案例目录")
    parser.add_argument(
        "--private-dir", type=Path, default=None, help="可选：live 模式下的私有元数据目录（仅镜像标识）"
    )
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILES.keys()),
        default="b3",
        help="live 模式下的实验配置预设（B0–B3 及消融）",
    )
    parser.add_argument("--image-tag", type=str, default=None, help="可选：覆盖 SEC-Bench Docker 镜像 tag")
    parser.add_argument("--no-subagents", action="store_true", help="显式关闭 Diagnosis subAgent")
    parser.add_argument("--no-reviewer", action="store_true", help="显式关闭 Verification 语义 Reviewer")
    parser.add_argument(
        "--dev-smoke-cmd", action="append", type=_parse_dev_smoke, default=[],
        help="live 开发期容器内的公开功能检查，格式 ID=命令，可重复",
    )
    parser.add_argument(
        "--regression-adapter", action="append", type=_parse_command, default=[],
        help="为公开 regression.json 注册正常功能程序，格式 ID=程序 固定参数，可重复",
    )
    parser.add_argument(
        "--max-loops",
        "--max-attempts",
        dest="max_loops",
        type=int,
        default=30,
        help="案例的最大修复循环（loop）次数上限",
    )
    parser.add_argument("--output", type=Path, default=Path("runs"), help="运行工件目录")
    args = parser.parse_args()
    if args.regression_adapter:
        profile = PROFILES[args.profile]
        if args.mode != "live" or not (profile.enable_dev_tests and profile.enable_dev_repro):
            parser.error("--regression-adapter 需要完整的 live 开发闭环")
        if len(dict(args.regression_adapter)) != len(args.regression_adapter):
            parser.error("回归适配器 ID 重复")
        if not args.case_dir or not (args.case_dir / "regression.json").is_file():
            parser.error("--regression-adapter 需要公开案例目录下的 regression.json")
    if args.dev_smoke_cmd:
        if args.mode != "live" or not PROFILES[args.profile].enable_dev_tests:
            parser.error("--dev-smoke-cmd 需要开启开发期测试的 live 配置")
        if len(dict(args.dev_smoke_cmd)) != len(args.dev_smoke_cmd):
            parser.error("开发期冒烟检查 ID 重复")
    if args.max_loops < 1:
        parser.error("循环次数预算必须大于零")

    if args.mode == "mock":
        run_id = uuid4().hex
        mock_harness = MockHarness.from_file(FIXTURE, args.scenario)
        mock_case_id = mock_harness.fixture["case"]["case_id"]
        mock_meta = {"mode": "mock", "scenario": args.scenario}
        base_tracer = create_tracer(run_id=run_id, case_id=mock_case_id, metadata=mock_meta)
        active_tracer, local_trace = attach_local_trace(
            base_tracer,
            run_id=run_id,
            case_id=mock_case_id,
            metadata=mock_meta,
            capture_content=LangfuseSettings.from_env().capture_content,
        )
        state = run_demo(
            args.scenario,
            max_loops=args.max_loops,
            tracer=active_tracer,
            run_id=run_id,
        )
        run_dir = save_run(
            state,
            args.output,
            args.scenario,
            mode="mock",
            run_id=run_id,
            trace_payload=local_trace.export_trace(),
        )
        print(f"mock {state['status']} {run_dir}")
        return

    if args.case_dir is None:
        parser.error("--mode live 必须提供 --case-dir")
    budget_override = Budget(max_loops=args.max_loops)
    state, run_dir = run_case(
        args.case_dir,
        profile=args.profile,
        private_case_dir=args.private_dir,
        output_dir=args.output,
        image_tag=args.image_tag,
        budget_override=budget_override,
        enable_subagents_override=False if args.no_subagents else None,
        enable_reviewer_override=False if args.no_reviewer else None,
        dev_smoke_commands=tuple(args.dev_smoke_cmd),
        regression_adapters=tuple(args.regression_adapter),
    )
    print(f"live {args.profile} {state['status']} {run_dir}")


if __name__ == "__main__":
    main()
