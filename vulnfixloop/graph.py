from collections.abc import Callable, Sequence
from dataclasses import asdict
import inspect
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from .contracts import (
    Budget,
    CaseInput,
    ExecutionRecord,
    PatchCandidate,
    RegressionPlanReport,
    RegressionTestSuite,
    RootCauseReport,
    RunStatus,
    Usage,
    VerifyReport,
    VerifyScope,
)
from .observability import NoopTracer, Tracer
from .patching import PatchGenerationError
from .regression import LLMRegressionAgent
from .verification import execution_result

RoundEntry = tuple[PatchCandidate, tuple[ExecutionRecord, ...], VerifyReport]


class RunState(TypedDict, total=False):
    case: CaseInput
    budget: Budget
    usage: Usage
    analyses: tuple[RootCauseReport, ...]
    regression_plans: tuple[RegressionPlanReport, ...]
    active_regression_suite: RegressionTestSuite
    frozen_suite_id: str | None
    rounds: tuple[RoundEntry, ...]
    candidate: PatchCandidate
    verify: VerifyReport
    verification_complete: bool
    selected_round_index: int | None
    frozen_patch_id: str | None
    patch_error: str | None
    status: RunStatus
    trajectory: tuple[dict, ...]


def diff_change_size(diff: str) -> int:
    """计算 unified diff 中实际增删行数量（排除文件头 +++ / ---）。"""
    count = 0
    for line in diff.replace("\r\n", "\n").splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+") or line.startswith("-"):
            count += 1
    return count


def _is_applicable_round(records: tuple[ExecutionRecord, ...]) -> bool:
    """判断候选是否至少通过了 apply 与 build 阶段。"""
    for rec in records:
        if rec.stage in ("apply", "build") and rec.status != "ok":
            return False
    return True


def select_final_candidate(
    rounds: Sequence[RoundEntry],
    *, suite_id: str | None = None,
) -> tuple[int, PatchCandidate, tuple[ExecutionRecord, ...], VerifyReport] | None:
    """按 Spec §3.4 确定性选优冻结最终候选：

    1. 过滤全部 apply/build 失败的不可应用候选；若无合格候选返回 None；
    2. 优先 failure_type == "none"；
    3. 其次优先 security_verdict == "blocked" 且通过检查项更多者；
    4. 平局按 diff 增删行数更小者胜出（最小修改原则）；
    5. 仍平局取较晚轮次。
    """
    eligible: list[tuple[tuple[int, int, int, int, int], int, RoundEntry]] = []
    for idx, entry in enumerate(rounds):
        candidate, records, report = entry
        if suite_id and (not report.regression_coverage or report.regression_coverage.suite_id != suite_id):
            continue
        if not _is_applicable_round(records):
            continue
        passed_checks = sum(1 for check in report.checks if check.result == "pass")
        rank_key = (
            0 if report.failure_type == "none" else 1,
            0 if report.security_verdict == "blocked" else 1,
            -passed_checks,
            diff_change_size(candidate.diff),
            -idx,
        )
        eligible.append((rank_key, idx, entry))

    if not eligible:
        return None
    eligible.sort(key=lambda item: item[0])
    _, best_idx, (best_cand, best_records, best_report) = eligible[0]
    return best_idx, best_cand, best_records, best_report


def _remaining_budget(budget: Budget, loops_used: int) -> Budget:
    return Budget(max_loops=max(0, budget.max_loops - loops_used))


def _budget_exhausted(budget: Budget, loops_used: int) -> bool:
    return loops_used >= budget.max_loops


def _invoke_diagnose(
    analyze: Callable[..., RootCauseReport],
    case: CaseInput,
    feedback: VerifyReport | None,
    version: int,
    budget: Budget,
    *,
    prior_analyses: tuple[RootCauseReport, ...] = (),
    prior_rounds: tuple[RoundEntry, ...] = (),
) -> RootCauseReport:
    params = inspect.signature(analyze).parameters
    kwargs: dict[str, Any] = {}
    if "prior_analyses" in params:
        kwargs["prior_analyses"] = prior_analyses
    if "prior_rounds" in params:
        kwargs["prior_rounds"] = prior_rounds
    return analyze(case, feedback, version, budget, **kwargs)


def _invoke_verify(
    verify_candidate: Callable[..., VerifyReport],
    candidate: PatchCandidate,
    records: tuple[ExecutionRecord, ...],
    scope: VerifyScope,
    root_cause: RootCauseReport,
    prior_repro_failures: int,
    *,
    enable_reviewer: bool = False,
    reviewer: Any = None,
    regression_suite: RegressionTestSuite | None = None,
) -> VerifyReport:
    params = inspect.signature(verify_candidate).parameters
    kwargs: dict[str, Any] = {}
    if "root_cause" in params:
        kwargs["root_cause"] = root_cause
    if "prior_repro_failures" in params:
        kwargs["prior_repro_failures"] = prior_repro_failures
    if "enable_reviewer" in params:
        kwargs["enable_reviewer"] = enable_reviewer
    if "reviewer" in params and reviewer is not None:
        kwargs["reviewer"] = reviewer
    if regression_suite:
        kwargs["regression_suite"] = regression_suite
    return verify_candidate(candidate, records, scope, **kwargs)


def _execution_coverage(
    records: tuple[ExecutionRecord, ...], planned_functional_checks: int | None,
    report: VerifyReport,
) -> dict:
    coverage = {}
    actual = tuple(
        record for record in records
        if record.stage != "repro" or record.check_id not in {"dev-skipped", "dev-repro-disabled"}
    )
    for stage in ("apply", "build", "repro", "functional"):
        executed = [record for record in actual if record.stage == stage]
        results = [execution_result(record) for record in executed]
        planned = 1
        if stage == "functional":
            planned = len(executed) if planned_functional_checks is None else planned_functional_checks
            if report.regression_coverage:
                planned = len(report.regression_coverage.planned)
                results = [check.result for check in report.checks if check.stage == "functional"]
        elif not actual or (stage == "repro" and len(actual) != len(records)):
            planned = 0
        skipped = max(0, planned - len(executed))
        if stage == "functional" and report.regression_coverage:
            skipped = len(report.regression_coverage.missing)
        if not executed:
            status = "skipped"
        elif skipped or "inconclusive" in results:
            status = "inconclusive"
        elif "fail" in results:
            status = "fail"
        else:
            status = "pass"
        coverage[stage] = {
            "status": status,
            "planned": planned,
            "executed": len(executed),
            "passed": results.count("pass"),
            "failed": results.count("fail"),
            "inconclusive": results.count("inconclusive"),
            "skipped": skipped,
            "duration_ms": sum(record.duration_ms for record in executed),
        }
        if not planned:
            coverage[stage]["skip_reason"] = "not_configured"
        elif skipped:
            coverage[stage]["skip_reason"] = "short_circuit"
    return coverage


def build_graph(
    load_case: Callable[[], CaseInput],
    analyze: Callable[[CaseInput, VerifyReport | None, int, Budget], RootCauseReport],
    propose_patch: Callable[
        [CaseInput, RootCauseReport, tuple[VerifyReport, ...], Budget], PatchCandidate
    ],
    check_candidate: Callable[..., tuple[ExecutionRecord, ...]],
    verify_candidate: Callable[..., VerifyReport],
    *,
    tracer: Tracer | None = None,
    enable_reviewer: bool = False,
    reviewer: Any = None,
    require_full_verification: bool = True,
    planned_functional_checks: int | None = None,
    regression_agent: LLMRegressionAgent | None = None,
):
    active_tracer = tracer or NoopTracer()

    def prepare(state: RunState):
        budget = state["budget"]
        if budget.max_loops < 1:
            raise ValueError("预算循环上限必须大于零")
        with active_tracer.span("stage.prepare", as_type="chain") as span:
            case = load_case()
            span.set_output(
                {"case_id": case.case_id, "baseline_reproduced": case.baseline_reproduced}
            )
        return {
            "case": case,
            "usage": Usage(),
            "analyses": (),
            "regression_plans": (),
            "rounds": (),
            "selected_round_index": None,
            "frozen_patch_id": None,
            "patch_error": None,
            "trajectory": (
                {
                    "stage": "prepare",
                    "case_id": case.case_id,
                    "baseline_reproduced": case.baseline_reproduced,
                },
            ),
        }

    def after_prepare(state: RunState):
        if state["case"].baseline_reproduced is False:
            return "finish"
        return "diagnose"

    def diagnose(state: RunState):
        analyses = state["analyses"]
        case = state["case"]
        version = len(analyses) + 1
        remaining = _remaining_budget(state["budget"], len(state["rounds"]))
        with active_tracer.span(
            "stage.diagnose", {"case_id": case.case_id, "version": version}, as_type="chain"
        ) as span:
            report = _invoke_diagnose(
                analyze,
                case,
                state.get("verify"),
                version,
                remaining,
                prior_analyses=analyses,
                prior_rounds=state["rounds"],
            )
            output = {"version": report.version, "status": report.status}
            if active_tracer.capture_content:
                output.update(
                    {
                        "claim": report.claim,
                        "repair_targets": list(report.repair_targets),
                        "preserve": list(report.preserve),
                        "open_questions": list(report.open_questions),
                    }
                )
            span.set_output(output)
        if (report.case_id, report.base_commit, report.version) != (
            case.case_id,
            case.base_commit,
            version,
        ):
            raise ValueError("根因工件与当前案例或版本不匹配")
        new_usage = state["usage"].add(report.usage)
        event = {
            "stage": "diagnose",
            "version": report.version,
            "status": report.status,
            "tool_calls": report.usage.tool_calls,
            "duration_ms": report.usage.duration_ms,
        }
        return {
            "analyses": (*analyses, report),
            "usage": new_usage,
            "trajectory": (*state["trajectory"], event),
        }

    def after_diagnose(state: RunState):
        if state["analyses"][-1].status != "ready":
            return "finish"
        if _budget_exhausted(state["budget"], len(state["rounds"])):
            return "finish"
        return "plan_regression" if regression_agent else "patch"

    def plan_regression(state: RunState, *, incremental: bool = False):
        case = state["case"]
        root = state["analyses"][-1]
        previous = state.get("active_regression_suite")
        remaining = _remaining_budget(state["budget"], len(state["rounds"]))
        stage = "extend_regression" if incremental else "plan_regression"
        with active_tracer.span(f"stage.{stage}", {"version": root.version}, as_type="chain") as span:
            if incremental:
                plan = regression_agent.extend(case, root, state["candidate"], previous, remaining)
            else:
                plan = regression_agent.plan_base(case, root, previous, remaining)
            suite = plan.suite
            if (suite.case_id, suite.base_commit, suite.root_cause_version, plan.patch_id) != (
                case.case_id, case.base_commit, root.version,
                state["candidate"].patch_id if incremental else None,
            ):
                raise ValueError("回归规划与当前根因或候选不匹配")
            event = {
                "stage": stage, "patch_id": plan.patch_id, "root_cause_version": root.version,
                "suite_id": suite.suite_id, "suite_version": suite.suite_version,
                "added": len(plan.added), "reused": len(plan.reused), "rejected": len(plan.rejected),
                "uncovered": len(suite.uncovered_requirements), "requests": plan.requests,
                **asdict(plan.usage),
            }
            span.set_output(event)
        return {
            "active_regression_suite": suite,
            "regression_plans": (*state["regression_plans"], plan),
            "usage": state["usage"].add(plan.usage),
            "trajectory": (*state["trajectory"], event),
        }

    def extend_regression(state: RunState):
        return plan_regression(state, incremental=True)

    def after_plan(state: RunState):
        if _budget_exhausted(state["budget"], len(state["rounds"])):
            return "finish"
        return "verify" if state["regression_plans"][-1].phase == "incremental" else "patch"

    def patch(state: RunState):
        case = state["case"]
        report = state["analyses"][-1]
        feedback = tuple(round_[2] for round_ in state["rounds"])
        attempt = len(feedback) + 1
        remaining = _remaining_budget(state["budget"], len(feedback))
        with active_tracer.span(
            "stage.patch",
            {"attempt": attempt, "root_cause_version": report.version},
            as_type="chain",
        ) as span:
            try:
                candidate = propose_patch(case, report, feedback, remaining)
            except PatchGenerationError as exc:
                new_usage = state["usage"].add(exc.usage)
                err_out: dict[str, Any] = {"ok": False, "error_count": len(exc.errors)}
                if active_tracer.capture_content:
                    err_out["errors"] = list(exc.errors)
                span.set_output(err_out)
                event = {
                    "stage": "patch",
                    "attempt": attempt,
                    "root_cause_version": report.version,
                    "status": "error",
                    "errors": list(exc.errors),
                    "tool_calls": exc.usage.tool_calls,
                    "duration_ms": exc.usage.duration_ms,
                }
                return {
                    "usage": new_usage,
                    "patch_error": str(exc),
                    "trajectory": (*state["trajectory"], event),
                }
            ok_out: dict[str, Any] = {"ok": True, "patch_id": candidate.patch_id}
            if active_tracer.capture_content:
                ok_out["diff"] = candidate.diff
            span.set_output(ok_out)
        if (candidate.case_id, candidate.base_commit, candidate.root_cause_version) != (
            case.case_id,
            case.base_commit,
            report.version,
        ):
            raise ValueError("候选补丁与案例基线或根因版本不匹配")
        if not candidate.diff.strip():
            raise ValueError("候选补丁为空")
        new_usage = state["usage"].add(candidate.usage)
        event = {
            "stage": "patch",
            "attempt": attempt,
            "patch_id": candidate.patch_id,
            "root_cause_version": report.version,
            "tool_calls": candidate.usage.tool_calls,
            "duration_ms": candidate.usage.duration_ms,
        }
        return {
            "candidate": candidate,
            "patch_error": None,
            "usage": new_usage,
            "trajectory": (*state["trajectory"], event),
        }

    def after_patch(state: RunState):
        if state.get("patch_error"):
            return "finish"
        if regression_agent:
            if _budget_exhausted(state["budget"], len(state["rounds"])):
                return "finish"
            return "extend_regression"
        return "verify"

    def verify(state: RunState):
        candidate = state["candidate"]
        current_rc = state["analyses"][-1]
        attempt = len(state["rounds"]) + 1
        prior_repro_failures = sum(
            1
            for prev_cand, _, prev_verify in state["rounds"]
            if prev_cand.root_cause_version == current_rc.version
            and prev_verify.security_verdict == "repro"
        )
        with active_tracer.span(
            "stage.verify",
            {
                "attempt": attempt,
                "patch_id": candidate.patch_id,
                "prior_repro_failures": prior_repro_failures,
            },
            as_type="chain",
        ) as span:
            suite = state.get("active_regression_suite")
            options = {"regression_suite": suite} if suite else {}
            records = check_candidate(state["case"], candidate, attempt, **options)
            if not records:
                raise ValueError("执行记录为空")
            report = _invoke_verify(
                verify_candidate,
                candidate,
                records,
                "development",
                current_rc,
                prior_repro_failures,
                enable_reviewer=enable_reviewer,
                reviewer=reviewer,
                regression_suite=suite,
            )
            verify_out: dict[str, Any] = {
                "security_verdict": report.security_verdict,
                "regression_status": report.regression_status,
                "failure_type": report.failure_type,
                "execution": [
                    {
                        "stage": record.stage,
                        "status": record.status,
                        "duration_ms": record.duration_ms,
                        **(
                            {
                                "check_id": record.check_id,
                                "reason_code": record.reason_code,
                                "returncode": record.returncode,
                                "detail": record.detail,
                            }
                            if active_tracer.capture_content
                            else {}
                        ),
                    }
                    for record in records
                ],
            }
            if active_tracer.capture_content:
                verify_out["detail"] = report.detail
            span.set_output(verify_out)
        if (report.case_id, report.patch_id) != (candidate.case_id, candidate.patch_id):
            raise ValueError("验证报告与候选补丁不匹配")
        if report.scope != "development":
            raise ValueError("开发阶段验证报告的 scope 必须为 development")
        if suite and (
            not report.regression_coverage or report.regression_coverage.suite_id != suite.suite_id
            or report.regression_coverage.suite_version != suite.suite_version
        ):
            raise ValueError("验证报告未绑定当前回归套件")
        coverage = _execution_coverage(records, planned_functional_checks, report)
        exec_duration = sum(rec.duration_ms for rec in records)
        verify_usage = report.reviewer_usage.add(Usage(duration_ms=exec_duration))
        new_usage = state["usage"].add(verify_usage)
        event = {
            "stage": "verify",
            "attempt": attempt,
            "patch_id": candidate.patch_id,
            "security_verdict": report.security_verdict,
            "regression_status": report.regression_status,
            "failure_type": report.failure_type,
            "check_ids": [check.check_id for check in report.checks],
            "coverage": coverage,
            "reviewer_status": report.reviewer_status,
            "reviewer_usage": asdict(report.reviewer_usage),
            "duration_ms": verify_usage.duration_ms,
        }
        if report.regression_coverage:
            event["regression"] = asdict(report.regression_coverage)
        return {
            "verify": report,
            "verification_complete": (
                report.security_verdict == "blocked"
                and report.regression_status == "pass"
                and all(stage["status"] == "pass" for stage in coverage.values())
            ),
            "usage": new_usage,
            "rounds": (*state["rounds"], (candidate, records, report)),
            "trajectory": (*state["trajectory"], event),
        }

    def after_verify(state: RunState):
        failure = state["verify"].failure_type
        with active_tracer.span("stage.reflect", {"failure_type": failure}, as_type="chain") as span:
            if failure in ("none", "infra_error") or _budget_exhausted(
                state["budget"], len(state["rounds"])
            ):
                next_stage = "finish"
            elif failure == "root_cause_conflict":
                next_stage = "diagnose"
            else:
                next_stage = "patch"
            span.set_output({"next_stage": next_stage})
            return next_stage

    def finish(state: RunState):
        status: RunStatus
        if state["case"].baseline_reproduced is False:
            status = "not_reproducible"
        elif state["analyses"] and state["analyses"][-1].status == "needs_evidence":
            status = "needs_evidence"
        elif state.get("patch_error"):
            status = "budget_exhausted"
        elif "verify" not in state:
            status = "budget_exhausted"
        elif state["verify"].failure_type == "none":
            if (require_full_verification or regression_agent) and not state["verification_complete"]:
                status = "inconclusive"
            else:
                status = "passed"
        elif state["verify"].failure_type == "infra_error":
            status = "inconclusive"
        else:
            status = "budget_exhausted"

        suite = state.get("active_regression_suite")
        selected = select_final_candidate(state["rounds"], suite_id=suite.suite_id if suite else None)
        selected_idx = selected[0] if selected is not None else None
        frozen_patch_id = selected[1].patch_id if selected is not None else None
        frozen_suite_id = suite.suite_id if suite and selected else None

        with active_tracer.span("stage.finish", as_type="chain") as span:
            span.set_output({"status": status, "frozen_patch_id": frozen_patch_id})
        return {
            "status": status,
            "selected_round_index": selected_idx,
            "frozen_patch_id": frozen_patch_id,
            "frozen_suite_id": frozen_suite_id,
            "trajectory": (
                *state["trajectory"],
                {
                    "stage": "finish",
                    "status": status,
                    "frozen_patch_id": frozen_patch_id,
                    "frozen_suite_id": frozen_suite_id,
                },
            ),
        }

    graph = StateGraph(RunState)
    graph.add_node("prepare", prepare)
    graph.add_node("diagnose", diagnose)
    graph.add_node("patch", patch)
    graph.add_node("verify", verify)
    graph.add_node("finish", finish)
    graph.add_edge(START, "prepare")
    graph.add_conditional_edges("prepare", after_prepare, ["diagnose", "finish"])
    if regression_agent:
        graph.add_node("plan_regression", plan_regression)
        graph.add_node("extend_regression", extend_regression)
        graph.add_conditional_edges("plan_regression", after_plan, ["patch", "finish"])
        graph.add_conditional_edges("extend_regression", after_plan, ["verify", "finish"])
    graph.add_conditional_edges(
        "diagnose", after_diagnose, ["plan_regression" if regression_agent else "patch", "finish"]
    )
    graph.add_conditional_edges(
        "patch", after_patch, ["extend_regression" if regression_agent else "verify", "finish"]
    )
    graph.add_conditional_edges("verify", after_verify, ["patch", "diagnose", "finish"])
    graph.add_edge("finish", END)
    return graph.compile()
