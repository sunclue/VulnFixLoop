from collections.abc import Callable
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from .contracts import (
    Budget,
    CaseInput,
    ExecutionRecord,
    PatchCandidate,
    RootCauseReport,
    RunStatus,
    Usage,
    VerifyReport,
    VerifyScope,
)


class RunState(TypedDict):
    case: CaseInput
    budget: Budget
    usage: Usage
    analyses: tuple[RootCauseReport, ...]
    rounds: tuple[tuple[PatchCandidate, tuple[ExecutionRecord, ...], VerifyReport], ...]
    candidate: PatchCandidate
    verify: VerifyReport
    status: RunStatus
    trajectory: tuple[dict, ...]


def _remaining_budget(budget: Budget, usage: Usage, attempts_used: int) -> Budget:
    return Budget(
        max_attempts=max(0, budget.max_attempts - attempts_used),
        max_tool_calls=max(0, budget.max_tool_calls - usage.tool_calls),
        max_duration_ms=max(0, budget.max_duration_ms - usage.duration_ms),
    )


def _budget_exhausted(budget: Budget, usage: Usage, attempts_used: int) -> bool:
    return (
        attempts_used >= budget.max_attempts
        or usage.tool_calls >= budget.max_tool_calls
        or usage.duration_ms >= budget.max_duration_ms
    )


def build_graph(
    load_case: Callable[[], CaseInput],
    analyze: Callable[[CaseInput, VerifyReport | None, int, Budget], RootCauseReport],
    propose_patch: Callable[
        [CaseInput, RootCauseReport, tuple[VerifyReport, ...], Budget], PatchCandidate
    ],
    check_candidate: Callable[[CaseInput, PatchCandidate, int], tuple[ExecutionRecord, ...]],
    verify_candidate: Callable[
        [PatchCandidate, tuple[ExecutionRecord, ...], VerifyScope], VerifyReport
    ],
):
    def prepare(state: RunState):
        budget = state["budget"]
        if budget.max_attempts < 1 or budget.max_tool_calls < 1 or budget.max_duration_ms < 1:
            raise ValueError("预算上限必须全部大于零")
        case = load_case()
        return {
            "case": case,
            "usage": Usage(),
            "analyses": (),
            "rounds": (),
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
        remaining = _remaining_budget(state["budget"], state["usage"], len(state["rounds"]))
        report = analyze(case, state.get("verify"), len(analyses) + 1, remaining)
        if (report.case_id, report.base_commit, report.version) != (
            case.case_id,
            case.base_commit,
            len(analyses) + 1,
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
        if _budget_exhausted(state["budget"], state["usage"], len(state["rounds"])):
            return "finish"
        return "patch"

    def patch(state: RunState):
        case = state["case"]
        report = state["analyses"][-1]
        feedback = tuple(round_[2] for round_ in state["rounds"])
        remaining = _remaining_budget(state["budget"], state["usage"], len(feedback))
        candidate = propose_patch(case, report, feedback, remaining)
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
            "attempt": len(feedback) + 1,
            "patch_id": candidate.patch_id,
            "root_cause_version": report.version,
            "tool_calls": candidate.usage.tool_calls,
            "duration_ms": candidate.usage.duration_ms,
        }
        return {
            "candidate": candidate,
            "usage": new_usage,
            "trajectory": (*state["trajectory"], event),
        }

    def verify(state: RunState):
        candidate = state["candidate"]
        records = check_candidate(state["case"], candidate, len(state["rounds"]) + 1)
        if not records:
            raise ValueError("执行记录为空")
        report = verify_candidate(candidate, records, "development")
        if (report.case_id, report.patch_id) != (candidate.case_id, candidate.patch_id):
            raise ValueError("验证报告与候选补丁不匹配")
        if report.scope != "development":
            raise ValueError("开发阶段验证报告的 scope 必须为 development")
        exec_duration = sum(rec.duration_ms for rec in records)
        new_usage = state["usage"].add(Usage(duration_ms=exec_duration))
        event = {
            "stage": "verify",
            "security_verdict": report.security_verdict,
            "regression_status": report.regression_status,
            "failure_type": report.failure_type,
            "check_ids": [check.check_id for check in report.checks],
            "duration_ms": exec_duration,
        }
        return {
            "verify": report,
            "usage": new_usage,
            "rounds": (*state["rounds"], (candidate, records, report)),
            "trajectory": (*state["trajectory"], event),
        }

    def after_verify(state: RunState):
        failure = state["verify"].failure_type
        if failure in ("none", "infra_error") or _budget_exhausted(
            state["budget"], state["usage"], len(state["rounds"])
        ):
            return "finish"
        if failure == "root_cause_conflict":
            return "diagnose"
        return "patch"

    def finish(state: RunState):
        status: RunStatus
        if state["case"].baseline_reproduced is False:
            status = "not_reproducible"
        elif state["analyses"] and state["analyses"][-1].status == "needs_evidence":
            status = "needs_evidence"
        elif "verify" not in state:
            status = "budget_exhausted"
        elif state["verify"].failure_type == "none":
            status = "passed"
        elif state["verify"].failure_type == "infra_error":
            status = "inconclusive"
        else:
            status = "budget_exhausted"
        return {
            "status": status,
            "trajectory": (*state["trajectory"], {"stage": "finish", "status": status}),
        }

    graph = StateGraph(RunState)
    graph.add_node("prepare", prepare)
    graph.add_node("diagnose", diagnose)
    graph.add_node("patch", patch)
    graph.add_node("verify", verify)
    graph.add_node("finish", finish)
    graph.add_edge(START, "prepare")
    graph.add_conditional_edges("prepare", after_prepare, ["diagnose", "finish"])
    graph.add_conditional_edges("diagnose", after_diagnose, ["patch", "finish"])
    graph.add_edge("patch", "verify")
    graph.add_conditional_edges("verify", after_verify, ["patch", "diagnose", "finish"])
    graph.add_edge("finish", END)
    return graph.compile()
