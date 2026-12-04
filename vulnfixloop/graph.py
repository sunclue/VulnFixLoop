from collections.abc import Callable
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from .contracts import (
    CaseInput,
    ExecutionRecord,
    PatchCandidate,
    RootCauseReport,
    RunStatus,
    VerifyReport,
)


class RunState(TypedDict):
    case: CaseInput
    max_attempts: int
    analyses: tuple[RootCauseReport, ...]
    rounds: tuple[tuple[PatchCandidate, ExecutionRecord, VerifyReport], ...]
    candidate: PatchCandidate
    verify: VerifyReport
    status: RunStatus
    trajectory: tuple[dict, ...]


def build_graph(
    load_case: Callable[[], CaseInput],
    analyze: Callable[[CaseInput, VerifyReport | None, int], RootCauseReport],
    propose_patch: Callable[
        [CaseInput, RootCauseReport, tuple[VerifyReport, ...]], PatchCandidate
    ],
    check_candidate: Callable[[CaseInput, PatchCandidate, int], ExecutionRecord],
    verify_candidate: Callable[[PatchCandidate, ExecutionRecord], VerifyReport],
):
    def prepare(state: RunState):
        if state["max_attempts"] < 1:
            raise ValueError("候选预算必须大于零")
        case = load_case()
        return {
            "case": case,
            "analyses": (),
            "rounds": (),
            "trajectory": ({"stage": "prepare", "case_id": case.case_id},),
        }

    def diagnose(state: RunState):
        analyses = state["analyses"]
        case = state["case"]
        report = analyze(case, state.get("verify"), len(analyses) + 1)
        if (report.case_id, report.base_commit, report.version) != (
            case.case_id, case.base_commit, len(analyses) + 1
        ):
            raise ValueError("根因工件与当前案例或版本不匹配")
        event = {"stage": "diagnose", "version": report.version, "status": report.status}
        return {"analyses": (*analyses, report), "trajectory": (*state["trajectory"], event)}

    def after_diagnose(state: RunState):
        if state["analyses"][-1].status == "ready":
            return "patch"
        return "finish"

    def patch(state: RunState):
        case = state["case"]
        report = state["analyses"][-1]
        feedback = tuple(round_[2] for round_ in state["rounds"])
        candidate = propose_patch(case, report, feedback)
        if (candidate.case_id, candidate.base_commit, candidate.root_cause_version) != (
            case.case_id, case.base_commit, report.version
        ):
            raise ValueError("候选补丁与案例基线或根因版本不匹配")
        if not candidate.diff.strip():
            raise ValueError("候选补丁为空")
        event = {
            "stage": "patch",
            "attempt": len(feedback) + 1,
            "patch_id": candidate.patch_id,
            "root_cause_version": report.version,
        }
        return {"candidate": candidate, "trajectory": (*state["trajectory"], event)}

    def verify(state: RunState):
        candidate = state["candidate"]
        record = check_candidate(state["case"], candidate, len(state["rounds"]) + 1)
        report = verify_candidate(candidate, record)
        if (report.case_id, report.patch_id) != (candidate.case_id, candidate.patch_id):
            raise ValueError("验证报告与候选补丁不匹配")
        event = {"stage": "verify", "check_id": report.check_id, "failure_type": report.failure_type}
        return {
            "verify": report,
            "rounds": (*state["rounds"], (candidate, record, report)),
            "trajectory": (*state["trajectory"], event),
        }

    def after_verify(state: RunState):
        failure = state["verify"].failure_type
        if failure in ("none", "infra_error") or len(state["rounds"]) >= state["max_attempts"]:
            return "finish"
        if failure == "root_cause_conflict":
            return "diagnose"
        return "patch"

    def finish(state: RunState):
        status: RunStatus
        if state["analyses"][-1].status == "needs_evidence":
            status = "needs_evidence"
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
    graph.add_edge("prepare", "diagnose")
    graph.add_conditional_edges("diagnose", after_diagnose, ["patch", "finish"])
    graph.add_edge("patch", "verify")
    graph.add_conditional_edges("verify", after_verify, ["patch", "diagnose", "finish"])
    graph.add_edge("finish", END)
    return graph.compile()
