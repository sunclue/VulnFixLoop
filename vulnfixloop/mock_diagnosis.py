from .contracts import Budget, CaseInput, RootCauseReport, Usage, VerifyReport


def analyze(
    case: CaseInput,
    feedback: VerifyReport | None,
    version: int,
    budget: Budget,
) -> RootCauseReport:
    del budget
    evidence = case.observation_refs
    if not evidence:
        return RootCauseReport(
            case_id=case.case_id,
            base_commit=case.base_commit,
            version=version,
            status="needs_evidence",
            claim="缺少关于默认主题行为的观测。",
            evidence_refs=(),
            repair_targets=(),
            preserve=(),
            open_questions=("缺少可复现的基线观测日志。",),
            usage=Usage(tool_calls=1, duration_ms=10),
        )

    claim = "配置读取后需要去除主题值两端的空白。"
    alternatives: tuple[str, ...] = ("先决定默认值再规范化，可能导致纯空白绕过默认值回退。",)
    open_questions: tuple[str, ...] = ()
    if feedback is not None and feedback.failure_type == "root_cause_conflict":
        claim = "默认值应在规范化之后决定，空值和纯空白值均应回退。"
        alternatives = ()
        feedback_refs = tuple(
            ref for check in feedback.checks for ref in check.evidence_refs
        )
        evidence = evidence + feedback_refs

    return RootCauseReport(
        case_id=case.case_id,
        base_commit=case.base_commit,
        version=version,
        status="ready",
        claim=claim,
        evidence_refs=evidence,
        repair_targets=("settings.py:resolve_theme",),
        preserve=("空配置回退到 system 主题。",),
        alternatives=alternatives,
        open_questions=open_questions,
        usage=Usage(tool_calls=1, duration_ms=15),
    )
