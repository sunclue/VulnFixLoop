from .contracts import CaseInput, RootCauseReport, VerifyReport


def analyze(
    case: CaseInput, feedback: VerifyReport | None, version: int
) -> RootCauseReport:
    evidence = case.observations
    if not evidence:
        return RootCauseReport(
            case.case_id, case.base_commit, version, "needs_evidence",
            "缺少关于默认主题行为的观测。", (), (), (),
        )

    claim = "配置读取后需要去除主题值两端的空白。"
    if feedback is not None and feedback.failure_type == "root_cause_conflict":
        claim = "默认值应在规范化之后决定，空值和纯空白值均应回退。"
        evidence += feedback.evidence_refs

    return RootCauseReport(
        case_id=case.case_id,
        base_commit=case.base_commit,
        version=version,
        status="ready",
        claim=claim,
        evidence_refs=evidence,
        repair_targets=("settings.py:resolve_theme",),
        preserve=("空配置回退到 system 主题。",),
    )
