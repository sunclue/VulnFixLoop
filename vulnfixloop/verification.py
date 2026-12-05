from .contracts import (
    CheckResult,
    CheckStatus,
    EvidenceRef,
    ExecutionRecord,
    FailureType,
    PatchCandidate,
    RegressionStatus,
    SecurityVerdict,
    VerifyReport,
    VerifyScope,
)

INFRA_REASONS = {"infra_error", "missing_observation", "timeout"}


def _record_to_check(index: int, record: ExecutionRecord) -> CheckResult:
    result: CheckStatus
    if record.status == "timeout" or record.reason_code in INFRA_REASONS:
        result = "inconclusive"
    elif record.status == "ok":
        result = "pass"
    else:
        result = "fail"
    evidence = EvidenceRef(
        evidence_id=f"exec-{index:02d}-{record.stage}",
        kind="execution",
        artifact_ref=record.log_ref,
        locator=record.stage,
        summary=record.detail,
    )
    return CheckResult(
        check_id=record.check_id,
        stage=record.stage,
        result=result,
        evidence_refs=(evidence,),
        detail=record.detail,
    )


def verify_candidate(
    candidate: PatchCandidate,
    records: tuple[ExecutionRecord, ...],
    scope: VerifyScope = "development",
) -> VerifyReport:
    if not records:
        raise ValueError("执行记录为空")
    for record in records:
        if record.patch_id != candidate.patch_id:
            raise ValueError("执行记录与候选补丁不匹配")

    checks = tuple(_record_to_check(idx, rec) for idx, rec in enumerate(records, start=1))

    infra_record = next(
        (rec for rec in records if rec.status == "timeout" or rec.reason_code in INFRA_REASONS),
        None,
    )
    if infra_record is not None:
        return VerifyReport(
            case_id=candidate.case_id,
            patch_id=candidate.patch_id,
            scope=scope,
            security_verdict="inconclusive",
            regression_status="inconclusive",
            failure_type="infra_error",
            checks=checks,
            detail=infra_record.detail,
        )

    build_or_apply_fail = next(
        (rec for rec in records if rec.stage in ("apply", "build") and rec.status != "ok"),
        None,
    )
    if build_or_apply_fail is not None:
        return VerifyReport(
            case_id=candidate.case_id,
            patch_id=candidate.patch_id,
            scope=scope,
            security_verdict="inconclusive",
            regression_status="inconclusive",
            failure_type="candidate_failed",
            checks=checks,
            detail=build_or_apply_fail.detail,
        )

    security_records = tuple(rec for rec in records if rec.stage in ("repro", "variant"))
    security_verdict: SecurityVerdict
    if not security_records:
        security_verdict = "inconclusive"
    elif any(rec.status != "ok" for rec in security_records):
        security_verdict = "repro"
    else:
        security_verdict = "blocked"

    functional_records = tuple(rec for rec in records if rec.stage == "functional")
    regression_status: RegressionStatus
    if not functional_records:
        regression_status = "inconclusive"
    elif any(rec.status != "ok" for rec in functional_records):
        regression_status = "fail"
    else:
        regression_status = "pass"

    failure_type: FailureType
    detail: str
    root_conflict = next(
        (rec for rec in records if rec.reason_code == "root_cause_mismatch"),
        None,
    )
    if root_conflict is not None or security_verdict == "repro":
        failed = root_conflict or next(rec for rec in security_records if rec.status != "ok")
        failure_type = "root_cause_conflict"
        detail = failed.detail
    elif regression_status == "fail":
        failed = next(rec for rec in functional_records if rec.status != "ok")
        failure_type = "candidate_failed"
        detail = failed.detail
    elif security_verdict == "inconclusive":
        failure_type = "infra_error"
        detail = "缺少有效的安全验证执行记录。"
    else:
        failure_type = "none"
        detail = records[-1].detail

    return VerifyReport(
        case_id=candidate.case_id,
        patch_id=candidate.patch_id,
        scope=scope,
        security_verdict=security_verdict,
        regression_status=regression_status,
        failure_type=failure_type,
        checks=checks,
        detail=detail,
    )
