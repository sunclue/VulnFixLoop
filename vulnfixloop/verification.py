from .contracts import ExecutionRecord, FailureType, PatchCandidate, VerifyReport


FAILURE_TYPES: dict[str, FailureType] = {
    "passed": "none",
    "regression": "candidate_failed",
    "conflict": "root_cause_conflict",
    "error": "infra_error",
}


def verify_candidate(
    candidate: PatchCandidate, record: ExecutionRecord
) -> VerifyReport:
    if record.patch_id != candidate.patch_id:
        raise ValueError("执行记录与候选补丁不匹配")
    return VerifyReport(
        case_id=candidate.case_id,
        patch_id=candidate.patch_id,
        failure_type=FAILURE_TYPES[record.status],
        check_id=record.check_id,
        evidence_refs=(record.evidence_ref,),
        detail=record.detail,
    )
