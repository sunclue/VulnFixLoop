from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
import re
from time import perf_counter
from typing import Any, Literal

from .contracts import (
    CheckResult,
    CheckStatus,
    EvidenceRef,
    ExecutionRecord,
    FailureType,
    PatchCandidate,
    RegressionCoverage,
    RegressionStatus,
    RegressionTestSuite,
    RootCauseReport,
    SecurityVerdict,
    Usage,
    VerifyReport,
    VerifyScope,
)
from .llm import OpenAICompatibleClient
from .observability import NoopTracer, Tracer

INFRA_REASONS = {"infra_error", "missing_observation", "timeout"}

ReviewCategory = Literal["patch_issue", "root_cause_dispute", "advisory"]
_VALID_REVIEW_CATEGORIES: frozenset[str] = frozenset(
    {"patch_issue", "root_cause_dispute", "advisory"}
)
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)
_MAX_DIFF_CHARS = 16_000
_MAX_DETAIL_CHARS = 1_500


@dataclass(frozen=True)
class ReviewComment:
    category: ReviewCategory
    evidence_ref: str
    detail: str


@dataclass(frozen=True)
class ReviewResult:
    comments: tuple[ReviewComment, ...]
    usage: Usage
    summary: str
    degraded: bool = False


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}...(truncated)"


def _filter_checks_for_scope(
    checks: tuple[CheckResult, ...],
    scope: VerifyScope,
) -> tuple[CheckResult, ...]:
    if scope == "development":
        return tuple(check for check in checks if check.stage != "variant")
    return checks


def _extract_json_text(content: str) -> str:
    stripped = content.strip()
    match = _JSON_FENCE_RE.search(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _parse_review_payload(content: str) -> tuple[str, tuple[ReviewComment, ...]]:
    json_text = _extract_json_text(content)
    if not json_text:
        raise ValueError("模型返回为空")
    data = json.loads(json_text)
    if not isinstance(data, dict):
        raise ValueError("审查输出顶层必须为 JSON 对象")

    raw_comments = data.get("comments")
    if not isinstance(raw_comments, list):
        raise ValueError("审查输出缺少 comments 列表")

    comments: list[ReviewComment] = []
    for idx, item in enumerate(raw_comments, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"comments[{idx - 1}] 必须为 JSON 对象")
        category = item.get("category")
        if not isinstance(category, str) or category not in _VALID_REVIEW_CATEGORIES:
            raise ValueError(f"comments[{idx - 1}] 包含非法 category: {category!r}")
        detail = item.get("detail")
        if not isinstance(detail, str) or not detail.strip():
            raise ValueError(f"comments[{idx - 1}] 缺少有效的 detail")
        raw_ref = item.get("evidence_ref")
        if raw_ref is None:
            evidence_ref = "candidate.diff"
        elif isinstance(raw_ref, str):
            evidence_ref = raw_ref.strip() or "candidate.diff"
        else:
            raise ValueError(f"comments[{idx - 1}] 的 evidence_ref 必须为字符串")
        comments.append(
            ReviewComment(
                category=category,  # type: ignore[arg-type]
                evidence_ref=evidence_ref,
                detail=detail.strip(),
            )
        )

    raw_summary = data.get("summary")
    if raw_summary is None:
        summary = comments[0].detail if comments else "语义审查未发现阻断性问题。"
    elif isinstance(raw_summary, str):
        summary = raw_summary.strip() or (
            comments[0].detail if comments else "语义审查未发现阻断性问题。"
        )
    else:
        raise ValueError("审查输出 summary 必须为字符串")

    return summary, tuple(comments)


class SemanticReviewer:
    """独立语义审查器（可选消融开关），严格按 scope 隔离输入并安全降级异常。"""

    _SYSTEM_PROMPT = (
        "You are an independent semantic security patch reviewer for VulnFixLoop.\n"
        "Review ONLY the provided candidate diff, root cause constraints (claim, repair_targets, preserve), "
        "and allowed execution check summaries.\n"
        "Classify each concrete finding into exactly one category:\n"
        '- "patch_issue": patch hardcodes PoC constants, misses boundary/edge cases, breaks preserve constraints, '
        "or is an incomplete fix within the stated root cause.\n"
        '- "root_cause_dispute": patch merely suppresses crash symptoms without restoring the underlying invariant, '
        "or contradicts the root cause claim/specification.\n"
        '- "advisory": non-blocking warning or verification reminder.\n'
        "Respond strictly with a JSON object matching:\n"
        '{"summary": "<brief summary>", "comments": [{"category": "patch_issue|root_cause_dispute|advisory", '
        '"evidence_ref": "<file:line or check_id>", "detail": "<specific finding>"}]}'
    )

    def __init__(
        self,
        client: OpenAICompatibleClient,
        *,
        tracer: Tracer | None = None,
    ):
        self.client = client
        self.tracer = tracer or NoopTracer()

    def _build_messages(
        self,
        candidate: PatchCandidate,
        root_cause: RootCauseReport | None,
        allowed_checks: tuple[CheckResult, ...],
        scope: VerifyScope,
    ) -> list[dict[str, str]]:
        root_cause_payload: dict[str, Any] | None = None
        if root_cause is not None:
            root_cause_payload = {
                "claim": root_cause.claim,
                "repair_targets": list(root_cause.repair_targets),
                "preserve": list(root_cause.preserve),
            }
        checks_payload = [
            {
                "check_id": check.check_id,
                "stage": check.stage,
                "result": check.result,
                "detail": _truncate(check.detail, _MAX_DETAIL_CHARS),
            }
            for check in allowed_checks
        ]
        user_payload = {
            "scope": scope,
            "root_cause": root_cause_payload,
            "candidate_diff": _truncate(candidate.diff, _MAX_DIFF_CHARS),
            "checks": checks_payload,
        }
        return [
            {"role": "system", "content": self._SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(user_payload, ensure_ascii=False, indent=2),
            },
        ]

    def review(
        self,
        candidate: PatchCandidate,
        root_cause: RootCauseReport | None,
        checks: tuple[CheckResult, ...],
        scope: VerifyScope = "development",
    ) -> ReviewResult:
        allowed_checks = _filter_checks_for_scope(checks, scope)
        messages = self._build_messages(candidate, root_cause, allowed_checks, scope)
        span_input = {
            "case_id": candidate.case_id,
            "patch_id": candidate.patch_id,
            "scope": scope,
            "check_count": len(allowed_checks),
        }
        with self.tracer.span(
            "verification.reviewer", input_data=span_input, as_type="evaluator"
        ) as span:
            usage = Usage()
            started = perf_counter()
            try:
                response = self.client.chat(
                    messages,
                    name="verification.reviewer.generate",
                    response_format={"type": "json_object"},
                    metadata={
                        "case_id": candidate.case_id,
                        "patch_id": candidate.patch_id,
                        "scope": scope,
                    },
                )
                usage = response.usage
                summary, comments = _parse_review_payload(response.content)
                result = ReviewResult(comments=comments, usage=usage, summary=summary)
            except Exception as exc:
                if not usage.duration_ms:
                    usage = replace(usage, duration_ms=max(1, int((perf_counter() - started) * 1000)))
                detail = f"语义 Reviewer 调用或解析异常，已安全降级为 advisory：{exc}"
                result = ReviewResult(
                    comments=(
                        ReviewComment(
                            category="advisory",
                            evidence_ref="reviewer",
                            detail=detail,
                        ),
                    ),
                    usage=usage,
                    summary=detail,
                    degraded=True,
                )
            span_output: dict[str, Any] = {
                "comment_count": len(result.comments),
                "categories": [comment.category for comment in result.comments],
                "degraded": result.degraded,
            }
            if self.tracer.capture_content:
                span_output["summary"] = result.summary
                span_output["comments"] = [asdict(comment) for comment in result.comments]
            span.set_output(span_output)
            return result


def execution_result(record: ExecutionRecord) -> CheckStatus:
    if record.status == "timeout" or record.reason_code in INFRA_REASONS:
        return "inconclusive"
    return "pass" if record.status == "ok" else "fail"


def _record_to_check(index: int, record: ExecutionRecord) -> CheckResult:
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
        result=execution_result(record),
        evidence_refs=(evidence,),
        detail=record.detail,
    )


def _review_comment_to_check(
    index: int,
    comment: ReviewComment,
    existing_check_ids: frozenset[str],
) -> CheckResult:
    result: CheckStatus = "pass" if comment.category == "advisory" else "fail"
    evidence_kind = (
        "execution" if comment.evidence_ref in existing_check_ids else "source"
    )
    evidence = EvidenceRef(
        evidence_id=f"review-{index:02d}-{comment.category}",
        kind=evidence_kind,
        artifact_ref=comment.evidence_ref,
        locator=comment.category,
        summary=comment.detail,
    )
    return CheckResult(
        check_id=f"reviewer-{index:02d}-{comment.category}",
        stage="repro",
        result=result,
        evidence_refs=(evidence,),
        detail=f"[{comment.category}] {comment.detail}",
    )


def _matches_repair_targets(detail: str, root_cause: RootCauseReport | None) -> bool:
    """判断失败崩溃摘要是否仍落在当前根因的 repair_targets 文件或符号范围内。"""
    if root_cause is None or not root_cause.repair_targets:
        return False
    lowered = detail.lower()
    for target in root_cause.repair_targets:
        cleaned = target.strip().lower()
        if not cleaned:
            continue
        if cleaned in lowered:
            return True
        if ":" in cleaned:
            file_part, symbol_part = cleaned.split(":", 1)
            if file_part and file_part in lowered:
                return True
            if symbol_part and symbol_part in lowered:
                return True
    return False


def _assess_regression(
    records: tuple[ExecutionRecord, ...], suite: RegressionTestSuite,
) -> tuple[tuple[ExecutionRecord, ...], RegressionCoverage]:
    planned = set(suite.planned_ids)
    counts = Counter(record.check_id for record in records if record.stage == "functional")
    tests = {test.test_id: test for test in suite.tests}
    unique = {key for key in planned if counts[key] == 1}
    judged = []
    passed = 0
    for record in records:
        if record.stage == "functional":
            test = tests.get(record.check_id)
            if record.check_id not in unique:
                record = replace(record, status="error", reason_code="missing_observation",
                                 detail="功能检查 ID 重复或未在计划中")
            elif test and test.expected_stdout is not None and record.status == "ok":
                expected = sha256(test.expected_stdout.encode()).hexdigest()
                if not record.stdout_sha256:
                    record = replace(record, status="error", reason_code="missing_observation",
                                     detail="缺少功能检查标准输出摘要")
                elif expected != record.stdout_sha256:
                    record = replace(
                        record, status="error", reason_code="test_failed",
                        detail=f"{test.adapter_id}({test.input_value!r}) 预期 stdout "
                               f"{test.expected_stdout[:256]!r}，实际记录 {record.detail}",
                    )
            passed += execution_result(record) == "pass"
        judged.append(record)
    uncovered = suite.uncovered_requirements
    required = len(suite.requirements)
    coverage = RegressionCoverage(
        suite.suite_id, suite.suite_version, suite.planned_ids,
        tuple(sorted(planned - counts.keys())),
        tuple(sorted(key for key, count in counts.items() if count > 1)),
        tuple(sorted(counts.keys() - planned)), uncovered,
        (required - len(uncovered)) / required if required else None,
        len(unique) / len(planned) if planned else None,
        passed / len(unique) if unique else None,
    )
    return tuple(judged), coverage


def verify_candidate(
    candidate: PatchCandidate,
    records: tuple[ExecutionRecord, ...],
    scope: VerifyScope = "development",
    *,
    root_cause: RootCauseReport | None = None,
    prior_repro_failures: int = 0,
    reviewer_dispute: bool = False,
    enable_reviewer: bool = False,
    reviewer: SemanticReviewer | None = None,
    regression_suite: RegressionTestSuite | None = None,
) -> VerifyReport:
    if not records:
        raise ValueError("执行记录为空")
    for record in records:
        if scope == "development" and record.stage == "variant":
            raise ValueError("开发期禁止使用私有变体验证记录")
        if record.patch_id != candidate.patch_id:
            raise ValueError("执行记录与候选补丁不匹配")

    coverage = None
    if regression_suite:
        if scope != "development" or (
            regression_suite.case_id, regression_suite.base_commit, regression_suite.root_cause_version
        ) != (candidate.case_id, candidate.base_commit, candidate.root_cause_version):
            raise ValueError("开发期回归套件与验证范围或候选不匹配")
        records, coverage = _assess_regression(records, regression_suite)
    checks = tuple(_record_to_check(idx, rec) for idx, rec in enumerate(records, start=1))

    infra_record = next(
        (rec for rec in records if rec.status == "timeout" or rec.reason_code in INFRA_REASONS),
        None,
    )
    if infra_record is not None:
        security: SecurityVerdict = "inconclusive"
        if coverage and infra_record.stage == "functional":
            repro = [record for record in records if record.stage == "repro"]
            if repro and all(execution_result(record) != "inconclusive" for record in repro):
                security = "blocked" if all(record.status == "ok" for record in repro) else "repro"
        return VerifyReport(
            case_id=candidate.case_id,
            patch_id=candidate.patch_id,
            scope=scope,
            security_verdict=security,
            regression_status="inconclusive",
            failure_type="infra_error",
            checks=checks,
            detail=infra_record.detail,
            regression_coverage=coverage,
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
            regression_coverage=coverage,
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
    elif coverage and (coverage.uncovered or coverage.missing):
        regression_status = "inconclusive"
    else:
        regression_status = "pass"

    failure_type: FailureType
    detail: str
    root_conflict = next(
        (rec for rec in records if rec.reason_code == "root_cause_mismatch"),
        None,
    )
    if root_conflict is not None:
        failure_type = "root_cause_conflict"
        detail = root_conflict.detail
    elif security_verdict == "repro":
        failed = next(rec for rec in security_records if rec.status != "ok")
        still_same_target = _matches_repair_targets(failed.detail, root_cause)
        if still_same_target and prior_repro_failures == 0 and not reviewer_dispute:
            failure_type = "candidate_failed"
        else:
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
        detail = (
            "必测行为未覆盖或计划检查未执行"
            if coverage and regression_status == "inconclusive" else records[-1].detail
        )

    review_result = None
    if enable_reviewer and reviewer is not None and failure_type != "infra_error":
        review_result = reviewer.review(candidate, root_cause, checks, scope)
        if review_result.comments:
            existing_check_ids = frozenset(check.check_id for check in checks)
            review_checks = tuple(
                _review_comment_to_check(idx, comment, existing_check_ids)
                for idx, comment in enumerate(review_result.comments, start=1)
            )
            checks = (*checks, *review_checks)

            dispute = next(
                (
                    comment
                    for comment in review_result.comments
                    if comment.category == "root_cause_dispute"
                ),
                None,
            )
            patch_issue = next(
                (
                    comment
                    for comment in review_result.comments
                    if comment.category == "patch_issue"
                ),
                None,
            )
            if dispute is not None:
                original_failure = failure_type
                failure_type = "root_cause_conflict"
                if original_failure == "none":
                    detail = dispute.detail
                else:
                    detail = f"{detail}；语义审查质疑根因：{dispute.detail}"
            elif patch_issue is not None and failure_type == "none":
                failure_type = "candidate_failed"
                detail = patch_issue.detail

    return VerifyReport(
        case_id=candidate.case_id,
        patch_id=candidate.patch_id,
        scope=scope,
        security_verdict=security_verdict,
        regression_status=regression_status,
        failure_type=failure_type,
        checks=checks,
        detail=detail,
        reviewer_status=(
            "skipped" if review_result is None else "degraded" if review_result.degraded else "completed"
        ),
        reviewer_usage=review_result.usage if review_result is not None else Usage(),
        regression_coverage=coverage,
    )
