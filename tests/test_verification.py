import json
import unittest
from typing import Any

from vulnfixloop.contracts import (
    CheckResult,
    EvidenceRef,
    ExecutionRecord,
    PatchCandidate,
    RootCauseReport,
)
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import MemoryTracer
from vulnfixloop.verification import (
    ReviewComment,
    ReviewResult,
    SemanticReviewer,
    verify_candidate,
)


def _make_candidate(
    diff: str = "--- a/src/parser.c\n+++ b/src/parser.c\n@@ -10,1 +10,2 @@\n+if (len > cap) return -1;\n",
) -> PatchCandidate:
    return PatchCandidate(
        case_id="case-001",
        base_commit="deadbeef",
        root_cause_version=1,
        diff=diff,
    )


def _make_root_cause(
    repair_targets: tuple[str, ...] = ("src/parser.c:parse_header",),
) -> RootCauseReport:
    return RootCauseReport(
        case_id="case-001",
        base_commit="deadbeef",
        version=1,
        status="ready",
        claim="parse_header 缺少长度上界检查导致堆缓冲区溢出",
        evidence_refs=(
            EvidenceRef("ev-1", "source", "src/parser.c", "parse_header:42", "memcpy 未校验 len"),
        ),
        repair_targets=repair_targets,
        preserve=("保持合法空输入返回 0", "不得改变正常解析返回值"),
        alternatives=("私有替代假设：不应传给 reviewer",),
    )


def _rec(
    patch_id: str,
    stage: str,
    status: str = "ok",
    reason_code: str = "none",
    check_id: str | None = None,
    detail: str = "ok",
    returncode: int | None = 0,
    duration_ms: int = 10,
    log_ref: str = "log#0",
) -> ExecutionRecord:
    return ExecutionRecord(
        patch_id=patch_id,
        stage=stage,  # type: ignore[arg-type]
        status=status,  # type: ignore[arg-type]
        reason_code=reason_code,  # type: ignore[arg-type]
        check_id=check_id or f"check-{stage}",
        returncode=returncode,
        duration_ms=duration_ms,
        log_ref=log_ref,
        detail=detail,
    )


def _make_fake_client(
    content_or_exc: str | Exception,
    *,
    tracer: MemoryTracer | None = None,
    captured_payloads: list[dict[str, Any]] | None = None,
) -> OpenAICompatibleClient:
    def fake_post(
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        del url, headers, timeout_s
        if captured_payloads is not None:
            captured_payloads.append(payload)
        if isinstance(content_or_exc, Exception):
            raise content_or_exc
        return {
            "model": payload["model"],
            "choices": [{"message": {"content": content_or_exc}}],
            "usage": {"prompt_tokens": 120, "completion_tokens": 45},
        }

    config = LLMConfig(
        api_base="https://fake.local/v1",
        api_key="sk-test",
        model="fake-reviewer-model",
    )
    return OpenAICompatibleClient(config, tracer=tracer, post_fn=fake_post)


class VerificationRuleJudgeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.candidate = _make_candidate()
        self.pid = self.candidate.patch_id
        self.root_cause = _make_root_cause()

    def test_empty_records_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            verify_candidate(self.candidate, ())

    def test_development_rejects_private_variants(self) -> None:
        records = (_rec(self.pid, "repro"), _rec(self.pid, "variant"))
        with self.assertRaisesRegex(ValueError, "开发期"):
            verify_candidate(self.candidate, records, scope="development")

    def test_mismatched_patch_id_raises_value_error(self) -> None:
        records = (
            _rec(self.pid, "apply"),
            _rec("wrong-patch-id", "build"),
        )
        with self.assertRaises(ValueError):
            verify_candidate(self.candidate, records)

    def test_ten_rule_combinations(self) -> None:
        cases = [
            (
                "apply_failed",
                (_rec(self.pid, "apply", "error", "apply_failed", detail="git apply 冲突", returncode=1),),
                "inconclusive",
                "inconclusive",
                "candidate_failed",
                "fail",
            ),
            (
                "build_failed",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build", "error", "build_failed", detail="编译失败", returncode=2),
                ),
                "inconclusive",
                "inconclusive",
                "candidate_failed",
                "fail",
            ),
            (
                "timeout",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(self.pid, "repro", "timeout", "timeout", detail="执行超时", returncode=None),
                ),
                "inconclusive",
                "inconclusive",
                "infra_error",
                "inconclusive",
            ),
            (
                "infra_error",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build", "error", "infra_error", detail="docker 守护进程异常", returncode=125),
                ),
                "inconclusive",
                "inconclusive",
                "infra_error",
                "inconclusive",
            ),
            (
                "missing_observation",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(
                        self.pid,
                        "repro",
                        "error",
                        "missing_observation",
                        detail="缺少 sanitizer 观测日志",
                        returncode=1,
                    ),
                ),
                "inconclusive",
                "inconclusive",
                "infra_error",
                "inconclusive",
            ),
            (
                "sanitizer_triggered",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(
                        self.pid,
                        "repro",
                        "error",
                        "sanitizer_triggered",
                        detail="ASAN heap-buffer-overflow in decode_other",
                        returncode=1,
                    ),
                ),
                "repro",
                "inconclusive",
                "root_cause_conflict",
                "fail",
            ),
            (
                "root_cause_mismatch",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(
                        self.pid,
                        "repro",
                        "error",
                        "root_cause_mismatch",
                        detail="根因与崩溃栈不符",
                        returncode=1,
                    ),
                ),
                "repro",
                "inconclusive",
                "root_cause_conflict",
                "fail",
            ),
            (
                "test_failed",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(self.pid, "repro", detail="PoC 已阻断"),
                    _rec(
                        self.pid,
                        "functional",
                        "error",
                        "test_failed",
                        detail="单元测试 test_empty_input 失败",
                        returncode=1,
                    ),
                ),
                "blocked",
                "fail",
                "candidate_failed",
                "fail",
            ),
            (
                "no_functional_records",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(self.pid, "repro", detail="PoC 已阻断"),
                ),
                "blocked",
                "inconclusive",
                "none",
                "pass",
            ),
            (
                "all_ok",
                (
                    _rec(self.pid, "apply"),
                    _rec(self.pid, "build"),
                    _rec(self.pid, "repro", detail="PoC 已阻断"),
                    _rec(self.pid, "functional", detail="功能测试全通过"),
                ),
                "blocked",
                "pass",
                "none",
                "pass",
            ),
        ]

        for name, records, exp_sec, exp_reg, exp_fail, last_check_result in cases:
            with self.subTest(case=name):
                report = verify_candidate(self.candidate, records)
                self.assertEqual(report.case_id, self.candidate.case_id)
                self.assertEqual(report.patch_id, self.pid)
                self.assertEqual(report.security_verdict, exp_sec)
                self.assertEqual(report.regression_status, exp_reg)
                self.assertEqual(report.failure_type, exp_fail)
                self.assertEqual(report.checks[-1].result, last_check_result)

    def test_missing_security_records_maps_to_infra_error(self) -> None:
        records = (
            _rec(self.pid, "apply"),
            _rec(self.pid, "build"),
            _rec(self.pid, "functional"),
        )
        report = verify_candidate(self.candidate, records)
        self.assertEqual(report.security_verdict, "inconclusive")
        self.assertEqual(report.regression_status, "pass")
        self.assertEqual(report.failure_type, "infra_error")

    def test_security_and_regression_orthogonality_and_final_scope(self) -> None:
        # PoC 通过但功能回归失败：安全为 blocked，回归为 fail
        repro_ok_func_fail = (
            _rec(self.pid, "apply"),
            _rec(self.pid, "build"),
            _rec(self.pid, "repro", detail="PoC 已阻断"),
            _rec(self.pid, "functional", "error", "test_failed", detail="回归失败", returncode=1),
        )
        report1 = verify_candidate(self.candidate, repro_ok_func_fail, "development")
        self.assertEqual(report1.scope, "development")
        self.assertEqual(report1.security_verdict, "blocked")
        self.assertEqual(report1.regression_status, "fail")
        self.assertEqual(report1.failure_type, "candidate_failed")

        # PoC 仍崩但功能测试全过：安全为 repro，回归为 pass
        repro_fail_func_ok = (
            _rec(self.pid, "apply"),
            _rec(self.pid, "build"),
            _rec(
                self.pid,
                "repro",
                "error",
                "sanitizer_triggered",
                detail="ASAN in parse_header",
                returncode=1,
            ),
            _rec(self.pid, "functional", detail="功能测试通过"),
        )
        report2 = verify_candidate(
            self.candidate,
            repro_fail_func_ok,
            "development",
            root_cause=self.root_cause,
            prior_repro_failures=0,
        )
        self.assertEqual(report2.security_verdict, "repro")
        self.assertEqual(report2.regression_status, "pass")
        self.assertEqual(report2.failure_type, "candidate_failed")

        # final scope 下私有 variant 失败：透传 scope="final"，安全判 repro，回归仍为 pass
        variant_fail = (
            _rec(self.pid, "apply"),
            _rec(self.pid, "build"),
            _rec(self.pid, "repro", detail="原 PoC 阻断"),
            _rec(
                self.pid,
                "variant",
                "error",
                "sanitizer_triggered",
                check_id="variant-01",
                detail="变体触发 ASAN in parse_header",
                returncode=1,
            ),
            _rec(self.pid, "functional", detail="回归通过"),
        )
        report3 = verify_candidate(self.candidate, variant_fail, "final")
        self.assertEqual(report3.scope, "final")
        self.assertEqual(report3.security_verdict, "repro")
        self.assertEqual(report3.regression_status, "pass")
        self.assertEqual(report3.failure_type, "root_cause_conflict")

    def test_repro_routing_all_boundaries(self) -> None:
        base = (_rec(self.pid, "apply"), _rec(self.pid, "build"))
        same_target_symbol = (
            *base,
            _rec(
                self.pid,
                "repro",
                "error",
                "sanitizer_triggered",
                detail="ASAN heap-buffer-overflow in PARSE_HEADER at line 48",
                returncode=1,
            ),
        )
        same_target_file = (
            *base,
            _rec(
                self.pid,
                "repro",
                "error",
                "sanitizer_triggered",
                detail="ASAN crash at src/parser.c:55",
                returncode=1,
            ),
        )
        shifted_target = (
            *base,
            _rec(
                self.pid,
                "repro",
                "error",
                "sanitizer_triggered",
                detail="ASAN crash in decode_body at src/body.c:99",
                returncode=1,
            ),
        )

        # 1) 同目标首次失败（按符号或文件名命中）-> candidate_failed
        r_symbol = verify_candidate(
            self.candidate,
            same_target_symbol,
            root_cause=self.root_cause,
            prior_repro_failures=0,
        )
        r_file = verify_candidate(
            self.candidate,
            same_target_file,
            root_cause=self.root_cause,
            prior_repro_failures=0,
        )
        self.assertEqual(r_symbol.failure_type, "candidate_failed")
        self.assertEqual(r_file.failure_type, "candidate_failed")

        # 2) 同目标连续第 2 次失败（prior_repro_failures >= 1）-> root_cause_conflict
        r_repeat = verify_candidate(
            self.candidate,
            same_target_symbol,
            root_cause=self.root_cause,
            prior_repro_failures=1,
        )
        self.assertEqual(r_repeat.failure_type, "root_cause_conflict")

        # 3) 崩溃移位到新文件/函数 -> root_cause_conflict
        r_shifted = verify_candidate(
            self.candidate,
            shifted_target,
            root_cause=self.root_cause,
            prior_repro_failures=0,
        )
        self.assertEqual(r_shifted.failure_type, "root_cause_conflict")

        # 4) 无 root_cause 或空 repair_targets -> root_cause_conflict
        r_no_rc = verify_candidate(
            self.candidate,
            same_target_symbol,
            root_cause=None,
            prior_repro_failures=0,
        )
        r_empty_targets = verify_candidate(
            self.candidate,
            same_target_symbol,
            root_cause=_make_root_cause(repair_targets=()),
            prior_repro_failures=0,
        )
        self.assertEqual(r_no_rc.failure_type, "root_cause_conflict")
        self.assertEqual(r_empty_targets.failure_type, "root_cause_conflict")

        # 5) 显式 reviewer_dispute=True -> root_cause_conflict
        r_dispute_flag = verify_candidate(
            self.candidate,
            same_target_symbol,
            root_cause=self.root_cause,
            prior_repro_failures=0,
            reviewer_dispute=True,
        )
        self.assertEqual(r_dispute_flag.failure_type, "root_cause_conflict")


class SemanticReviewerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.candidate = _make_candidate()
        self.pid = self.candidate.patch_id
        self.root_cause = _make_root_cause()
        self.all_ok_records = (
            _rec(self.pid, "apply"),
            _rec(self.pid, "build"),
            _rec(self.pid, "repro", check_id="orig-poc", detail="PoC 已阻断"),
            _rec(self.pid, "functional", check_id="unit-tests", detail="功能测试全通过"),
        )

    def test_disabled_reviewer_makes_zero_llm_calls(self) -> None:
        payloads: list[dict[str, Any]] = []
        tracer = MemoryTracer(run_id="r-disabled", case_id="case-001")
        client = _make_fake_client("{}", tracer=tracer, captured_payloads=payloads)
        reviewer = SemanticReviewer(client, tracer=tracer)

        report = verify_candidate(
            self.candidate,
            self.all_ok_records,
            root_cause=self.root_cause,
            enable_reviewer=False,
            reviewer=reviewer,
        )
        self.assertEqual(report.failure_type, "none")
        self.assertEqual(len(payloads), 0)
        self.assertEqual(tracer.events, [])

    def test_reviewer_skipped_on_infra_apply_and_build_failures(self) -> None:
        payloads: list[dict[str, Any]] = []
        client = _make_fake_client("{}", captured_payloads=payloads)
        reviewer = SemanticReviewer(client)

        for records in [
            (_rec(self.pid, "apply", "error", "apply_failed", detail="apply 失败", returncode=1),),
            (
                _rec(self.pid, "apply"),
                _rec(self.pid, "build", "error", "build_failed", detail="build 失败", returncode=2),
            ),
            (
                _rec(self.pid, "apply"),
                _rec(self.pid, "build", "error", "infra_error", detail="环境错误", returncode=125),
            ),
            (
                _rec(self.pid, "apply"),
                _rec(self.pid, "build"),
                _rec(self.pid, "functional"),
            ),
        ]:
            verify_candidate(
                self.candidate,
                records,
                root_cause=self.root_cause,
                enable_reviewer=True,
                reviewer=reviewer,
            )
        self.assertEqual(len(payloads), 0)

    def test_patch_issue_downgrades_pass_to_candidate_failed(self) -> None:
        tracer = MemoryTracer(run_id="r-patch-issue", case_id="case-001")
        response_json = json.dumps(
            {
                "summary": "补丁硬编码了 PoC 长度常量",
                "comments": [
                    {
                        "category": "patch_issue",
                        "evidence_ref": "src/parser.c:11",
                        "detail": "仅拒绝固定长度 1024，未检查通用整数溢出边界",
                    }
                ],
            },
            ensure_ascii=False,
        )
        client = _make_fake_client(response_json, tracer=tracer)
        reviewer = SemanticReviewer(client, tracer=tracer)

        report = verify_candidate(
            self.candidate,
            self.all_ok_records,
            root_cause=self.root_cause,
            enable_reviewer=True,
            reviewer=reviewer,
        )
        self.assertEqual(report.security_verdict, "blocked")
        self.assertEqual(report.regression_status, "pass")
        self.assertEqual(report.failure_type, "candidate_failed")
        self.assertIn("整数溢出边界", report.detail)
        self.assertEqual(len(report.checks), 5)
        self.assertEqual(report.checks[-1].check_id, "reviewer-01-patch_issue")
        self.assertEqual(report.checks[-1].result, "fail")
        self.assertEqual(report.checks[-1].evidence_refs[0].artifact_ref, "src/parser.c:11")

        span_events = [evt for evt in tracer.events if evt["type"] == "span"]
        self.assertEqual([evt["name"] for evt in span_events], ["verification.reviewer"])
        self.assertEqual(span_events[0]["output"]["categories"], ["patch_issue"])
        self.assertFalse(span_events[0]["output"]["degraded"])

    def test_root_cause_dispute_escalates_pass_and_first_same_target_repro(self) -> None:
        response_fenced = (
            "```json\n"
            + json.dumps(
                {
                    "summary": "补丁仅掩盖崩溃症状",
                    "comments": [
                        {
                            "category": "root_cause_dispute",
                            "evidence_ref": "orig-poc",
                            "detail": "未恢复上游长度不变量，仅在下游截断输入",
                        }
                    ],
                },
                ensure_ascii=False,
            )
            + "\n```"
        )
        tracer = MemoryTracer(run_id="r-dispute", case_id="case-001")
        client = _make_fake_client(response_fenced, tracer=tracer)
        reviewer = SemanticReviewer(client, tracer=tracer)

        # 场景 A：规则裁判原本放行（blocked + pass），Reviewer 质疑根因 -> root_cause_conflict，且不篡改安全/回归结论
        report_pass = verify_candidate(
            self.candidate,
            self.all_ok_records,
            root_cause=self.root_cause,
            enable_reviewer=True,
            reviewer=reviewer,
        )
        self.assertEqual(report_pass.security_verdict, "blocked")
        self.assertEqual(report_pass.regression_status, "pass")
        self.assertEqual(report_pass.failure_type, "root_cause_conflict")
        self.assertEqual(report_pass.checks[-1].check_id, "reviewer-01-root_cause_dispute")
        self.assertEqual(report_pass.checks[-1].result, "fail")
        self.assertEqual(report_pass.checks[-1].evidence_refs[0].kind, "execution")

        # 场景 B：repro 首次崩在原目标内（原本 candidate_failed），Reviewer 质疑根因 -> 升格 root_cause_conflict
        same_target_repro = (
            _rec(self.pid, "apply"),
            _rec(self.pid, "build"),
            _rec(
                self.pid,
                "repro",
                "error",
                "sanitizer_triggered",
                check_id="orig-poc",
                detail="ASAN crash in parse_header at src/parser.c:42",
                returncode=1,
            ),
        )
        report_repro = verify_candidate(
            self.candidate,
            same_target_repro,
            root_cause=self.root_cause,
            prior_repro_failures=0,
            enable_reviewer=True,
            reviewer=reviewer,
        )
        self.assertEqual(report_repro.security_verdict, "repro")
        self.assertEqual(report_repro.regression_status, "inconclusive")
        self.assertEqual(report_repro.failure_type, "root_cause_conflict")
        self.assertEqual(len(report_repro.checks), 4)

    def test_advisory_only_does_not_block_pass(self) -> None:
        tracer = MemoryTracer(run_id="r-advisory", case_id="case-001")
        response_json = json.dumps(
            {
                "summary": "建议补充注释说明不变量",
                "comments": [
                    {
                        "category": "advisory",
                        "evidence_ref": "src/parser.c:11",
                        "detail": "建议补充边界说明注释",
                    }
                ],
            },
            ensure_ascii=False,
        )
        client = _make_fake_client(response_json, tracer=tracer)
        reviewer = SemanticReviewer(client, tracer=tracer)

        report = verify_candidate(
            self.candidate,
            self.all_ok_records,
            root_cause=self.root_cause,
            enable_reviewer=True,
            reviewer=reviewer,
        )
        self.assertEqual(report.security_verdict, "blocked")
        self.assertEqual(report.regression_status, "pass")
        self.assertEqual(report.failure_type, "none")
        self.assertEqual(len(report.checks), 5)
        self.assertEqual(report.checks[-1].check_id, "reviewer-01-advisory")
        self.assertEqual(report.checks[-1].result, "pass")

    def test_malformed_json_and_llm_error_degrade_safely_to_advisory(self) -> None:
        bad_outputs: list[str | Exception] = [
            "这不是合法 JSON",
            json.dumps({"summary": "缺少 comments 字段"}),
            json.dumps(
                {
                    "summary": "非法分类",
                    "comments": [
                        {"category": "unknown_type", "evidence_ref": "a.c:1", "detail": "x"}
                    ],
                }
            ),
            RuntimeError("upstream 503"),
        ]

        for idx, bad in enumerate(bad_outputs):
            with self.subTest(case=idx):
                tracer = MemoryTracer(run_id=f"r-bad-{idx}", case_id="case-001")
                client = _make_fake_client(bad, tracer=tracer)
                reviewer = SemanticReviewer(client, tracer=tracer)

                report = verify_candidate(
                    self.candidate,
                    self.all_ok_records,
                    root_cause=self.root_cause,
                    enable_reviewer=True,
                    reviewer=reviewer,
                )
                self.assertEqual(report.security_verdict, "blocked")
                self.assertEqual(report.regression_status, "pass")
                self.assertEqual(report.failure_type, "none")
                self.assertEqual(report.checks[-1].check_id, "reviewer-01-advisory")
                self.assertEqual(report.checks[-1].result, "pass")
                self.assertEqual(report.reviewer_status, "degraded")
                self.assertGreater(report.reviewer_usage.duration_ms, 0)
                self.assertEqual(report.reviewer_usage.prompt_tokens, 0 if isinstance(bad, Exception) else 120)

                span_events = [evt for evt in tracer.events if evt["type"] == "span"]
                self.assertEqual(len(span_events), 1)
                self.assertTrue(span_events[0]["output"]["degraded"])

    def test_reviewer_enforces_strict_scope_input_boundary(self) -> None:
        payloads: list[dict[str, Any]] = []
        tracer = MemoryTracer(run_id="r-scope", case_id="case-001")
        client = _make_fake_client(
            json.dumps({"summary": "ok", "comments": []}),
            tracer=tracer,
            captured_payloads=payloads,
        )
        reviewer = SemanticReviewer(client, tracer=tracer)

        checks = (
            CheckResult("orig-poc", "repro", "pass", (), "原 PoC 通过"),
            CheckResult("private-variant-01", "variant", "fail", (), "私有变体 SECRET_VARIANT_PAYLOAD 触发"),
            CheckResult("unit-tests", "functional", "pass", (), "功能测试通过"),
        )

        # development scope 严禁透传 variant 检查和 root_cause 之外字段
        dev_result = reviewer.review(self.candidate, self.root_cause, checks, scope="development")
        self.assertIsInstance(dev_result, ReviewResult)
        self.assertEqual(dev_result.comments, ())
        self.assertEqual(dev_result.usage.prompt_tokens, 120)
        self.assertEqual(dev_result.usage.completion_tokens, 45)

        dev_user_content = payloads[0]["messages"][1]["content"]
        self.assertNotIn("SECRET_VARIANT_PAYLOAD", dev_user_content)
        self.assertNotIn("private-variant-01", dev_user_content)
        self.assertNotIn("私有替代假设", dev_user_content)
        dev_parsed = json.loads(dev_user_content)
        self.assertEqual(
            set(dev_parsed["root_cause"].keys()),
            {"claim", "repair_targets", "preserve"},
        )
        self.assertEqual(
            [item["check_id"] for item in dev_parsed["checks"]],
            ["orig-poc", "unit-tests"],
        )

        # final scope 允许透传 variant 检查
        reviewer.review(self.candidate, self.root_cause, checks, scope="final")
        final_parsed = json.loads(payloads[1]["messages"][1]["content"])
        self.assertEqual(
            [item["check_id"] for item in final_parsed["checks"]],
            ["orig-poc", "private-variant-01", "unit-tests"],
        )


if __name__ == "__main__":
    unittest.main()
