import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.contracts import (
    Budget,
    CaseInput,
    CheckResult,
    EvidenceRef,
    ExecutionRecord,
    PatchCandidate,
    VerifyReport,
)
from vulnfixloop.diagnosis import DiagnosisConfig, LLMDiagnosis, SubAgentResult
from vulnfixloop.graph import build_graph
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import MemoryTracer
from vulnfixloop.verification import verify_candidate


def _create_c_git_repo(root: Path) -> str:
    (root / "include").mkdir()
    (root / "src").mkdir()
    (root / "tests").mkdir()

    (root / "include" / "parser.h").write_text(
        "#ifndef PARSER_H\n"
        "#define PARSER_H\n"
        "#define MAX_ITEMS 1024\n"
        "int parse_count(int n);\n"
        "int process_batch(int raw_n);\n"
        "#endif\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "src" / "parser.c").write_text(
        '#include "parser.h"\n'
        "\n"
        "int parse_count(int n) {\n"
        "    if (n < 0) {\n"
        "        return -1;\n"
        "    }\n"
        "    return n;\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "src" / "caller.c").write_text(
        '#include "parser.h"\n'
        "\n"
        "int process_batch(int raw_n) {\n"
        "    /* Caller relies on parse_count to enforce all bounds. */\n"
        "    int count = parse_count(raw_n);\n"
        "    if (count < 0) {\n"
        "        return -1;\n"
        "    }\n"
        "    return count;\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "tests" / "test_parser.c").write_text(
        '#include "parser.h"\n'
        "#include <assert.h>\n"
        "\n"
        "int main(void) {\n"
        "    /* n == 0 is a valid empty batch and must return 0. */\n"
        "    assert(parse_count(0) == 0);\n"
        "    assert(parse_count(-5) == -1);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )

    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "baseline"], cwd=root, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def _git_porcelain(root: Path) -> str:
    return subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()


def _make_fake_client(
    responses: list[str],
    *,
    tracer: MemoryTracer | None = None,
    recorded_messages: list[list[dict[str, str]]] | None = None,
    prompt_tokens: int = 80,
    completion_tokens: int = 20,
) -> OpenAICompatibleClient:
    queue = list(responses)

    def fake_post(url, headers, payload, timeout_s):
        del url, headers, timeout_s
        if recorded_messages is not None:
            recorded_messages.append(list(payload["messages"]))
        if not queue:
            raise AssertionError("fake LLM 响应队列已空")
        content = queue.pop(0)
        return {
            "model": payload["model"],
            "choices": [{"message": {"content": content}}],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
            },
        }

    return OpenAICompatibleClient(
        LLMConfig(api_base="https://api.example.com/v1", api_key="sk-test", model="gpt-test"),
        tracer=tracer,
        post_fn=fake_post,
    )


def _sample_case(
    root: Path,
    commit: str,
    *,
    observation_refs: tuple[EvidenceRef, ...] | None = None,
) -> CaseInput:
    obs = (
        (
            EvidenceRef(
                "obs-01",
                "observation",
                "san.log",
                "src/parser.c:7",
                "ASAN heap-buffer-overflow when n=999999 in parse_count",
            ),
        )
        if observation_refs is None
        else observation_refs
    )
    return CaseInput(
        case_id="demo-c-001",
        base_commit=commit,
        description="parse_count 未限制上界，超大 n 触发后续缓冲区堆溢出。",
        snapshot_ref=str(root),
        lang="c",
        sanitizer="address",
        work_dir="/workspace/demo",
        observation_refs=obs,
        baseline_reproduced=True,
    )


class LLMDiagnosisTest(unittest.TestCase):
    def test_happy_path_readonly_exploration_ready_report_and_usage(self):
        tracer = MemoryTracer()
        recorded: list[list[dict[str, str]]] = []
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            self.assertEqual(_git_porcelain(root), "")
            case = _sample_case(root, commit)

            step1_tools = json.dumps(
                {
                    "action": "tool_calls",
                    "thought": "先列出仓库文件并定位 parse_count 定义。",
                    "calls": [
                        {"tool": "list_files", "args": {"subdir": "src", "max_entries": 50}},
                        {"tool": "search_code", "args": {"pattern": "parse_count", "path_glob": "src/*"}},
                    ],
                },
                ensure_ascii=False,
            )
            step2_read = json.dumps(
                {
                    "action": "tool_calls",
                    "thought": "读取 parser.c 和 parser.h 确认上界常量与缺失校验。",
                    "calls": [
                        {"tool": "read_file", "args": {"path": "src/parser.c", "start_line": 1, "end_line": 20}},
                        {"tool": "read_file", "args": {"path": "include/parser.h", "start_line": 1, "end_line": 20}},
                    ],
                },
                ensure_ascii=False,
            )
            step3_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 仅拦截了负数输入，未校验 n <= MAX_ITEMS 上界，导致超大计数流入下游缓冲区分配。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-src-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "parse_count 缺少上界检查",
                        },
                        {
                            "evidence_id": "ev-src-2",
                            "kind": "source",
                            "artifact_ref": commit,
                            "locator": "include/parser.h:3",
                            "summary": "头文件定义了 MAX_ITEMS 1024",
                        },
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["n == 0 时返回 0，负数仍返回 -1。"],
                    "alternatives": ["也可在调用方增加防卫检查，但核心责任在 parse_count。"],
                    "open_questions": [],
                },
                ensure_ascii=False,
            )

            client = _make_fake_client(
                [step1_tools, step2_read, f"```json\n{step3_final}\n```"],
                tracer=tracer,
                recorded_messages=recorded,
            )
            diagnosis = LLMDiagnosis(client, tracer=tracer)
            report = diagnosis(case, None, 1, Budget())

            self.assertEqual(report.case_id, case.case_id)
            self.assertEqual(report.base_commit, commit)
            self.assertEqual(report.version, 1)
            self.assertEqual(report.status, "ready")
            self.assertIn("MAX_ITEMS", report.claim)
            self.assertEqual(report.repair_targets, ("src/parser.c:parse_count",))
            self.assertEqual(report.preserve, ("n == 0 时返回 0，负数仍返回 -1。",))
            self.assertEqual(len(report.evidence_refs), 2)

            # 校验所有 source 引用均对应仓库内真实文件
            for ref in report.evidence_refs:
                if ref.kind == "source":
                    rel = ref.locator.split(":", 1)[0] if ref.artifact_ref == commit else ref.artifact_ref
                    self.assertTrue((root / rel).is_file())

            # 4 次只读工具调用（list_files + search_code + 2 * read_file）和 3 次 LLM 调用
            self.assertEqual(report.usage.tool_calls, 4)
            self.assertEqual(report.usage.prompt_tokens, 240)
            self.assertEqual(report.usage.completion_tokens, 60)
            self.assertGreater(report.usage.duration_ms, 0)

            # 验证工具结果真实注入到后续消息
            self.assertIn("MAX_ITEMS 1024", recorded[2][-1]["content"])

            span_names = [evt["name"] for evt in tracer.events if evt["type"] == "span"]
            self.assertIn("diagnosis.analyze", span_names)
            self.assertIn("tool.list_files", span_names)
            self.assertIn("tool.search_code", span_names)
            self.assertIn("tool.read_file", span_names)

            # 只读不变性：执行后仓库零改动
            self.assertEqual(_git_porcelain(root), "")

    def test_on_demand_subagents_and_ablation_switch_and_budget_guard(self):
        # 1) enable_subagents=True：按需派发 code_structure 与 spec_and_tests
        tracer = MemoryTracer()
        recorded: list[list[dict[str, str]]] = []
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)

            lead_read = json.dumps(
                {
                    "action": "tool_calls",
                    "thought": "先读目标函数。",
                    "calls": [{"tool": "read_file", "args": {"path": "src/parser.c", "start_line": 1, "end_line": 20}}],
                }
            )
            lead_dispatch = json.dumps(
                {
                    "action": "dispatch_subagents",
                    "thought": "需核查调用方责任归属以及 n==0 合法边界约定。",
                    "requests": [
                        {
                            "question_id": "q-struct",
                            "role": "code_structure",
                            "question": "确认调用方 process_batch 是否承担上界检查责任",
                            "targets": ["src/caller.c", "src/parser.c"],
                        },
                        {
                            "question_id": "q-spec",
                            "role": "spec_and_tests",
                            "question": "确认测试对 n == 0 与负数的既有行为约束",
                            "targets": ["tests/test_parser.c"],
                        },
                    ],
                }
            )
            sub_cs_tool = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [
                        {"tool": "search_code", "args": {"pattern": "parse_count", "path_glob": "src/*"}},
                        {"tool": "read_file", "args": {"path": "src/caller.c", "start_line": 1, "end_line": 20}},
                    ],
                }
            )
            sub_cs_final = json.dumps(
                {
                    "action": "final",
                    "findings": "process_batch 注释明确将全部边界校验交由 parse_count 负责。",
                    "evidence_refs": [
                        {
                            "evidence_id": "sub-cs-1",
                            "kind": "source",
                            "artifact_ref": "src/caller.c",
                            "locator": "3-10",
                            "summary": "process_batch 直接依赖 parse_count 做边界校验",
                        }
                    ],
                    "gaps": [],
                }
            )
            sub_st_tool = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [
                        {"tool": "read_file", "args": {"path": "tests/test_parser.c", "start_line": 1, "end_line": 20}}
                    ],
                }
            )
            sub_st_final = json.dumps(
                {
                    "action": "final",
                    "findings": "tests/test_parser.c 断言 parse_count(0) == 0 且负数返回 -1。",
                    "evidence_refs": [
                        {
                            "evidence_id": "sub-st-1",
                            "kind": "spec",
                            "artifact_ref": "tests/test_parser.c",
                            "locator": "5-7",
                            "summary": "单测断言 parse_count(0) == 0",
                        }
                    ],
                    "gaps": [],
                }
            )
            lead_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 承担全部边界检查责任却缺失 n <= MAX_ITEMS 上界校验。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-lead-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "parse_count 仅检查 n < 0",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 必须返回 0，负数返回 -1。"],
                }
            )

            client = _make_fake_client(
                [lead_read, lead_dispatch, sub_cs_tool, sub_cs_final, sub_st_tool, sub_st_final, lead_final],
                tracer=tracer,
                recorded_messages=recorded,
            )
            diagnosis = LLMDiagnosis(
                client,
                config=DiagnosisConfig(enable_subagents=True, max_lead_steps=4, subagent_max_tool_calls=3),
                tracer=tracer,
            )
            report = diagnosis(case, None, 1, Budget())

            self.assertEqual(report.status, "ready")
            # Lead 1 tool + code_structure 2 tools + spec_and_tests 1 tool = 4 tools
            self.assertEqual(report.usage.tool_calls, 4)
            # 共 7 次 LLM 调用（Lead 3 + sub_cs 2 + sub_st 2）
            self.assertEqual(report.usage.prompt_tokens, 7 * 80)
            self.assertEqual(report.usage.completion_tokens, 7 * 20)

            # 独立短会话验证：subAgent 首轮仅含 [system, user] 两条消息
            self.assertEqual(len(recorded[2]), 2)
            self.assertEqual(len(recorded[4]), 2)

            # subAgent 验证通过的证据被合并进最终报告
            ev_ids = {ref.evidence_id for ref in report.evidence_refs}
            self.assertIn("ev-lead-1", ev_ids)
            self.assertIn("sub-cs-1", ev_ids)
            self.assertIn("sub-st-1", ev_ids)

            span_names = [evt["name"] for evt in tracer.events if evt["type"] == "span"]
            self.assertIn("diagnosis.subagent.code_structure", span_names)
            self.assertIn("diagnosis.subagent.spec_and_tests", span_names)
            self.assertEqual(_git_porcelain(root), "")

            # SubAgentResult 数据契约实例化校验
            sample_sub = SubAgentResult("q1", "code_structure", "ok", (), (), report.usage)
            self.assertEqual(sample_sub.role, "code_structure")

        # 2) enable_subagents=False 消融开关：跳过派发，绝不产生 subagent span
        tracer_off = MemoryTracer()
        recorded_off: list[list[dict[str, str]]] = []
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)

            lead_try_dispatch = json.dumps(
                {
                    "action": "dispatch_subagents",
                    "requests": [
                        {
                            "question_id": "q-1",
                            "role": "code_structure",
                            "question": "检查调用方",
                            "targets": ["src/caller.c"],
                        }
                    ],
                }
            )
            lead_direct_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少 n <= MAX_ITEMS 上界检查。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "缺少上界校验",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                }
            )

            diagnosis_off = LLMDiagnosis(
                _make_fake_client([lead_try_dispatch, lead_direct_final], tracer=tracer_off, recorded_messages=recorded_off),
                config=DiagnosisConfig(enable_subagents=False),
                tracer=tracer_off,
            )
            report_off = diagnosis_off(case, None, 1, Budget())

            self.assertEqual(report_off.status, "ready")
            self.assertEqual(report_off.usage.tool_calls, 0)
            self.assertIn("enable_subagents=False", recorded_off[1][-1]["content"])
            span_names_off = [evt["name"] for evt in tracer_off.events if evt["type"] == "span"]
            self.assertFalse(any(name.startswith("diagnosis.subagent.") for name in span_names_off))

        # 3) 预算只控制 loop 次数，即使剩余 1 次 loop 也可正常派发 subAgent
        tracer_loop1 = MemoryTracer()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)

            sub_quick_final = json.dumps(
                {
                    "action": "final",
                    "findings": "确认由 parse_count 负责校验。",
                    "evidence_refs": [
                        {
                            "evidence_id": "sub-l1-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "parse_count 缺少上界检查",
                        }
                    ],
                    "gaps": [],
                },
                ensure_ascii=False,
            )
            diagnosis_loop1 = LLMDiagnosis(
                _make_fake_client([lead_try_dispatch, sub_quick_final, lead_direct_final], tracer=tracer_loop1),
                config=DiagnosisConfig(enable_subagents=True),
                tracer=tracer_loop1,
            )
            report_loop1 = diagnosis_loop1(case, None, 1, Budget(max_loops=1))

            self.assertEqual(report_loop1.status, "ready")
            span_names_loop1 = [evt["name"] for evt in tracer_loop1.events if evt["type"] == "span"]
            self.assertIn("diagnosis.subagent.code_structure", span_names_loop1)

    def test_four_handoff_gates_downgrade_invalid_ready_to_needs_evidence(self):
        base_valid = {
            "action": "final",
            "status": "ready",
            "claim": "parse_count 缺少上界校验。",
            "evidence_refs": [
                {
                    "evidence_id": "ev-1",
                    "kind": "source",
                    "artifact_ref": "src/parser.c",
                    "locator": "3-8",
                    "summary": "无上界检查",
                }
            ],
            "repair_targets": ["src/parser.c:parse_count"],
            "preserve": ["parse_count(0) 返回 0。"],
        }

        cases = [
            ("empty_claim", {**base_valid, "claim": "   "}, "claim"),
            ("empty_evidence", {**base_valid, "evidence_refs": []}, "evidence_refs"),
            (
                "hallucinated_source_evidence",
                {
                    **base_valid,
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-bad",
                            "kind": "source",
                            "artifact_ref": "src/nonexistent.c",
                            "locator": "1-10",
                            "summary": "编造文件",
                        }
                    ],
                },
                "evidence_refs",
            ),
            (
                "out_of_range_source_line",
                {
                    **base_valid,
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-oob",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "1-999",
                            "summary": "行号越界",
                        }
                    ],
                },
                "evidence_refs",
            ),
            (
                "nonexistent_repair_target",
                {**base_valid, "repair_targets": ["src/ghost.c:parse_count"]},
                "repair_targets",
            ),
            ("empty_preserve", {**base_valid, "preserve": []}, "preserve"),
        ]

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)

            for name, payload, expected_keyword in cases:
                with self.subTest(gate=name):
                    diagnosis = LLMDiagnosis(_make_fake_client([json.dumps(payload, ensure_ascii=False)]))
                    report = diagnosis(case, None, 1, Budget())
                    self.assertEqual(report.status, "needs_evidence")
                    self.assertTrue(report.open_questions)
                    self.assertTrue(
                        any(expected_keyword in q for q in report.open_questions),
                        f"expected {expected_keyword!r} in {report.open_questions}",
                    )
            self.assertEqual(_git_porcelain(root), "")

    def test_root_cause_conflict_feedback_injection_and_evidence_merge(self):
        recorded: list[list[dict[str, str]]] = []
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)

            conflict_ref = EvidenceRef(
                evidence_id="exec-03-repro",
                kind="execution",
                artifact_ref="runs/attempt-01/repro.log",
                locator="repro",
                summary="ASAN crash shifted to process_batch at src/caller.c:5 when raw_n=INT_MAX",
            )
            feedback = VerifyReport(
                case_id=case.case_id,
                patch_id="patch-v1-deadbeef",
                scope="development",
                security_verdict="repro",
                regression_status="pass",
                failure_type="root_cause_conflict",
                checks=(
                    CheckResult(
                        check_id="orig-poc",
                        stage="repro",
                        result="fail",
                        evidence_refs=(conflict_ref,),
                        detail="修复 parse_count 后仍在 process_batch 触发整数溢出",
                    ),
                ),
                detail="修复 parse_count 后仍在 process_batch 触发整数溢出",
            )

            v2_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "除 parse_count 缺少上界检查外，process_batch 在接收超大 raw_n 时也未拦截溢出边界。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-v2-caller",
                            "kind": "source",
                            "artifact_ref": "src/caller.c",
                            "locator": "3-10",
                            "summary": "process_batch 直接透传 raw_n",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count", "src/caller.c:process_batch"],
                    "preserve": ["parse_count(0) 返回 0，有效正数 <= MAX_ITEMS 正常通过。"],
                },
                ensure_ascii=False,
            )

            diagnosis = LLMDiagnosis(_make_fake_client([v2_final], recorded_messages=recorded))
            report = diagnosis(case, feedback, 2, Budget())

            self.assertEqual(report.version, 2)
            self.assertEqual(report.status, "ready")
            self.assertIn("process_batch", report.claim)

            # 冲突反馈已显式注入初始 prompt
            initial_user_prompt = recorded[0][1]["content"]
            self.assertIn("root_cause_conflict", initial_user_prompt)
            self.assertIn("exec-03-repro", initial_user_prompt)
            self.assertIn("process_batch", initial_user_prompt)

            # 冲突证据已合并进最终 evidence_refs
            ev_ids = {ref.evidence_id for ref in report.evidence_refs}
            self.assertIn("ev-v2-caller", ev_ids)
            self.assertIn("exec-03-repro", ev_ids)
            self.assertEqual(_git_porcelain(root), "")

    def test_missing_observation_format_failure_and_readonly_tool_guard(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)

            # 1) 无基线观测且模型诚实返回 needs_evidence
            no_obs_case = _sample_case(root, commit, observation_refs=())
            recorded_no_obs: list[list[dict[str, str]]] = []
            honest_reply = json.dumps(
                {
                    "action": "final",
                    "status": "needs_evidence",
                    "claim": "",
                    "evidence_refs": [],
                    "repair_targets": [],
                    "preserve": [],
                    "open_questions": ["缺少基线崩溃观测日志，无法确认实际触发点。"],
                },
                ensure_ascii=False,
            )
            diag_no_obs = LLMDiagnosis(_make_fake_client([honest_reply], recorded_messages=recorded_no_obs))
            rep_no_obs = diag_no_obs(no_obs_case, None, 1, Budget())
            self.assertEqual(rep_no_obs.status, "needs_evidence")
            self.assertIn("无基线运行观测", recorded_no_obs[0][1]["content"])
            self.assertEqual(rep_no_obs.open_questions, ("缺少基线崩溃观测日志，无法确认实际触发点。",))

            # 2) 格式持续无效：按 max_format_retries 重试一次后诚实返回 needs_evidence
            normal_case = _sample_case(root, commit)
            diag_bad_fmt = LLMDiagnosis(
                _make_fake_client(["not valid json", "still not json"]),
                config=DiagnosisConfig(max_format_retries=1),
            )
            rep_bad_fmt = diag_bad_fmt(normal_case, None, 1, Budget())
            self.assertEqual(rep_bad_fmt.status, "needs_evidence")
            self.assertEqual(rep_bad_fmt.usage.prompt_tokens, 160)
            self.assertTrue(any("格式" in q for q in rep_bad_fmt.open_questions))

            # 3) 拒绝非法/写工具并保证仓库只读不变性
            recorded_guard: list[list[dict[str, str]]] = []
            try_write = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [{"tool": "write_file", "args": {"path": "src/parser.c", "content": "hacked"}}],
                }
            )
            valid_after_reject = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少上界检查。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "无上界校验",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                },
                ensure_ascii=False,
            )
            diag_guard = LLMDiagnosis(
                _make_fake_client([try_write, valid_after_reject], recorded_messages=recorded_guard)
            )
            rep_guard = diag_guard(normal_case, None, 1, Budget())
            self.assertEqual(rep_guard.status, "ready")
            self.assertEqual(rep_guard.usage.tool_calls, 0)
            self.assertIn("拒绝工具 `write_file`", recorded_guard[1][-1]["content"])
            self.assertEqual(_git_porcelain(root), "")

    def test_step_exhaustion_subagent_micro_budget_and_graph_integration(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)

            # 1) 探索达到 max_lead_steps 上限仍未提交 final -> 诚实返回 needs_evidence
            only_tool = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [{"tool": "list_files", "args": {"subdir": "src"}}],
                }
            )
            diag_exhaust = LLMDiagnosis(
                _make_fake_client([only_tool, only_tool]),
                config=DiagnosisConfig(max_lead_steps=2),
            )
            rep_exhaust = diag_exhaust(case, None, 1, Budget())
            self.assertEqual(rep_exhaust.status, "needs_evidence")
            self.assertEqual(rep_exhaust.usage.tool_calls, 1)
            self.assertTrue(any("上限" in q for q in rep_exhaust.open_questions))

            # 2) subAgent 微预算硬限制：请求 4 次工具但 subagent_max_tool_calls=2，仅执行 2 次
            lead_dispatch = json.dumps(
                {
                    "action": "dispatch_subagents",
                    "requests": [
                        {
                            "question_id": "q-cap",
                            "role": "code_structure",
                            "question": "检查多个文件",
                            "targets": ["src/parser.c"],
                        }
                    ],
                }
            )
            sub_over_request = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [
                        {"tool": "list_files", "args": {"subdir": "src"}},
                        {"tool": "read_file", "args": {"path": "src/parser.c", "start_line": 1, "end_line": 10}},
                        {"tool": "read_file", "args": {"path": "src/caller.c", "start_line": 1, "end_line": 10}},
                        {"tool": "read_file", "args": {"path": "include/parser.h", "start_line": 1, "end_line": 10}},
                    ],
                }
            )
            sub_final = json.dumps(
                {
                    "action": "final",
                    "findings": "已在微预算内读完核心文件。",
                    "evidence_refs": [
                        {
                            "evidence_id": "sub-cap-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "parse_count 仅校验下界",
                        }
                    ],
                    "gaps": [],
                }
            )
            lead_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少上界校验 n <= MAX_ITEMS。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-cap-1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "缺少上界检查",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                }
            )
            diag_cap = LLMDiagnosis(
                _make_fake_client([lead_dispatch, sub_over_request, sub_final, lead_final]),
                config=DiagnosisConfig(enable_subagents=True, subagent_max_tool_calls=2),
            )
            rep_cap = diag_cap(case, None, 1, Budget())
            self.assertEqual(rep_cap.status, "ready")
            self.assertEqual(rep_cap.usage.tool_calls, 2)

            # 3) 与 build_graph 端到端集成（含 root_cause_conflict 退回至 v2）
            v1_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少上界检查。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-g1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "parse_count 无上界检查",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                }
            )
            v2_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 与 process_batch 均需检查上界边界。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-g2",
                            "kind": "source",
                            "artifact_ref": "src/caller.c",
                            "locator": "3-10",
                            "summary": "process_batch 直接透传未校验输入",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count", "src/caller.c:process_batch"],
                    "preserve": ["parse_count(0) 返回 0。"],
                }
            )
            graph_diag = LLMDiagnosis(_make_fake_client([v1_final, v2_final]))

            def fake_patcher(c, rc, fb, b):
                del fb, b
                return PatchCandidate(
                    case_id=c.case_id,
                    base_commit=c.base_commit,
                    root_cause_version=rc.version,
                    diff=f"--- a/src/parser.c\n+++ b/src/parser.c\n@@ -1 +1 @@\n-v{rc.version}\n+fixed{rc.version}\n",
                )

            def fake_check(c, cand, attempt):
                del c
                base = (
                    ExecutionRecord(cand.patch_id, "apply", "ok", "none", "apply", 0, 5, "l#0", "ok"),
                    ExecutionRecord(cand.patch_id, "build", "ok", "none", "build", 0, 10, "l#1", "ok"),
                )
                if attempt == 1:
                    return (
                        *base,
                        ExecutionRecord(
                            cand.patch_id,
                            "repro",
                            "error",
                            "sanitizer_triggered",
                            "orig-poc",
                            1,
                            10,
                            "l#2",
                            "ASAN crash shifted to process_batch at src/caller.c:5",
                        ),
                    )
                return (
                    *base,
                    ExecutionRecord(cand.patch_id, "repro", "ok", "none", "orig-poc", 0, 10, "l#2", "blocked"),
                    ExecutionRecord(cand.patch_id, "functional", "ok", "none", "allow-zero", 0, 10, "l#3", "ok"),
                )

            graph = build_graph(lambda: case, graph_diag, fake_patcher, fake_check, verify_candidate)
            state = graph.invoke({"budget": Budget(max_loops=3)})
            self.assertEqual(state["status"], "passed")
            self.assertEqual([r.version for r in state["analyses"]], [1, 2])
            self.assertGreater(len(state["analyses"][1].evidence_refs), len(state["analyses"][0].evidence_refs))
            self.assertEqual(_git_porcelain(root), "")

    def test_diagnosis_forwards_model_timeout_and_recovers_on_timeout_error(self):
        from unittest.mock import patch

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)
            tracer = MemoryTracer(capture_content=True)
            recorded: list[list[dict[str, str]]] = []

            step1 = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [
                        {"tool": "search_code", "args": {"pattern": "parse_count", "timeout": 180}},
                    ],
                }
            )
            step2 = json.dumps(
                {
                    "action": "tool_calls",
                    "calls": [
                        {"tool": "search_code", "args": {"pattern": "parse_count", "timeout": 300}},
                    ],
                }
            )
            step3 = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少上界校验 n <= MAX_ITEMS。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-t1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "缺少上界校验",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                },
                ensure_ascii=False,
            )

            seen_timeouts: list[float] = []
            from vulnfixloop import diagnosis as diag_mod

            real_search = diag_mod.search_code

            def flaky_search(repo_root, pattern, path_glob="", max_hits=50, *, timeout=120.0, tracer=None):
                seen_timeouts.append(timeout)
                if len(seen_timeouts) == 1:
                    raise TimeoutError(f"search_code 执行超时（>{timeout:g}s）")
                return real_search(
                    repo_root, pattern, path_glob=path_glob, max_hits=max_hits, timeout=timeout, tracer=tracer
                )

            with patch("vulnfixloop.diagnosis.search_code", side_effect=flaky_search):
                diag = LLMDiagnosis(
                    _make_fake_client([step1, step2, step3], tracer=tracer, recorded_messages=recorded),
                    tracer=tracer,
                )
                report = diag(case, None, 1, Budget())

            self.assertEqual(report.status, "ready")
            self.assertEqual(seen_timeouts, [180.0, 300.0])
            self.assertIn("执行超时", recorded[1][-1]["content"])
            self.assertIn("args.timeout", recorded[1][-1]["content"])

    def test_public_behaviors_near_punctuation_mismatch_triggers_self_correction(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)
            recorded: list[list[dict[str, str]]] = []

            missing_period = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少上界校验 n <= MAX_ITEMS。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-p1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "缺少上界校验",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0"],
                },
                ensure_ascii=False,
            )
            exact_match = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "parse_count 缺少上界校验 n <= MAX_ITEMS。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-p1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "缺少上界校验",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                },
                ensure_ascii=False,
            )

            diag = LLMDiagnosis(
                _make_fake_client([missing_period, exact_match], recorded_messages=recorded),
                config=DiagnosisConfig(public_behaviors=("parse_count(0) 返回 0。",)),
            )
            report = diag(case, None, 1, Budget())

            self.assertEqual(report.status, "ready")
            self.assertEqual(report.preserve, ("parse_count(0) 返回 0。",))
            self.assertEqual(len(recorded), 2)
            self.assertIn("仅相差标点或空白", recorded[1][-1]["content"])

    def test_rediagnosis_receives_prior_analyses_and_failed_diffs_via_graph(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case = _sample_case(root, commit)
            recorded: list[list[dict[str, str]]] = []
            tracer = MemoryTracer()

            v1_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "旧假设：仅 parse_count 缺少上界检查。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-h1",
                            "kind": "source",
                            "artifact_ref": "src/parser.c",
                            "locator": "3-8",
                            "summary": "parse_count 未校验 MAX_ITEMS",
                        }
                    ],
                    "repair_targets": ["src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                },
                ensure_ascii=False,
            )
            v2_final = json.dumps(
                {
                    "action": "final",
                    "status": "ready",
                    "claim": "修正假设：process_batch 与 parse_count 均需校验上限。",
                    "evidence_refs": [
                        {
                            "evidence_id": "ev-h2",
                            "kind": "source",
                            "artifact_ref": "src/caller.c",
                            "locator": "1-6",
                            "summary": "process_batch 直接透传未校验计数",
                        }
                    ],
                    "repair_targets": ["src/caller.c:process_batch", "src/parser.c:parse_count"],
                    "preserve": ["parse_count(0) 返回 0。"],
                },
                ensure_ascii=False,
            )

            diag = LLMDiagnosis(
                _make_fake_client([v1_final, v2_final], tracer=tracer, recorded_messages=recorded),
                tracer=tracer,
            )
            v1_diff = "--- a/src/parser.c\n+++ b/src/parser.c\n@@ -4 +4 @@\n-    return n;\n+    return n > 10 ? -1 : n;\n"
            v2_diff = "--- a/src/caller.c\n+++ b/src/caller.c\n@@ -4 +4 @@\n-    return parse_count(n);\n+    return n > MAX_ITEMS ? -1 : parse_count(n);\n"

            def fake_patcher(c, rc, fb, b):
                del fb, b
                return PatchCandidate(
                    c.case_id,
                    c.base_commit,
                    rc.version,
                    v1_diff if rc.version == 1 else v2_diff,
                )

            def fake_check(c, cand, attempt):
                del c
                base = (
                    ExecutionRecord(cand.patch_id, "apply", "ok", "none", "git-apply", 0, 5, "l#0", "ok"),
                    ExecutionRecord(cand.patch_id, "build", "ok", "none", "secb-build", 0, 10, "l#1", "ok"),
                )
                if attempt == 1:
                    return (
                        *base,
                        ExecutionRecord(
                            cand.patch_id,
                            "repro",
                            "error",
                            "sanitizer_triggered",
                            "orig-poc",
                            1,
                            10,
                            "l#2",
                            "ASAN crash shifted to process_batch at src/caller.c:5",
                        ),
                    )
                return (
                    *base,
                    ExecutionRecord(cand.patch_id, "repro", "ok", "none", "orig-poc", 0, 10, "l#2", "blocked"),
                    ExecutionRecord(cand.patch_id, "functional", "ok", "none", "allow-zero", 0, 10, "l#3", "ok"),
                )

            graph = build_graph(lambda: case, diag, fake_patcher, fake_check, verify_candidate, tracer=tracer)
            state = graph.invoke({"budget": Budget(max_loops=3)})

            self.assertEqual(state["status"], "passed")
            self.assertEqual(len(recorded), 2)
            # v1 首次诊断无历史区块；v2 重诊断必须收到 v1 根因假设、证据与 attempt-01 失败 diff 及崩溃摘要
            self.assertNotIn("历史诊断与失败尝试上下文", recorded[0][1]["content"])
            v2_prompt = recorded[1][1]["content"]
            self.assertIn("历史诊断与失败尝试上下文", v2_prompt)
            self.assertIn("旧假设：仅 parse_count 缺少上界检查。", v2_prompt)
            self.assertIn("return n > 10 ? -1 : n;", v2_prompt)
            self.assertIn("process_batch at src/caller.c:5", v2_prompt)
            diag_spans = [e for e in tracer.events if e["name"] == "diagnosis.analyze"]
            self.assertEqual(diag_spans[0]["input"]["prior_analyses_count"], 0)
            self.assertEqual(diag_spans[1]["input"]["prior_analyses_count"], 1)
            self.assertEqual(diag_spans[1]["input"]["prior_rounds_count"], 1)


if __name__ == "__main__":
    unittest.main()
