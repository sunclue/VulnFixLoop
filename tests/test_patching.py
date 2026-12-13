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
    RootCauseReport,
    VerifyReport,
)
from vulnfixloop.graph import build_graph
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import MemoryTracer
from vulnfixloop.patching import LLMPatcher, PatcherConfig, PatchGenerationError
from vulnfixloop.tools import check_patch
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
    (root / "tests" / "test_parser.c").write_text(
        "int main(void) { return 0; }\n",
        encoding="utf-8",
        newline="\n",
    )

    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "baseline"], cwd=root, check=True, capture_output=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()
    return commit


def _make_fake_client(
    responses: list[str],
    *,
    tracer: MemoryTracer | None = None,
    recorded_messages: list[list[dict[str, str]]] | None = None,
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
            "usage": {"prompt_tokens": 100, "completion_tokens": 25},
        }

    return OpenAICompatibleClient(
        LLMConfig(api_base="https://api.example.com/v1", api_key="sk-test", model="gpt-test"),
        tracer=tracer,
        post_fn=fake_post,
    )


def _sample_case_and_rc(
    root: Path,
    commit: str,
    *,
    repair_targets: tuple[str, ...] = ("src/parser.c:parse_count",),
    status: str = "ready",
) -> tuple[CaseInput, RootCauseReport]:
    case = CaseInput(
        case_id="demo-c-001",
        base_commit=commit,
        description="parse_count 未限制上界，超大 n 触发堆溢出。",
        snapshot_ref=str(root),
        lang="c",
        sanitizer="address",
        work_dir="/workspace/demo",
        observation_refs=(
            EvidenceRef("obs-01", "observation", "san.log", "src/parser.c:7", "heap overflow"),
        ),
        baseline_reproduced=True,
    )
    rc = RootCauseReport(
        case_id=case.case_id,
        base_commit=commit,
        version=1,
        status=status,  # type: ignore[arg-type]
        claim="parse_count 缺少上界校验，需限制 n <= MAX_ITEMS。",
        evidence_refs=(
            EvidenceRef("ev-01", "source", "src/parser.c", "parse_count", "无上界判断"),
        ),
        repair_targets=repair_targets,
        preserve=("n == 0 时应返回 0，不能拒绝空输入。",),
    )
    return case, rc


class LLMPatcherTest(unittest.TestCase):
    def test_happy_path_symbol_target_and_tracing(self):
        tracer = MemoryTracer()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case, rc = _sample_case_and_rc(root, commit, repair_targets=("src/parser.c:parse_count",))

            reply = json.dumps(
                {
                    "rationale": "增加 MAX_ITEMS 上界检查并保留 n==0 行为。",
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n        return -1;\n    }\n",
                            "new_block": "    if (n < 0 || n > MAX_ITEMS) {\n        return -1;\n    }\n",
                        }
                    ],
                },
                ensure_ascii=False,
            )
            client = _make_fake_client([f"```json\n{reply}\n```"], tracer=tracer)
            patcher = LLMPatcher(client, tracer=tracer)

            candidate = patcher(case, rc, (), Budget())
            self.assertEqual(candidate.case_id, case.case_id)
            self.assertEqual(candidate.base_commit, commit)
            self.assertEqual(candidate.root_cause_version, 1)
            self.assertIn("MAX_ITEMS", candidate.diff)
            self.assertTrue(check_patch(root, candidate.diff).ok)
            # 1 search_code + 1 read_file + 1 check_patch = 3 tool_calls
            self.assertEqual(candidate.usage.tool_calls, 3)
            self.assertEqual(candidate.usage.prompt_tokens, 100)
            self.assertEqual(candidate.usage.completion_tokens, 25)

            event_types = [(e["type"], e["name"]) for e in tracer.events]
            self.assertIn(("span", "patcher.propose"), event_types)
            self.assertIn(("generation", "patcher.generate"), event_types)
            self.assertIn(("span", "tool.check_patch"), event_types)

            # 原始仓库必须零改动
            status = subprocess.run(
                ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True, check=True
            )
            self.assertEqual(status.stdout.strip(), "")

    def test_line_range_and_plain_file_targets(self):
        for targets, expected_tools in [
            (("src/parser.c:3-7",), 2),  # 1 read_file + 1 check_patch
            (("src/parser.c",), 2),
        ]:
            with self.subTest(targets=targets), TemporaryDirectory() as tmp:
                root = Path(tmp)
                commit = _create_c_git_repo(root)
                case, rc = _sample_case_and_rc(root, commit, repair_targets=targets)
                reply = json.dumps(
                    {
                        "edits": [
                            {
                                "file": "src/parser.c",
                                "old_block": "    if (n < 0) {\n",
                                "new_block": "    if (n < 0 || n > MAX_ITEMS) {\n",
                            }
                        ]
                    }
                )
                patcher = LLMPatcher(_make_fake_client([reply]))
                candidate = patcher(case, rc, (), Budget())
                self.assertEqual(candidate.usage.tool_calls, expected_tools)
                self.assertTrue(check_patch(root, candidate.diff).ok)

    def test_need_files_extra_read_then_patch(self):
        recorded: list[list[dict[str, str]]] = []
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case, rc = _sample_case_and_rc(root, commit, repair_targets=("src/parser.c",))

            ask_header = json.dumps(
                {"need_files": [{"path": "include/parser.h", "start_line": 1, "end_line": 20}]}
            )
            valid_edit = json.dumps(
                {
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n",
                            "new_block": "    if (n < 0 || n > MAX_ITEMS) {\n",
                        }
                    ]
                }
            )
            patcher = LLMPatcher(_make_fake_client([ask_header, valid_edit], recorded_messages=recorded))
            candidate = patcher(case, rc, (), Budget())

            self.assertEqual(len(recorded), 2)
            self.assertIn("MAX_ITEMS 1024", recorded[1][-1]["content"])
            # 1 initial read + 1 extra read + 1 check_patch = 3
            self.assertEqual(candidate.usage.tool_calls, 3)
            self.assertEqual(candidate.usage.prompt_tokens, 200)

    def test_local_self_repair_on_bad_block_protected_path_and_duplicate_patch(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case, rc = _sample_case_and_rc(root, commit, repair_targets=("src/parser.c",))

            # 先生成一个合法补丁作为历史失败反馈中的已有 patch_id
            prev_reply = json.dumps(
                {
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n",
                            "new_block": "    if (n <= 0 || n > MAX_ITEMS) {\n",
                        }
                    ]
                }
            )
            first_cand = LLMPatcher(_make_fake_client([prev_reply]))(case, rc, (), Budget())
            prior_feedback = (
                VerifyReport(
                    case_id=case.case_id,
                    patch_id=first_cand.patch_id,
                    scope="development",
                    security_verdict="blocked",
                    regression_status="fail",
                    failure_type="candidate_failed",
                    checks=(
                        CheckResult(
                            check_id="allow-zero",
                            stage="functional",
                            result="fail",
                            evidence_refs=(),
                            detail="n == 0 被误拒",
                        ),
                    ),
                    detail="n == 0 被误拒",
                ),
            )

            # 依次触发：保护目录拦截 -> 重复 patch_id -> 第 3 次输出正确新补丁
            touch_test = json.dumps(
                {
                    "edits": [
                        {
                            "file": "tests/test_parser.c",
                            "old_block": "return 0;",
                            "new_block": "return 1;",
                        }
                    ]
                }
            )
            fixed_reply = json.dumps(
                {
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n",
                            "new_block": "    if (n < 0 || n > MAX_ITEMS) {\n",
                        }
                    ]
                }
            )
            recorded: list[list[dict[str, str]]] = []
            patcher = LLMPatcher(
                _make_fake_client([touch_test, prev_reply, fixed_reply], recorded_messages=recorded),
                config=PatcherConfig(max_local_retries=2),
            )
            second_cand = patcher(case, rc, prior_feedback, Budget())

            self.assertNotEqual(second_cand.patch_id, first_cand.patch_id)
            self.assertIn("allow-zero", recorded[0][1]["content"])
            self.assertIn("禁止修改测试或评测目录", recorded[1][-1]["content"])
            self.assertIn("重复", recorded[2][-1]["content"])
            self.assertTrue(check_patch(root, second_cand.diff).ok)

    def test_guards_and_retry_exhaustion_raise_structured_errors(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case, rc_not_ready = _sample_case_and_rc(root, commit, status="needs_evidence")

            patcher = LLMPatcher(_make_fake_client([]))
            with self.assertRaises(ValueError):
                patcher(case, rc_not_ready, (), Budget())

            _, rc_ready = _sample_case_and_rc(root, commit, repair_targets=("src/parser.c",))
            bad_client = _make_fake_client(["not json", "still not json"])
            failing_patcher = LLMPatcher(bad_client, config=PatcherConfig(max_local_retries=1))
            with self.assertRaises(PatchGenerationError) as ctx:
                failing_patcher(case, rc_ready, (), Budget())
            self.assertEqual(len(ctx.exception.errors), 2)
            self.assertEqual(ctx.exception.usage.prompt_tokens, 200)

    def test_end_to_end_integration_with_langgraph_and_isolated_sessions(self):
        recorded: list[list[dict[str, str]]] = []
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case, rc = _sample_case_and_rc(root, commit, repair_targets=("src/parser.c:parse_count",))

            # 第 1 轮候选误把 n == 0 拒绝（触发回归）；第 2 轮新会话看到反馈后改为 n < 0 || n > MAX_ITEMS
            round1_reply = json.dumps(
                {
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n",
                            "new_block": "    if (n <= 0 || n > MAX_ITEMS) {\n",
                        }
                    ]
                }
            )
            round2_reply = json.dumps(
                {
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n",
                            "new_block": "    if (n < 0 || n > MAX_ITEMS) {\n",
                        }
                    ]
                }
            )
            patcher = LLMPatcher(
                _make_fake_client([round1_reply, round2_reply], recorded_messages=recorded)
            )

            def fake_check(c, cand, attempt):
                base = (
                    ExecutionRecord(cand.patch_id, "apply", "ok", "none", "apply", 0, 5, "l#0", "ok"),
                    ExecutionRecord(cand.patch_id, "build", "ok", "none", "build", 0, 20, "l#1", "ok"),
                    ExecutionRecord(cand.patch_id, "repro", "ok", "none", "orig-poc", 0, 10, "l#2", "blocked"),
                )
                if attempt == 1:
                    return (
                        *base,
                        ExecutionRecord(
                            cand.patch_id,
                            "functional",
                            "error",
                            "test_failed",
                            "allow-zero",
                            1,
                            10,
                            "l#3",
                            "parse_count(0) 返回了 -1",
                        ),
                    )
                return (
                    *base,
                    ExecutionRecord(
                        cand.patch_id,
                        "functional",
                        "ok",
                        "none",
                        "allow-zero",
                        0,
                        10,
                        "l#3",
                        "parse_count(0) == 0",
                    ),
                )

            graph = build_graph(
                lambda: case,
                lambda c, fb, ver, b: rc,
                patcher,
                fake_check,
                verify_candidate,
            )
            state = graph.invoke({"budget": Budget(max_loops=3)})

            self.assertEqual(state["status"], "passed")
            self.assertEqual(len(state["rounds"]), 2)
            # 验证两轮 Patcher 会话完全隔离：每次仅含 [system, user] 两条初始消息
            self.assertEqual(len(recorded), 2)
            self.assertEqual(len(recorded[0]), 2)
            self.assertEqual(len(recorded[1]), 2)
            self.assertIn("allow-zero", recorded[1][1]["content"])
            self.assertNotIn("n <= 0", recorded[1][1]["content"])

    def test_model_can_adjust_need_files_and_check_patch_timeout(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            commit = _create_c_git_repo(root)
            case, rc = _sample_case_and_rc(root, commit)
            tracer = MemoryTracer(capture_content=True)

            ask_more = json.dumps(
                {
                    "need_files": [
                        {"path": "include/parser.h", "start_line": 1, "end_line": 20, "timeout": 240}
                    ]
                }
            )
            submit_edits = json.dumps(
                {
                    "rationale": "检查上界并调整本地校验超时",
                    "check_timeout": 180,
                    "edits": [
                        {
                            "file": "src/parser.c",
                            "old_block": "    if (n < 0) {\n        return -1;\n    }\n",
                            "new_block": (
                                "    if (n < 0 || n > MAX_ITEMS) {\n"
                                "        return -1;\n"
                                "    }\n"
                            ),
                        }
                    ],
                },
                ensure_ascii=False,
            )

            patcher = LLMPatcher(_make_fake_client([ask_more, submit_edits], tracer=tracer), tracer=tracer)
            candidate = patcher(case, rc, (), Budget())
            self.assertIn("MAX_ITEMS", candidate.diff)

            read_spans = [e for e in tracer.events if e["name"] == "tool.read_file"]
            self.assertTrue(any(e["input"].get("timeout") == 240.0 for e in read_spans))
            check_spans = [e for e in tracer.events if e["name"] == "tool.check_patch"]
            self.assertEqual(len(check_spans), 1)
            self.assertEqual(check_spans[0]["input"]["timeout"], 180.0)
            self.assertIn("MAX_ITEMS", check_spans[0]["input"]["diff"])


if __name__ == "__main__":
    unittest.main()
