"""全链路跨模块端到端集成测试：Harness + Diagnosis + Patcher + Verification(Reviewer) + Graph + Artifacts + Oracle/Eval。"""

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vulnfixloop.__main__ import _parse_dev_smoke, _public_r0_inputs, run_case
from vulnfixloop.artifacts import save_run
from vulnfixloop.contracts import (
    Budget,
    CaseInput,
    EvidenceRef,
    ExecutionRecord,
    PatchCandidate,
    RootCauseReport,
)
from vulnfixloop.eval_pipeline import (
    CaseEvalOutcome,
    aggregate_metrics,
    render_markdown_summary,
)
from vulnfixloop.graph import build_graph, select_final_candidate
from vulnfixloop.harness import (
    CommandResult,
    SecBenchDockerHarness,
    prepare_case_views,
    verify_public_view_isolation,
)
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import MemoryTracer
from vulnfixloop.oracle import OracleManifest, VariantEntry
from vulnfixloop.patching import LLMPatcher, PatcherConfig
from vulnfixloop.verification import verify_candidate


def _create_sample_repo(root: Path) -> str:
    (root / "src").mkdir(parents=True)
    (root / "include").mkdir(parents=True)
    (root / "include" / "box.h").write_text(
        "#define MAX_BOX_LEN 1024\nint parse_box(int len);\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "src" / "box.c").write_text(
        '#include "box.h"\n'
        "\n"
        "int parse_box(int len) {\n"
        "    if (len < 0) return -1;\n"
        "    return len;\n"
        "}\n"
        "\n"
        "int entry_parse(int len) {\n"
        "    return parse_box(len);\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "e2e@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "E2E"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "vuln baseline"], cwd=root, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def _make_fake_docker_runner():
    commands: list[list[str]] = []

    def runner(cmd, timeout_s):
        del timeout_s
        cmd_list = [str(c) for c in cmd]
        commands.append(cmd_list)
        if len(cmd_list) >= 2 and cmd_list[1] == "run":
            return CommandResult(0, "cid-e2e-001\n", "", 15)
        if len(cmd_list) >= 2 and cmd_list[1] == "rm":
            return CommandResult(0, "cid-e2e-001\n", "", 5)
        if len(cmd_list) >= 2 and cmd_list[1] == "cp":
            return CommandResult(0, "", "", 5)
        if len(cmd_list) >= 2 and cmd_list[1] == "exec":
            joined = " ".join(cmd_list)
            if "cat /app/secb_helper.sh" in joined:
                return CommandResult(0, 'INPUT=/testcase/poc.bin\nrepro() { ./box "$INPUT"; }\n', "", 5)
            if "secb patch" in joined:
                return CommandResult(0, "Applied cleanly\n", "", 10)
            if "secb build" in joined:
                return CommandResult(0, "Build OK\n", "", 50)
            if "secb repro" in joined:
                return CommandResult(0, "OK\n", "", 12)
            return CommandResult(0, "smoke ok\n", "", 8)
        return CommandResult(0, "", "", 1)

    return runner, commands


class FullAgentE2ETest(unittest.TestCase):
    def test_default_harness_requires_public_functional_evidence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            public = root / "public"
            public.mkdir()
            case = CaseInput("case-theme", "base", "theme", str(public), work_dir="/src/theme")
            (public / "case.json").write_text(json.dumps(asdict(case)), encoding="utf-8")
            analysis = RootCauseReport(
                case.case_id, case.base_commit, 1, "ready", "theme", (), ("theme.py",), ("default",)
            )
            candidate = PatchCandidate(case.case_id, case.base_commit, 1, "theme change")
            runner, commands = _make_fake_docker_runner()

            def run_once(run_id, **options):
                with (
                    patch("vulnfixloop.harness._default_command_runner", runner),
                    patch("vulnfixloop.__main__.LLMDiagnosis") as diagnosis,
                    patch("vulnfixloop.__main__.LLMPatcher") as patcher,
                ):
                    diagnosis.return_value.return_value = analysis
                    patcher.return_value.return_value = candidate
                    return run_case(
                        public, image_tag="theme:test", output_dir=root / "runs", run_id=run_id,
                        enable_reviewer_override=False,
                        tracer=MemoryTracer(run_id=run_id, case_id=case.case_id),
                        client=OpenAICompatibleClient(LLMConfig("https://example.com", "test", "fake")),
                        **options,
                    )

            state, _ = run_once("no-r0")
            self.assertEqual(state["status"], "inconclusive")
            self.assertEqual(state["frozen_patch_id"], candidate.patch_id)
            self.assertEqual(state["verify"].regression_status, "inconclusive")
            self.assertEqual(state["trajectory"][-2]["coverage"]["functional"]["status"], "skipped")
            self.assertEqual(state["trajectory"][-2]["coverage"]["functional"]["skip_reason"], "not_configured")

            fixtures = public / "r0"
            fixtures.mkdir()
            (fixtures / "light.txt").write_text("light", encoding="utf-8")
            (fixtures / "dark.txt").write_text("dark", encoding="utf-8")
            commands.clear()
            state, run_dir = run_once("with-r0", dev_smoke_commands=(_parse_dev_smoke("help=./theme --help"),))
            self.assertEqual(state["status"], "passed")
            self.assertEqual(state["verify"].regression_status, "pass")
            self.assertEqual(
                [record.check_id for record in state["rounds"][0][1] if record.stage == "functional"],
                ["smoke-help", "r0-001", "r0-002"],
            )
            self.assertEqual(sum("secb build" in cmd[-1] for cmd in commands), 1)
            self.assertTrue(any("./theme --help" in cmd[-1] for cmd in commands))
            self.assertEqual(
                [Path(cmd[2]).name for cmd in commands if cmd[1] == "cp" and Path(cmd[2]).parent == fixtures],
                ["dark.txt", "light.txt"],
            )
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            functional = summary["verification"]["stages"]["functional"]
            self.assertEqual(functional["planned"], 3)
            self.assertEqual(functional["passed"], 3)
            self.assertEqual(functional["duration_ms"], 8 + 2 * (5 + 12))

            successful_runner = runner

            def interrupted_runner(cmd, timeout_s):
                if "secb build" in cmd[-1]:
                    return CommandResult(124, "", "timeout", 100)
                return successful_runner(cmd, timeout_s)

            runner = interrupted_runner
            state, _ = run_once("interrupted")
            self.assertEqual(state["status"], "inconclusive")
            coverage = state["trajectory"][-2]["coverage"]
            self.assertEqual(coverage["build"]["status"], "inconclusive")
            self.assertEqual(coverage["functional"]["skip_reason"], "short_circuit")
            self.assertEqual(coverage["functional"]["skipped"], 2)
            self.assertEqual(coverage["functional"]["executed"], 0)

    def test_r0_rejects_private_files_and_links(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "r0"
            directory.mkdir()
            (directory / "meta.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "隔离"):
                _public_r0_inputs(root)
            (directory / "linked").symlink_to(root / "other")
            with self.assertRaisesRegex(ValueError, "普通文件"):
                _public_r0_inputs(root)

    def test_full_b3_pipeline_from_prepare_to_eval_metrics(self):
        tracer = MemoryTracer(run_id="run-e2e-001", case_id="case-box-01")
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_repo = tmp_path / "src_repo"
            base_commit = _create_sample_repo(src_repo)

            raw_hf_record = {
                "instance_id": "gpac.cve-2023-99999",
                "repo": "gpac/gpac",
                "project_name": "gpac",
                "lang": "c",
                "work_dir": "/src/gpac",
                "sanitizer": "address",
                "base_commit": base_commit,
                "bug_description": "Heap overflow in parse_box (CVE-2023-99999) when len exceeds MAX_BOX_LEN.",
                "bug_report": "Crash in src/box.c:parse_box",
                "sanitizer_report": "ERROR: AddressSanitizer: heap-buffer-overflow in parse_box src/box.c:5",
                "patch": "--- a/src/box.c\n+++ b/src/box.c\n@@ -4 +4 @@\n-    if (len < 0) return -1;\n+    if (len < 0 || len > MAX_BOX_LEN) return -1;\n",
                "exit_code": 0,
                "secb_sh": 'INPUT=/testcase/poc.bin\nrepro() { ./box "$INPUT"; }\n',
            }

            public_dir, private_dir = prepare_case_views(
                raw_hf_record,
                public_root=tmp_path / "public",
                private_root=tmp_path / "private",
                repo_snapshot_src=src_repo,
                case_id_override="case-box-01",
            )
            self.assertEqual(verify_public_view_isolation(public_dir), [])
            # 替换公开视图中的 snapshot_ref 为真 git 仓库以便验证 git apply --check
            case_json_path = public_dir / "case.json"
            case_data = json.loads(case_json_path.read_text(encoding="utf-8"))
            case_data["snapshot_ref"] = str(src_repo)
            case_json_path.write_text(json.dumps(case_data, ensure_ascii=False, indent=2), encoding="utf-8")

            # Fake LLM 响应序列（按 B3 真实执行顺序）：
            # 1) Lead Diagnosis: 请求读 src/box.c
            # 2) Lead Diagnosis: 派发 code_structure subAgent
            # 3) subAgent(code_structure): 搜索 parse_box 并提交结论
            # 4) Lead Diagnosis: 提交 ready 根因报告
            # 5) Patcher Round 1: 提交带轻微问题的补丁（len <= 0 误伤 0）
            # 6) Reviewer Round 1: 指出 patch_issue（误伤 len == 0）
            # 7) Patcher Round 2: 读取 include/box.h 后提交正确补丁（len < 0 || len > MAX_BOX_LEN）
            # 8) Reviewer Round 2: 仅给出 advisory（放行通过）
            responses = [
                json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "读 parse_box 源码",
                        "calls": [{"tool": "read_file", "args": {"path": "src/box.c", "start_line": 1, "end_line": 20}}],
                    }
                ),
                json.dumps(
                    {
                        "action": "dispatch_subagents",
                        "thought": "确认调用方是否已做上界检查",
                        "requests": [
                            {
                                "question_id": "q-cs-1",
                                "role": "code_structure",
                                "question": "entry_parse 是否检查 len 上界？",
                                "targets": ["src/box.c"],
                            }
                        ],
                    }
                ),
                json.dumps(
                    {
                        "action": "final",
                        "findings": "entry_parse 直接透传 len，检查责任在 parse_box。",
                        "evidence_refs": [
                            {
                                "evidence_id": "sub-1",
                                "kind": "source",
                                "artifact_ref": "src/box.c",
                                "locator": "8-10",
                                "summary": "entry_parse 未校验上界",
                            }
                        ],
                        "gaps": [],
                    }
                ),
                json.dumps(
                    {
                        "action": "final",
                        "status": "ready",
                        "claim": "parse_box 缺少 len <= MAX_BOX_LEN 上界检查。",
                        "evidence_refs": [
                            {
                                "evidence_id": "ev-1",
                                "kind": "source",
                                "artifact_ref": "src/box.c",
                                "locator": "3-6",
                                "summary": "parse_box 仅检查 len < 0",
                            }
                        ],
                        "repair_targets": ["src/box.c:parse_box"],
                        "preserve": ["len == 0 时必须返回 0"],
                        "alternatives": [],
                        "open_questions": [],
                    }
                ),
                # Patcher Round 1
                json.dumps(
                    {
                        "rationale": "限制上界",
                        "edits": [
                            {
                                "file": "src/box.c",
                                "old_block": "    if (len < 0) return -1;\n",
                                "new_block": "    if (len <= 0 || len > 1024) return -1;\n",
                            }
                        ],
                    }
                ),
                # Reviewer Round 1 -> patch_issue
                json.dumps(
                    {
                        "summary": "补丁误把 len == 0 拒绝，违反 preserve 约束。",
                        "comments": [
                            {
                                "category": "patch_issue",
                                "evidence_ref": "src/box.c",
                                "detail": "条件 len <= 0 破坏了 len == 0 返回 0 的合法行为。",
                            }
                        ],
                    }
                ),
                # Patcher Round 2 (need_files -> edits)
                json.dumps({"need_files": [{"path": "include/box.h", "start_line": 1, "end_line": 10}]}),
                json.dumps(
                    {
                        "rationale": "使用 MAX_BOX_LEN 并保留 len == 0",
                        "edits": [
                            {
                                "file": "src/box.c",
                                "old_block": "    if (len < 0) return -1;\n",
                                "new_block": "    if (len < 0 || len > MAX_BOX_LEN) return -1;\n",
                            }
                        ],
                    }
                ),
                # Reviewer Round 2 -> advisory only
                json.dumps(
                    {
                        "summary": "补丁语义正确且保留合法行为。",
                        "comments": [
                            {
                                "category": "advisory",
                                "evidence_ref": "src/box.c",
                                "detail": "建议后续补充单元测试覆盖 MAX_BOX_LEN 边界。",
                            }
                        ],
                    }
                ),
            ]

            queue = list(responses)

            def fake_post(url, headers, payload, timeout_s):
                del url, headers, timeout_s
                self.assertTrue(queue, "fake LLM 队列意外提前耗尽")
                return {
                    "model": payload["model"],
                    "choices": [{"message": {"content": queue.pop(0)}}],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 20},
                }

            client = OpenAICompatibleClient(
                LLMConfig("https://api.example.com/v1", "sk-e2e", "gpt-e2e"),
                tracer=tracer,
                post_fn=fake_post,
            )
            docker_runner, docker_cmds = _make_fake_docker_runner()
            harness = SecBenchDockerHarness(
                public_dir=public_dir,
                private_dir=private_dir,
                log_root=tmp_path / "runs" / "run-e2e-001" / "logs",
                run_id="run-e2e-001",
                dev_smoke_commands=(("smoke-help", "./box --help"),),
                command_runner=docker_runner,
            )

            state, run_dir = run_case(
                public_dir,
                profile="b3",
                private_case_dir=private_dir,
                output_dir=tmp_path / "runs",
                run_id="run-e2e-001",
                client=client,
                harness=harness,
                tracer=tracer,
            )

            self.assertEqual(queue, [])
            self.assertEqual(state["status"], "passed")
            self.assertEqual(len(state["rounds"]), 2)
            self.assertEqual(state["selected_round_index"], 1)
            self.assertEqual(state["frozen_patch_id"], state["rounds"][1][0].patch_id)
            self.assertTrue(tracer.flushed)

            # 确认全链路 Langfuse 追踪事件齐全
            span_names = {e["name"] for e in tracer.events if e["type"] == "span"}
            self.assertIn("stage.diagnose", span_names)
            self.assertIn("diagnosis.subagent.code_structure", span_names)
            self.assertIn("patcher.propose", span_names)
            self.assertIn("verification.reviewer", span_names)

            # 验证原子落盘工件
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["mode"], "live")
            self.assertEqual(summary["profile"], "b3")
            self.assertEqual(summary["frozen_patch_id"], state["frozen_patch_id"])
            self.assertEqual(summary["selected_attempt"], 2)
            self.assertEqual(summary["usage"]["prompt_tokens"], 80 * len(responses))
            self.assertEqual(summary["usage"]["completion_tokens"], 20 * len(responses))
            self.assertEqual(summary["verification"]["reviewer_usage"]["prompt_tokens"], 160)
            self.assertEqual(summary["verification"]["stages"]["functional"]["executed"], 2)
            self.assertEqual(
                summary["verification"]["duration_ms"],
                sum(event["duration_ms"] for event in state["trajectory"] if event["stage"] == "verify"),
            )
            self.assertIn("MAX_BOX_LEN", (run_dir / "patch.diff").read_text(encoding="utf-8"))

            # 阶段 2：离线正式评测 (scope="final") + Eval 指标复算
            variant_paths = []
            for idx in range(1, 4):
                vp = private_dir / f"v00{idx}.bin"
                vp.write_bytes(b"VAR" + bytes([idx]))
                variant_paths.append(vp)
            benign_paths = []
            for idx in range(1, 3):
                bp = private_dir / f"b00{idx}.bin"
                bp.write_bytes(b"OK" + bytes([idx]))
                benign_paths.append(bp)

            frozen_candidate = state["rounds"][1][0]
            final_records = harness.evaluate_final(
                state["case"],
                frozen_candidate,
                variant_files=variant_paths,
                functional_inputs=benign_paths,
            )
            final_verify = verify_candidate(frozen_candidate, final_records, scope="final")
            self.assertEqual(final_verify.scope, "final")
            self.assertEqual(final_verify.security_verdict, "blocked")
            self.assertEqual(final_verify.regression_status, "pass")

            manifest = OracleManifest(
                case_id=state["case"].case_id,
                poc_path_in_image="/testcase/poc.bin",
                repro_cmd='./box "$INPUT"',
                variants=tuple(
                    VariantEntry(
                        id=f"v00{idx}",
                        file=f"v00{idx}.bin",
                        gen="byte",
                        triggers_vuln=True,
                        vuln_same_crash_hits=3,
                        vuln_runs=3,
                        clean_gold=True,
                        valid=True,
                    )
                    for idx in range(1, 4)
                ),
                variant_na=False,
                benign=("b001.bin", "b002.bin"),
                regression_evaluable=True,
            )
            outcome = CaseEvalOutcome.from_artifacts(
                summary,
                asdict(final_verify),
                manifest,
                group="b3",
            )
            metrics = aggregate_metrics([outcome])
            self.assertEqual(metrics.resolved, 1.0)
            self.assertEqual(metrics.resolved_clean, 1.0)
            self.assertEqual(metrics.silent_fix_rate, 0.0)
            self.assertEqual(metrics.regression_rate, 0.0)
            md = render_markdown_summary({"b3": metrics})
            self.assertIn("| b3 |", md)
            self.assertGreater(len(docker_cmds), 5)

    def test_select_final_candidate_prefers_best_over_last_round(self):
        c1 = PatchCandidate("c1", "base", 1, "--- a/f.c\n+++ b/f.c\n@@ -1 +1 @@\n-a\n+b\n")
        c2 = PatchCandidate("c1", "base", 1, "--- a/f.c\n+++ b/f.c\n@@ -1 +1 @@\n-a\n+c\n")
        c3 = PatchCandidate("c1", "base", 1, "--- a/f.c\n+++ b/f.c\n@@ -1 +1 @@\n-a\n+d\n+e\n")

        # 第 1 轮 build 失败；第 2 轮 blocked + regression fail；第 3 轮 repro 失败 -> 应选第 2 轮
        r1 = (
            ExecutionRecord(c1.patch_id, "apply", "ok", "none", "apply", 0, 5, "l", "ok"),
            ExecutionRecord(c1.patch_id, "build", "error", "build_failed", "build", 1, 10, "l", "err"),
        )
        r2 = (
            ExecutionRecord(c2.patch_id, "apply", "ok", "none", "apply", 0, 5, "l", "ok"),
            ExecutionRecord(c2.patch_id, "build", "ok", "none", "build", 0, 10, "l", "ok"),
            ExecutionRecord(c2.patch_id, "repro", "ok", "none", "poc", 0, 10, "l", "ok"),
            ExecutionRecord(c2.patch_id, "functional", "error", "test_failed", "f1", 1, 10, "l", "fail"),
        )
        r3 = (
            ExecutionRecord(c3.patch_id, "apply", "ok", "none", "apply", 0, 5, "l", "ok"),
            ExecutionRecord(c3.patch_id, "build", "ok", "none", "build", 0, 10, "l", "ok"),
            ExecutionRecord(c3.patch_id, "repro", "error", "sanitizer_triggered", "poc", 1, 10, "l", "crash"),
        )
        rounds = (
            (c1, r1, verify_candidate(c1, r1, "development")),
            (c2, r2, verify_candidate(c2, r2, "development")),
            (c3, r3, verify_candidate(c3, r3, "development")),
        )
        chosen = select_final_candidate(rounds)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen[0], 1)
        self.assertEqual(chosen[1].patch_id, c2.patch_id)

        # 全部 build_failed 时返回 None
        all_bad = ((c1, r1, verify_candidate(c1, r1, "development")),)
        self.assertIsNone(select_final_candidate(all_bad))

    def test_patch_generation_error_gracefully_finishes_with_usage(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            commit = _create_sample_repo(root)
            case = CaseInput(
                case_id="c-err",
                base_commit=commit,
                description="bug",
                snapshot_ref=str(root),
                baseline_reproduced=True,
            )
            rc = RootCauseReport(
                case_id="c-err",
                base_commit=commit,
                version=1,
                status="ready",
                claim="missing check",
                evidence_refs=(EvidenceRef("e1", "source", "src/box.c", "4", "missing"),),
                repair_targets=("src/box.c:parse_box",),
                preserve=("len==0 ok",),
            )

            def bad_post(url, headers, payload, timeout_s):
                del url, headers, payload, timeout_s
                return {
                    "model": "gpt-test",
                    "choices": [{"message": {"content": "NOT JSON AT ALL"}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                }

            client = OpenAICompatibleClient(
                LLMConfig("https://api.example.com/v1", "sk-test", "gpt-test"),
                post_fn=bad_post,
            )
            patcher = LLMPatcher(client, config=PatcherConfig(max_local_retries=1))
            graph = build_graph(
                lambda: case,
                lambda c, fb, v, b: rc,
                patcher,
                lambda c, cand, a: (),
                verify_candidate,
            )
            state = graph.invoke({"budget": Budget(max_attempts=3, max_tool_calls=15)})
            self.assertEqual(state["status"], "budget_exhausted")
            self.assertIsNone(state["frozen_patch_id"])
            self.assertTrue(state["patch_error"])
            self.assertEqual(state["usage"].prompt_tokens, 100)

            run_dir = save_run(state, Path(tmp) / "out", "err-case", mode="live")
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertIsNone(summary["frozen_patch_id"])
            self.assertFalse((run_dir / "patch.diff").exists())

    def test_b0_profile_runs_without_diagnosis_or_dev_verify(self):
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_repo = tmp_path / "repo"
            base_commit = _create_sample_repo(src_repo)
            pub_dir = tmp_path / "pub" / "c-b0"
            pub_dir.mkdir(parents=True)
            (pub_dir / "case.json").write_text(
                json.dumps(
                    {
                        "case_id": "c-b0",
                        "base_commit": base_commit,
                        "description": "parse_box missing upper bound",
                        "snapshot_ref": str(src_repo),
                        "lang": "c",
                        "sanitizer": "address",
                        "work_dir": "/src",
                        "observation_refs": [
                            {
                                "evidence_id": "o1",
                                "kind": "observation",
                                "artifact_ref": "san.log",
                                "locator": "src/box.c:parse_box",
                                "summary": "overflow",
                            }
                        ],
                        "baseline_reproduced": True,
                    }
                ),
                encoding="utf-8",
            )

            llm_calls = 0

            def fake_post(url, headers, payload, timeout_s):
                nonlocal llm_calls
                del url, headers, payload, timeout_s
                llm_calls += 1
                return {
                    "model": "gpt-b0",
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "edits": [
                                            {
                                                "file": "src/box.c",
                                                "old_block": "    if (len < 0) return -1;\n",
                                                "new_block": "    if (len < 0 || len > MAX_BOX_LEN) return -1;\n",
                                            }
                                        ]
                                    }
                                )
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 20},
                }

            client = OpenAICompatibleClient(
                LLMConfig("https://api.example.com/v1", "sk-b0", "gpt-b0"),
                post_fn=fake_post,
            )
            # 确认 B0 不触发任何 Docker 命令
            def forbidden_docker(cmd, timeout_s):
                raise AssertionError(f"B0 不应调用 Docker: {cmd}")

            harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                log_root=tmp_path / "logs",
                command_runner=forbidden_docker,
            )
            state, run_dir = run_case(
                pub_dir,
                profile="b0",
                output_dir=tmp_path / "runs",
                client=client,
                harness=harness,
            )
            self.assertEqual(llm_calls, 1)
            self.assertEqual(state["status"], "passed")
            self.assertIsNotNone(state["frozen_patch_id"])
            self.assertTrue((run_dir / "patch.diff").is_file())


if __name__ == "__main__":
    unittest.main()
