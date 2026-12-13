import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from vulnfixloop.__main__ import run_demo
from vulnfixloop.contracts import Budget
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import (
    LangfuseSettings,
    LangfuseTracer,
    MemoryTracer,
    NoopTracer,
    create_tracer,
    load_dotenv,
)
from vulnfixloop.tools import (
    DEFAULT_TOOL_TIMEOUT_S,
    EditBlock,
    apply_edit_blocks_to_diff,
    check_patch,
    list_files,
    parse_tool_timeout,
    read_file,
    search_code,
)


def _init_git_repo(root: Path) -> None:
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "src" / "parser.c").write_text(
        "int parse_len(int n) {\n    if (n < 0) return -1;\n    return n;\n}\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "src" / "blob.bin").write_bytes(b"\x00\x01\x02\x03")
    (root / "tests" / "test_parser.c").write_text("int main() { return 0; }\n", encoding="utf-8")
    (root / "Makefile").write_text("all:\n\techo ok\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)


class ToolsTest(unittest.TestCase):
    def test_readonly_tools_and_path_guards(self):
        tracer = MemoryTracer()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            listed = list_files(root, tracer=tracer)
            self.assertIn("src/parser.c", listed.files)
            self.assertFalse(any(p.startswith(".git/") for p in listed.files))

            found = search_code(root, r"parse_len", path_glob="src/*", tracer=tracer)
            self.assertEqual(len(found.hits), 1)
            self.assertEqual(found.hits[0].path, "src/parser.c")
            self.assertEqual(found.hits[0].line_no, 1)

            sliced = read_file(root, "src/parser.c", start_line=1, end_line=2, tracer=tracer)
            self.assertIn("1: int parse_len(int n) {", sliced.content)
            self.assertEqual(sliced.total_lines, 4)

            with self.assertRaises(ValueError):
                read_file(root, "../outside.txt")
            with self.assertRaises(ValueError):
                read_file(root, "src/blob.bin")

            span_names = [e["name"] for e in tracer.events]
            self.assertEqual(span_names, ["tool.list_files", "tool.search_code", "tool.read_file"])

    def test_edit_blocks_and_check_patch_against_real_git(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            diff = apply_edit_blocks_to_diff(
                root,
                [
                    EditBlock(
                        file="src/parser.c",
                        old_block="    if (n < 0) return -1;\n",
                        new_block="    if (n < 0 || n > 1024) return -1;\n",
                    )
                ],
            )
            checked = check_patch(root, diff)
            self.assertTrue(checked.ok, checked.errors)
            self.assertEqual(checked.files, ("src/parser.c",))

            # 保护文件与路径穿越必须被拦截
            with self.assertRaises(ValueError):
                apply_edit_blocks_to_diff(
                    root,
                    [EditBlock("tests/test_parser.c", "return 0;", "return 1;")],
                )
            bad_test_diff = (
                "--- a/tests/test_parser.c\n"
                "+++ b/tests/test_parser.c\n"
                "@@ -1 +1 @@\n"
                "-int main() { return 0; }\n"
                "+int main() { return 1; }\n"
            )
            blocked = check_patch(root, bad_test_diff)
            self.assertFalse(blocked.ok)
            self.assertTrue(any("禁止修改测试或评测目录" in err for err in blocked.errors))

            bad_ctx_diff = (
                "--- a/src/parser.c\n"
                "+++ b/src/parser.c\n"
                "@@ -1,2 +1,2 @@\n"
                "-int nonexistent() {\n"
                "+int changed() {\n"
            )
            bad_apply = check_patch(root, bad_ctx_diff)
            self.assertFalse(bad_apply.ok)
            self.assertTrue(any("git apply --check 失败" in err for err in bad_apply.errors))

            # 原始仓库必须零修改
            status = subprocess.run(
                ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True, check=True
            )
            self.assertEqual(status.stdout.strip(), "")

    def test_tool_timeout_default_120s_adjustable_and_enforced(self):
        self.assertEqual(DEFAULT_TOOL_TIMEOUT_S, 120.0)
        self.assertEqual(parse_tool_timeout(None), 120.0)
        self.assertEqual(parse_tool_timeout(45), 45.0)
        self.assertEqual(parse_tool_timeout("300.5"), 300.5)
        for bad in (0, -1, True, "abc", float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                parse_tool_timeout(bad)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            # 默认 timeout=120s 与自定义 timeout 均正确传入 git apply --check
            diff = apply_edit_blocks_to_diff(
                root,
                [
                    EditBlock(
                        file="src/parser.c",
                        old_block="    if (n < 0) return -1;\n",
                        new_block="    if (n < 0 || n > 1024) return -1;\n",
                    )
                ],
            )
            recorded_timeouts: list[float] = []
            real_run = subprocess.run

            def spy_run(*args, **kwargs):
                recorded_timeouts.append(kwargs.get("timeout"))
                return real_run(*args, **kwargs)

            with patch("vulnfixloop.tools.subprocess.run", side_effect=spy_run):
                self.assertTrue(check_patch(root, diff).ok)
                self.assertTrue(check_patch(root, diff, timeout=250).ok)
            self.assertEqual(recorded_timeouts, [120.0, 250.0])

            # 模拟 list_files / search_code 超时
            with patch("vulnfixloop.tools.time.monotonic", side_effect=[0.0, 200.0]):
                with self.assertRaises(TimeoutError):
                    list_files(root, timeout=10.0)
            with patch("vulnfixloop.tools.time.monotonic", side_effect=[0.0, 200.0]):
                with self.assertRaises(TimeoutError):
                    search_code(root, "parse_len", timeout=10.0)

    def test_tools_capture_content_switch(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            redacted = MemoryTracer(capture_content=False)
            list_files(root, subdir="src", tracer=redacted)
            search_code(root, "parse_len", path_glob="src/*", tracer=redacted)
            read_file(root, "src/parser.c", start_line=1, end_line=2, tracer=redacted)
            self.assertNotIn("src/parser.c", repr(redacted.events))
            self.assertNotIn("parse_len", repr(redacted.events))

            full = MemoryTracer(capture_content=True)
            list_files(root, subdir="src", timeout=90, tracer=full)
            search_code(root, "parse_len", path_glob="src/*", timeout=150, tracer=full)
            read_file(root, "src/parser.c", start_line=1, end_line=2, tracer=full)
            self.assertEqual(full.events[0]["input"]["subdir"], "src")
            self.assertEqual(full.events[0]["input"]["timeout"], 90.0)
            self.assertIn("src/parser.c", full.events[0]["output"]["files"])
            self.assertEqual(full.events[1]["input"]["pattern"], "parse_len")
            self.assertEqual(full.events[1]["input"]["timeout"], 150.0)
            self.assertEqual(full.events[1]["output"]["matches"][0]["path"], "src/parser.c")
            self.assertEqual(full.events[2]["input"]["path"], "src/parser.c")
            self.assertIn("parse_len", full.events[2]["output"]["content"])


class LLMAndObservabilityTest(unittest.TestCase):
    def test_llm_client_reads_env_and_emits_tracer_generation(self):
        tracer = MemoryTracer()
        captured: dict = {}

        def fake_post(url, headers, payload, timeout_s):
            captured["url"] = url
            captured["headers"] = headers
            captured["payload"] = payload
            captured["timeout_s"] = timeout_s
            return {
                "model": "gpt-4o-mini-2026",
                "choices": [{"message": {"content": '{"edits": []}'}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 30},
            }

        with TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "VULNFIXLOOP_API_BASE=https://api.example.com/v1/\n"
                "VULNFIXLOOP_API_KEY=sk-test-123\n"
                "VULNFIXLOOP_MODEL=gpt-4o-mini\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=True):
                config = LLMConfig.from_env(env_file)
                client = OpenAICompatibleClient(config, tracer=tracer, post_fn=fake_post)
                resp = client.chat(
                    [{"role": "user", "content": "fix it"}],
                    name="patcher.generate",
                )

        self.assertEqual(captured["url"], "https://api.example.com/v1/chat/completions")
        self.assertEqual(captured["headers"]["Authorization"], "Bearer sk-test-123")
        self.assertEqual(resp.content, '{"edits": []}')
        self.assertEqual(resp.usage.prompt_tokens, 120)
        self.assertEqual(resp.usage.completion_tokens, 30)
        self.assertEqual(len(tracer.events), 1)
        self.assertEqual(tracer.events[0]["type"], "generation")
        self.assertEqual(tracer.events[0]["name"], "patcher.generate")
        self.assertEqual(tracer.events[0]["input"]["message_count"], 1)
        self.assertEqual(tracer.events[0]["usage"], {"input": 120, "output": 30, "total": 150})
        self.assertNotIn("fix it", repr(tracer.events))
        self.assertNotIn(resp.content, repr(tracer.events))

    def test_langfuse_settings_and_noop_fallback(self):
        with TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "VULNFIXLOOP_LANGFUSE_ENABLED=auto\n"
                "LANGFUSE_PUBLIC_KEY=\n"
                "LANGFUSE_SECRET_KEY=\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"EXISTING": "keep"}, clear=True):
                load_dotenv(env_file)
                self.assertEqual(os.environ["EXISTING"], "keep")
                settings = LangfuseSettings.from_env(env_file)
                self.assertFalse(settings.should_enable)
                tracer = create_tracer(run_id="r1", case_id="c1", env_file=env_file)
                self.assertIsInstance(tracer, NoopTracer)

    def test_langfuse_sdk_exports_nested_observations_and_safe_errors(self):
        try:
            from langfuse import Langfuse, propagate_attributes
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
        except ImportError:
            self.skipTest("optional Langfuse SDK is unavailable")

        exporter = InMemorySpanExporter()
        sdk = Langfuse(
            public_key=f"pk-lf-{uuid4().hex}",
            secret_key="sk-lf-offline-test",
            span_exporter=exporter,
            tracer_provider=TracerProvider(shutdown_on_exit=False),
            sample_rate=1.0,
            tracing_enabled=True,
        )
        self.addCleanup(sdk.shutdown)
        tracer = LangfuseTracer(sdk, propagate_attributes, "demo-run", "case-1", {"mode": "mock"})
        state = run_demo("root-conflict", tracer=tracer)
        spans = exporter.get_finished_spans()
        root = next(span for span in spans if span.name == "vulnfixloop-run")
        self.assertEqual(root.context.trace_id, int(sdk.create_trace_id(seed="demo-run"), 16))
        self.assertEqual(root.attributes["langfuse.observation.type"], "agent")
        self.assertEqual(root.attributes["session.id"], "case-1")
        self.assertEqual(json.loads(root.attributes["langfuse.observation.output"])["status"], state["status"])
        self.assertGreater(len(spans), 2)
        for span in spans:
            self.assertEqual(span.context.trace_id, root.context.trace_id)
            if span.name.startswith("stage."):
                self.assertEqual(span.parent.span_id, root.context.span_id)
                self.assertEqual(span.attributes["langfuse.observation.type"], "chain")
        self.assertEqual(len([span for span in spans if span.name == "stage.diagnose"]), 2)

        exporter.clear()
        client = OpenAICompatibleClient(
            LLMConfig("https://example.invalid/v1", "sk-do-not-export", "requested-model"),
            tracer=tracer,
            post_fn=Mock(side_effect=[
                {
                    "model": "resolved-model",
                    "choices": [{"message": {"content": "sensitive-reply"}}],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 9},
                },
                ValueError("sensitive-error"),
            ]),
        )
        messages = [{"role": "user", "content": "sensitive-prompt"}]
        with tracer.span("parent", as_type="agent"):
            client.chat(messages, name="successful-generation")
            with self.assertRaisesRegex(ValueError, "sensitive-error"):
                client.chat(messages, name="failed-generation")
        tracer.flush()

        spans = {span.name: span for span in exporter.get_finished_spans()}
        parent = spans["parent"]
        generation = spans["successful-generation"]
        failure = spans["failed-generation"]
        for span in (generation, failure):
            self.assertEqual(span.parent.span_id, parent.context.span_id)
            self.assertEqual(span.attributes["langfuse.observation.type"], "generation")
            self.assertGreater(span.end_time, span.start_time)
            payload = span.to_json()
            for marker in ("sensitive-prompt", "sensitive-reply", "sensitive-error", "sk-do-not-export"):
                self.assertNotIn(marker, payload)
        self.assertEqual(generation.attributes["langfuse.observation.model.name"], "resolved-model")
        self.assertEqual(
            json.loads(generation.attributes["langfuse.observation.usage_details"]),
            {"input": 4, "output": 9, "total": 13},
        )
        self.assertEqual(failure.attributes["langfuse.observation.level"], "ERROR")
        self.assertEqual(failure.attributes["langfuse.observation.status_message"], "ValueError")
        self.assertNotIn("langfuse.observation.usage_details", failure.attributes)

    def test_langfuse_failure_does_not_change_application_result(self):
        sdk = Mock()
        sdk.start_as_current_observation.side_effect = RuntimeError("SDK unavailable")
        sdk.flush.side_effect = RuntimeError("SDK unavailable")
        tracer = LangfuseTracer(sdk, Mock())
        self.assertEqual(run_demo("success", tracer=tracer)["status"], "passed")
        sdk.flush.assert_called_once_with()

    def test_langfuse_capture_content_switch_exports_prompts_and_outputs(self):
        with TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "VULNFIXLOOP_LANGFUSE_ENABLED=auto\n"
                "VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT=true\n"
                "LANGFUSE_PUBLIC_KEY=pk-test\n"
                "LANGFUSE_SECRET_KEY=sk-test\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=True):
                settings = LangfuseSettings.from_env(env_file)
                self.assertTrue(settings.should_enable)
                self.assertTrue(settings.capture_content)

        tracer = MemoryTracer(capture_content=True)
        client = OpenAICompatibleClient(
            LLMConfig("https://example.invalid/v1", "sk-test", "deepseek-v4.1-flash"),
            tracer=tracer,
            post_fn=Mock(
                return_value={
                    "model": "deepseek-v4.1-flash",
                    "choices": [{"message": {"content": "full-model-answer"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                }
            ),
        )
        client.chat([{"role": "user", "content": "full-user-prompt"}], name="diag.gen")
        self.assertEqual(tracer.events[0]["input"], [{"role": "user", "content": "full-user-prompt"}])
        self.assertEqual(tracer.events[0]["output"], "full-model-answer")

        try:
            from langfuse import Langfuse, propagate_attributes
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
        except ImportError:
            return

        exporter = InMemorySpanExporter()
        sdk = Langfuse(
            public_key=f"pk-lf-{uuid4().hex}",
            secret_key="sk-lf-offline-test",
            span_exporter=exporter,
            tracer_provider=TracerProvider(shutdown_on_exit=False),
            sample_rate=1.0,
            tracing_enabled=True,
        )
        self.addCleanup(sdk.shutdown)
        lf_tracer = LangfuseTracer(
            sdk, propagate_attributes, "run-cap", "case-cap", {"mode": "live"}, capture_content=True
        )
        lf_client = OpenAICompatibleClient(
            LLMConfig("https://example.invalid/v1", "sk-secret-key", "deepseek-v4.1-flash"),
            tracer=lf_tracer,
            post_fn=Mock(
                return_value={
                    "model": "deepseek-v4.1-flash",
                    "choices": [{"message": {"content": "visible-reply-body"}}],
                    "usage": {"prompt_tokens": 8, "completion_tokens": 6},
                }
            ),
        )
        lf_client.chat([{"role": "user", "content": "visible-prompt-body"}], name="cap-gen")
        lf_tracer.flush()
        gen_span = next(s for s in exporter.get_finished_spans() if s.name == "cap-gen")
        payload = gen_span.to_json()
        self.assertIn("visible-prompt-body", payload)
        self.assertIn("visible-reply-body", payload)
        self.assertNotIn("sk-secret-key", payload)

    def test_budget_is_loop_count_only(self):
        from dataclasses import asdict

        self.assertEqual(asdict(Budget()), {"max_loops": 30})
        self.assertEqual(Budget(max_attempts=2), Budget(max_loops=2))
        self.assertEqual(Budget(max_loops=4).max_attempts, 4)
        with self.assertRaises(ValueError):
            Budget(max_loops=2, max_attempts=3)


if __name__ == "__main__":
    unittest.main()
