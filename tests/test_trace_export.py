import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from vulnfixloop.__main__ import run_demo
from vulnfixloop.artifacts import save_run
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import (
    LangfuseSettings,
    LocalTraceTracer,
    MemoryTracer,
    NoopTracer,
    TeeTracer,
    Tracer,
    attach_local_trace,
    derive_trace_id,
)
from vulnfixloop.trace_export import (
    fetch_langfuse_trace,
    load_run_bundle,
    main as trace_export_main,
    render_trace_html,
)


class _BrokenTracer(Tracer):
    enabled = True
    capture_content = False

    def run(self, input_data):
        raise RuntimeError("primary-run-failed")

    def span(self, name, input_data=None, metadata=None, *, as_type="span"):
        raise RuntimeError("primary-span-failed")

    def generation(self, name, model, input_data, metadata=None, *, model_parameters=None):
        raise RuntimeError("primary-gen-failed")

    def flush(self) -> None:
        raise RuntimeError("primary-flush-failed")


class LocalTraceAndExportTest(unittest.TestCase):
    def test_local_trace_tracer_records_nested_tree_and_safe_errors(self):
        tracer = LocalTraceTracer(
            run_id="run-local-01",
            case_id="case-local-01",
            metadata={"mode": "mock"},
            capture_content=False,
        )
        client = OpenAICompatibleClient(
            LLMConfig("https://example.invalid/v1", "sk-secret", "deepseek-v4.1-flash"),
            tracer=tracer,
            post_fn=Mock(
                side_effect=[
                    {
                        "model": "deepseek-v4.1-flash",
                        "choices": [{"message": {"content": "secret-answer"}}],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 8},
                    },
                    ValueError("secret-error-detail"),
                ]
            ),
        )
        with tracer.run({"budget": {"max_loops": 3}}) as root_span:
            with tracer.span("stage.diagnose", {"attempt": 1}, as_type="chain") as stage_span:
                client.chat([{"role": "user", "content": "secret-prompt"}], name="diag.gen")
                with self.assertRaisesRegex(ValueError, "secret-error-detail"):
                    client.chat([{"role": "user", "content": "secret-prompt"}], name="diag.fail")
                stage_span.set_output({"status": "ready"})
            root_span.set_output({"status": "passed"})

        exported = tracer.export_trace()
        self.assertEqual(exported["source"], "local")
        self.assertEqual(exported["trace_id"], derive_trace_id("run-local-01"))
        self.assertEqual(exported["run_id"], "run-local-01")
        self.assertEqual(exported["case_id"], "case-local-01")
        self.assertEqual(exported["observation_count"], 4)

        obs_by_name = {o["name"]: o for o in exported["observations"]}
        root = obs_by_name["vulnfixloop-run"]
        stage = obs_by_name["stage.diagnose"]
        gen = obs_by_name["diag.gen"]
        fail = obs_by_name["diag.fail"]

        self.assertTrue(root["isRootObservation"])
        self.assertIsNone(root["parentObservationId"])
        self.assertEqual(root["type"], "AGENT")
        self.assertEqual(stage["parentObservationId"], root["id"])
        self.assertEqual(stage["type"], "CHAIN")
        self.assertEqual(gen["parentObservationId"], stage["id"])
        self.assertEqual(gen["type"], "GENERATION")
        self.assertEqual(gen["usageDetails"], {"input": 12, "output": 8, "total": 20})
        self.assertEqual(fail["parentObservationId"], stage["id"])
        self.assertEqual(fail["level"], "ERROR")
        self.assertEqual(fail["statusMessage"], "ValueError")

        dumped = json.dumps(exported, ensure_ascii=False)
        for marker in ("secret-prompt", "secret-answer", "secret-error-detail", "sk-secret"):
            self.assertNotIn(marker, dumped)

    def test_tee_tracer_isolates_primary_failure_and_preserves_capture_content(self):
        broken = _BrokenTracer()
        tee, local = attach_local_trace(
            broken, run_id="run-tee-01", case_id="case-tee", metadata={"mode": "mock"}
        )
        self.assertIsInstance(tee, TeeTracer)
        self.assertFalse(tee.capture_content)

        state = run_demo("success", tracer=tee, run_id="run-tee-01")
        self.assertEqual(state["status"], "passed")
        exported = local.export_trace()
        self.assertGreaterEqual(exported["observation_count"], 4)
        self.assertEqual(exported["observations"][0]["name"], "vulnfixloop-run")

        # When primary is active with capture_content=True, both primary and local receive full IO.
        mem = MemoryTracer(capture_content=True)
        tee2, local2 = attach_local_trace(mem, run_id="run-tee-02", case_id="case-tee")
        self.assertTrue(tee2.capture_content)
        with tee2.generation("gen.test", "m1", [{"role": "user", "content": "hi"}]) as h:
            h.set_output("hello")
            h.usage_details = {"input": 2, "output": 3, "total": 5}
        tee2.flush()
        self.assertTrue(mem.flushed)
        self.assertEqual(mem.events[0]["output"], "hello")
        self.assertEqual(local2.export_trace()["observations"][0]["output"], "hello")

        # NoopTracer upgrades directly to LocalTraceTracer honoring capture_content.
        direct, local3 = attach_local_trace(
            NoopTracer(), run_id="run-noop", case_id="case-noop", capture_content=True
        )
        self.assertIs(direct, local3)
        self.assertTrue(direct.capture_content)

        # Exceptions propagate ERROR level + statusMessage to both primary and secondary.
        primary_local = LocalTraceTracer(run_id="run-err", case_id="case-err")
        secondary_local = LocalTraceTracer(run_id="run-err", case_id="case-err")
        tee_err = TeeTracer(primary_local, secondary_local)
        with self.assertRaises(ValueError):
            with tee_err.span("stage.boom", as_type="chain"):
                raise ValueError("boom-secret")
        p_obs = primary_local.export_trace()["observations"][0]
        s_obs = secondary_local.export_trace()["observations"][0]
        self.assertEqual(p_obs["level"], "ERROR")
        self.assertEqual(p_obs["statusMessage"], "ValueError")
        self.assertEqual(s_obs["level"], "ERROR")
        self.assertEqual(s_obs["statusMessage"], "ValueError")

    def test_cli_mock_run_auto_persists_trace_json_and_renders_offline_html(self):
        with TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "runs"
            env = {
                **os.environ,
                "VULNFIXLOOP_LANGFUSE_ENABLED": "false",
                "VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT": "false",
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "vulnfixloop",
                    "--mode",
                    "mock",
                    "--scenario",
                    "root-conflict",
                    "--output",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=True,
                env=env,
            )
            run_dir = Path(proc.stdout.strip().split()[-1])
            trace_json_path = run_dir / "trace.json"
            self.assertTrue(trace_json_path.is_file())

            trace_data = json.loads(trace_json_path.read_text(encoding="utf-8"))
            self.assertEqual(trace_data["source"], "local")
            self.assertEqual(trace_data["run_id"], run_dir.name)
            names = [o["name"] for o in trace_data["observations"]]
            self.assertIn("vulnfixloop-run", names)
            self.assertEqual(names.count("stage.diagnose"), 2)

            html_path = run_dir / "trace-viewer.html"
            trace_export_main(
                ["render-html", "--trace-json", str(trace_json_path), "--output-html", str(html_path)]
            )
            self.assertTrue(html_path.is_file())
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("VulnFixLoop Trace Replay", html)
            self.assertIn("stage.diagnose", html)

    def test_fetch_langfuse_trace_paginates_sanitizes_and_escapes_script_tags(self):
        pages = [
            {
                "data": [
                    {
                        "id": "obs-root",
                        "parentObservationId": None,
                        "traceId": "abc123",
                        "name": "vulnfixloop-run",
                        "type": "AGENT",
                        "isRootObservation": True,
                        "startTime": "2026-04-01T00:00:00.000Z",
                        "endTime": "2026-04-01T00:00:10.000Z",
                        "input": {"case": "c1"},
                        "output": {"status": "passed"},
                        "metadata": {
                            "mode": "live",
                            "scope.attributes.public_key": "pk-lf-should-strip",
                            "nested": {"api_key": "sk-should-strip", "keep": "ok"},
                        },
                        "sessionId": "case-xyz",
                    }
                ],
                "meta": {"cursor": "cursor-page-2"},
            },
            {
                "data": [
                    {
                        "id": "obs-gen",
                        "parentObservationId": "obs-root",
                        "traceId": "abc123",
                        "name": "patcher.generate",
                        "type": "GENERATION",
                        "startTime": "2026-04-01T00:00:01.000Z",
                        "endTime": "2026-04-01T00:00:04.500Z",
                        "input": [{"role": "user", "content": "</script><script>alert(1)</script>"}],
                        "output": '{"edits": []}',
                        "model": "deepseek-v4.1-flash",
                        "inputUsage": 100,
                        "outputUsage": 40,
                        "totalUsage": 140,
                        "metadata": {"secret_key": "sk-lf-never"},
                    }
                ],
                "meta": {"cursor": None},
            },
        ]
        calls: list[dict] = []

        def fake_get(url, params, auth, timeout_s):
            calls.append(dict(params))
            return pages[len(calls) - 1]

        settings = LangfuseSettings(
            enabled_mode="true",
            public_key="pk-lf-test",
            secret_key="sk-lf-test",
            host="https://us.cloud.langfuse.com",
        )
        payload = fetch_langfuse_trace(
            "abc123", settings=settings, run_id="run-1", get_fn=fake_get
        )
        self.assertEqual(len(calls), 2)
        self.assertNotIn("cursor", calls[0])
        self.assertEqual(calls[1]["cursor"], "cursor-page-2")
        self.assertEqual(payload["observation_count"], 2)
        self.assertEqual(payload["case_id"], "case-xyz")

        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("pk-lf-should-strip", dumped)
        self.assertNotIn("sk-should-strip", dumped)
        self.assertNotIn("sk-lf-never", dumped)

        gen_obs = next(o for o in payload["observations"] if o["id"] == "obs-gen")
        self.assertEqual(gen_obs["durationMs"], 3500)
        self.assertEqual(gen_obs["usageDetails"], {"input": 100, "output": 40, "total": 140})

        html = render_trace_html(payload)
        self.assertNotIn("</script><script>alert(1)</script>", html)
        self.assertIn("<\\/script><script>alert(1)<\\/script>", html)

    def test_save_run_writes_trace_json_and_load_run_bundle_reads_artifacts(self):
        with TemporaryDirectory() as tmp:
            tracer = LocalTraceTracer(run_id="run-save-01", case_id="case-save")
            state = run_demo("success", tracer=tracer, run_id="run-save-01")
            run_dir = save_run(
                state,
                Path(tmp),
                "success",
                mode="mock",
                run_id="run-save-01",
                trace_payload=tracer.export_trace(),
            )
            self.assertTrue((run_dir / "trace.json").is_file())
            bundle = load_run_bundle(run_dir)
            self.assertEqual(bundle["summary"]["status"], "passed")
            self.assertEqual(len(bundle["attempts"]), 1)
            html = render_trace_html(tracer.export_trace(), run_bundle=bundle)
            self.assertIn("attempt-01", html)


if __name__ == "__main__":
    unittest.main()
