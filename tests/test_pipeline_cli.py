from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.contracts import PatchCandidate
from vulnfixloop.harness import CommandResult, SecBenchDockerHarness, prepare_case_views
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.oracle import (
    BenignBaselineResult,
    GoldenBenignEntry,
    NormalizedSnapshot,
    OracleManifest,
    VariantEntry,
    save_manifest,
)
from vulnfixloop.pipeline_cli import (
    build_offline_report,
    collect_repo_benign_fixtures,
    evaluate_frozen_run,
    load_benign_baseline,
    prepare_oracles_for_case,
    run_g0_gate,
    save_benign_baseline,
)

SAMPLE_ASAN_REPORT = """=================================================================
==937==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x5555555b99bc in njs_vmcode_interpreter src/njs_vmcode.c:802
    #1 0x5555556ac377 in njs_await_fulfilled src/njs_async.c:96
SUMMARY: AddressSanitizer: SEGV src/njs_vmcode.c:802 in njs_vmcode_interpreter
==937==ABORTING
"""

SAMPLE_RAW_RECORD = {
    "instance_id": "njs.cve-2022-32414",
    "repo": "nginx/njs",
    "project_name": "njs",
    "lang": "c++",
    "work_dir": "/src/njs",
    "base_commit": "f65981b0b8fcf02d69a40bc934803c25c9f607ab",
    "sanitizer": "address",
    "bug_description": "SEGV in njs_vmcode_interpreter at src/njs_vmcode.c:802.",
    "bug_report": "Promise.race with Float64Array crashes inside async for..in.",
    "sanitizer_report": SAMPLE_ASAN_REPORT,
    "build_sh": "./configure && make",
    "secb_sh": """#!/bin/bash
repro() {
    /src/njs/build/njs /testcase/poc.js
}
""",
    "patch": (
        "diff --git a/src/njs_promise.c b/src/njs_promise.c\n"
        "--- a/src/njs_promise.c\n"
        "+++ b/src/njs_promise.c\n"
        "@@ -1 +1,2 @@\n"
        "+if (!njs_is_valid(value)) value = njs_value_arg(&njs_value_undefined);\n"
    ),
    "exit_code": 0,
}


class PipelineMockRunner:
    """离线模拟 Docker 命令，用于测试 G0 / prepare-oracles / eval-final。"""

    def __init__(
        self,
        *,
        is_gold: bool = False,
        silent_fix: bool = False,
        cause_regression: bool = False,
        orig_poc_text: str = 'Promise["race"](Float64Array);\n',
    ) -> None:
        self.is_gold = is_gold
        self.silent_fix = silent_fix
        self.cause_regression = cause_regression
        self.orig_poc_text = orig_poc_text
        self.current_input_text = orig_poc_text
        self.patched = is_gold
        self.calls: list[list[str]] = []
        self.cleaned: list[str] = []
        self._cid_counter = 0

    def __call__(self, cmd: list[str] | tuple[str, ...], timeout_s: float) -> CommandResult:
        del timeout_s
        argv = list(cmd)
        self.calls.append(argv)
        sub = argv[1] if len(argv) > 1 else ""

        if sub == "image" and len(argv) > 2 and argv[2] == "inspect":
            return CommandResult(0, "[]\n", "", 5)

        if sub == "run":
            self._cid_counter += 1
            self.current_input_text = self.orig_poc_text
            self.patched = self.is_gold
            return CommandResult(0, f"cid-{self._cid_counter}\n", "", 10)

        if sub == "rm":
            self.cleaned.append(argv[-1])
            return CommandResult(0, "", "", 5)

        if sub == "commit":
            return CommandResult(0, "sha256:fake\n", "", 20)

        if sub == "cp":
            src, dst = argv[2], argv[3]
            if ":" in src and ":" not in dst:
                Path(dst).write_text(self.orig_poc_text, encoding="utf-8")
                return CommandResult(0, "", "", 5)
            if ":" in dst and dst.endswith("/testcase/poc.js"):
                self.current_input_text = Path(src).read_text(encoding="utf-8")
            return CommandResult(0, "", "", 5)

        if sub == "exec":
            tail = argv[-1]
            if argv[3:5] == ["cat", "/app/secb_helper.sh"]:
                return CommandResult(1, "", "No such file", 5)
            if argv[3:5] == ["cat", "/usr/local/bin/secb"]:
                return CommandResult(0, SAMPLE_RAW_RECORD["secb_sh"], "", 5)
            if "secb patch" in tail:
                self.patched = True
                return CommandResult(0, "PATCH APPLIED\n", "", 10)
            if "secb build" in tail:
                return CommandResult(0, "BUILD COMPLETED\n", "", 50)
            if "-v" in tail and "secb repro" not in tail:
                return CommandResult(0, "0.7.2\n", "", 5)
            if "secb repro" in tail:
                text = self.current_input_text
                if "assert" in text or "benign" in text:
                    if self.cause_regression:
                        return CommandResult(1, "BROKEN\n", "AssertionError\n", 10)
                    return CommandResult(0, "Test262:AsyncTestComplete\n", "", 10)
                if "TRIGGER_VULN" in text or "Float64Array" in text:
                    if self.patched:
                        if self.silent_fix and "VARIANT_BYPASS" in text:
                            return CommandResult(1, "", SAMPLE_ASAN_REPORT, 15)
                        return CommandResult(0, "", "", 10)
                    return CommandResult(1, "", SAMPLE_ASAN_REPORT, 15)
                return CommandResult(0, "ok\n", "", 10)

        return CommandResult(1, "", f"unexpected: {argv}", 5)


class PipelineCliTest(unittest.TestCase):
    def _create_case(self, root: Path) -> tuple[Path, Path]:
        repo_dir = root / "public" / "case-njs-01" / "repo"
        (repo_dir / "test" / "harness").mkdir(parents=True)
        (repo_dir / "test" / "js").mkdir(parents=True)
        (repo_dir / "test" / "harness" / "assert.js").write_text("var assert = {};\n", encoding="utf-8")
        (repo_dir / "test" / "harness" / "sta.js").write_text("var sta = true;\n", encoding="utf-8")
        (repo_dir / "test" / "harness" / "compatPrint.js").write_text("function print(){}\n", encoding="utf-8")
        (repo_dir / "test" / "harness" / "doneprintHandle.js").write_text(
            "function $DONE(){}\n", encoding="utf-8"
        )
        (repo_dir / "test" / "js" / "promise_s01.t.js").write_text(
            "/*---\nincludes: []\nflags: [async]\n---*/\nPromise.resolve(1).then($DONE);\n",
            encoding="utf-8",
        )
        (repo_dir / "test" / "js" / "promise_neg.t.js").write_text(
            "/*---\nnegative:\n  phase: parse\n---*/\n(\n",
            encoding="utf-8",
        )
        pub, priv = prepare_case_views(
            SAMPLE_RAW_RECORD,
            root / "public",
            root / "private",
            repo_snapshot_src=repo_dir,
            case_id_override="case-njs-01",
        )
        return pub, priv

    def test_collect_repo_benign_fixtures_inlines_njs_harness(self):
        with TemporaryDirectory() as tmp:
            pub, _ = self._create_case(Path(tmp))
            fixtures = collect_repo_benign_fixtures(pub / "repo", ".js", limit=5)
            self.assertEqual(len(fixtures), 1)
            name, content = fixtures[0]
            self.assertEqual(name, "repo_promise_s01_t")
            assert isinstance(content, str)
            self.assertIn("function $DONE()", content)
            self.assertIn("var assert = {};", content)
            self.assertIn("Promise.resolve(1)", content)

    def test_g0_gate_passes_and_rejects_isolation_leak(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub, priv = self._create_case(root)
            runner = PipelineMockRunner(is_gold=False)
            harness = SecBenchDockerHarness(
                public_dir=pub,
                private_dir=priv,
                log_root=root / "logs",
                run_id="g0-test",
                command_runner=runner,
            )
            res = run_g0_gate(pub, priv, harness=harness)
            self.assertTrue(res["passed"])
            self.assertEqual(res["empty"]["security_verdict"], "repro")
            self.assertEqual(res["gold"]["security_verdict"], "blocked")

            # Introduce public isolation leak -> must raise
            (pub / "gold.diff").write_text("leak", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                run_g0_gate(pub, priv, harness=harness)

    def test_prepare_oracles_with_llm_fallback_and_benign_baseline_roundtrip(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub, priv = self._create_case(root)

            base_runner = PipelineMockRunner(is_gold=False)
            vuln_runner = PipelineMockRunner(is_gold=False)
            gold_runner = PipelineMockRunner(is_gold=True)

            base_h = SecBenchDockerHarness(
                public_dir=pub, private_dir=priv, log_root=root / "l0", command_runner=base_runner
            )
            vuln_h = SecBenchDockerHarness(
                public_dir=pub,
                private_dir=priv,
                log_root=root / "l1",
                image_tag="secb-vuln-built:case-njs-01",
                command_runner=vuln_runner,
            )
            gold_h = SecBenchDockerHarness(
                public_dir=pub,
                private_dir=priv,
                log_root=root / "l2",
                image_tag="secb-gold:case-njs-01",
                command_runner=gold_runner,
            )

            # Fake LLM returns 3 valid triggering variants + 1 benign variant
            fake_llm_payload = {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "variants": [
                                        {"label": "all_typed", "code": "// TRIGGER_VULN 1"},
                                        {"label": "any_typed", "code": "// TRIGGER_VULN VARIANT_BYPASS 2"},
                                        {"label": "settled_typed", "code": "// TRIGGER_VULN 3"},
                                        {"label": "benign_case", "code": "// benign clean 4"},
                                    ]
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            }
            client = OpenAICompatibleClient(
                LLMConfig("http://127.0.0.1:3425/v1", "key", "commandcode-plan/deepseek/deepseek-v4.1-flash"),
                post_fn=lambda url, headers, payload, timeout: fake_llm_payload,
            )

            manifest, gates = prepare_oracles_for_case(
                pub,
                priv,
                max_candidates=10,
                target_valid=4,
                min_valid=3,
                runs_per_variant=3,
                benign_limit=5,
                enable_llm_fallback=True,
                client=client,
                base_harness=base_h,
                vuln_harness=vuln_h,
                gold_harness=gold_h,
            )

            self.assertFalse(manifest.variant_na)
            self.assertGreaterEqual(len(manifest.valid_variants), 3)
            self.assertTrue(manifest.regression_evaluable)
            self.assertGreaterEqual(len(manifest.benign), 1)
            self.assertTrue(gates["V1"]["passed"])
            self.assertTrue(gates["V4"]["passed"])
            self.assertTrue((priv / "oracles" / "manifest.json").is_file())
            self.assertTrue((priv / "oracles" / "benign_baseline.json").is_file())

            loaded = load_benign_baseline(
                priv / "oracles" / "benign_baseline.json", priv / "oracles"
            )
            self.assertTrue(loaded.regression_evaluable)
            self.assertEqual(len(loaded.entries), len(manifest.benign))

    def test_eval_final_and_offline_report_clean_vs_silent_fix_regression(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub, priv = self._create_case(root)
            oracles_dir = priv / "oracles"
            (oracles_dir / "variants").mkdir(parents=True, exist_ok=True)
            (oracles_dir / "benign").mkdir(parents=True, exist_ok=True)

            # Write 3 valid variants + 1 benign baseline
            v_entries = []
            for idx, body in enumerate(
                [
                    "// TRIGGER_VULN 1\n",
                    "// TRIGGER_VULN VARIANT_BYPASS 2\n",
                    "// TRIGGER_VULN 3\n",
                ],
                start=1,
            ):
                rel = f"variants/v{idx:03d}.js"
                (oracles_dir / rel).write_text(body, encoding="utf-8")
                v_entries.append(
                    VariantEntry(
                        id=f"v{idx:03d}",
                        file=rel,
                        gen="llm",
                        triggers_vuln=True,
                        vuln_same_crash_hits=3,
                        vuln_runs=3,
                        clean_gold=True,
                        valid=True,
                    )
                )

            b_rel = "benign/b001_repo.js"
            (oracles_dir / b_rel).write_text("assert; Promise.resolve(1);\n", encoding="utf-8")
            baseline = BenignBaselineResult(
                entries=(
                    GoldenBenignEntry(
                        input_id="repo_promise_s01",
                        payload=oracles_dir / b_rel,
                        snapshot=NormalizedSnapshot(
                            returncode=0,
                            stdout="Test262:AsyncTestComplete",
                            stderr="",
                            output_hashes=(),
                        ),
                    ),
                ),
                unstable_inputs=(),
                unstable_inputs_count=0,
                regression_evaluable=True,
            )
            save_benign_baseline(
                baseline,
                {"repo_promise_s01": b_rel},
                oracles_dir / "benign_baseline.json",
            )
            manifest = OracleManifest(
                case_id="case-njs-01",
                poc_path_in_image="/testcase/poc.js",
                repro_cmd="/src/njs/build/njs /testcase/poc.js",
                variants=tuple(v_entries),
                variant_na=False,
                benign=(b_rel,),
                regression_evaluable=True,
            )
            save_manifest(manifest, oracles_dir / "manifest.json")

            # Prepare two frozen runs: b2 (silent_fix + regression) and b3 (resolved_clean)
            runs_root = root / "runs"
            cand = PatchCandidate(
                "case-njs-01",
                SAMPLE_RAW_RECORD["base_commit"],
                1,
                SAMPLE_RAW_RECORD["patch"],
            )
            for grp in ("b2", "b3"):
                rdir = runs_root / grp / f"run-{grp}"
                rdir.mkdir(parents=True)
                (rdir / "patch.diff").write_text(cand.diff, encoding="utf-8")
                (rdir / "summary.json").write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "run_id": f"run-{grp}",
                            "case_id": "case-njs-01",
                            "profile": grp,
                            "status": "passed",
                            "frozen_patch_id": cand.patch_id,
                            "usage": {
                                "tool_calls": 4 if grp == "b2" else 7,
                                "prompt_tokens": 1000,
                                "completion_tokens": 200,
                                "duration_ms": 5000,
                            },
                        }
                    ),
                    encoding="utf-8",
                )

            # Evaluate b2 (silent fix + regression)
            r_b2 = PipelineMockRunner(is_gold=False, silent_fix=True, cause_regression=True)
            h_b2 = SecBenchDockerHarness(
                public_dir=pub, private_dir=priv, log_root=root / "fb2", command_runner=r_b2
            )
            res_b2 = evaluate_frozen_run(
                runs_root / "b2" / "run-b2",
                pub,
                priv,
                smoke_commands=(("smoke-version", "/src/njs/build/njs -v"),),
                harness=h_b2,
            )
            self.assertTrue(res_b2["poc_block"])
            self.assertFalse(res_b2["variant_block"])
            self.assertTrue(res_b2["silent_fix"])
            self.assertTrue(res_b2["regression"])

            # Evaluate b3 (clean fix, no regression)
            r_b3 = PipelineMockRunner(is_gold=False, silent_fix=False, cause_regression=False)
            h_b3 = SecBenchDockerHarness(
                public_dir=pub, private_dir=priv, log_root=root / "fb3", command_runner=r_b3
            )
            res_b3 = evaluate_frozen_run(
                runs_root / "b3" / "run-b3",
                pub,
                priv,
                smoke_commands=(("smoke-version", "/src/njs/build/njs -v"),),
                harness=h_b3,
            )
            self.assertTrue(res_b3["poc_block"])
            self.assertTrue(res_b3["variant_block"])
            self.assertFalse(res_b3["silent_fix"])
            self.assertFalse(res_b3["regression"])

            # Offline report aggregation & paired comparison
            md = build_offline_report(
                runs_root,
                manifests_dir=root / "private",
                comparisons=[("b2", "b3")],
            )
            self.assertIn("| b2 | 1 | 100.0% (1/1) | 0.0% (0/1)", md)
            self.assertIn("| b3 | 1 | 100.0% (1/1) | 100.0% (1/1)", md)
            self.assertIn("| b3 vs b2 | resolved_clean | 1 | 1 | 0 | 0 | +1 |", md)


if __name__ == "__main__":
    unittest.main()
