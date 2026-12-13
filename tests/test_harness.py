import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from vulnfixloop.contracts import PatchCandidate
from vulnfixloop.harness import CommandResult, DockerHarness
from vulnfixloop.prepare_case import prepare_case


class FakeDocker:
    def __init__(self, failure=None, output="", host_timeout=False):
        self.failure = failure
        self.output = output
        self.host_timeout = host_timeout
        self.calls = []
        self.timeouts = []

    def __call__(self, argv, log, timeout):
        self.calls.append(argv)
        self.timeouts.append(timeout)
        stage = ("create" if "create" in argv else "build" if argv[-1] == "secb build"
                 else "repro" if "secb repro" in argv[-1] else "apply" if argv[-1] == "secb patch"
                 else "cleanup" if "rm" in argv else "other")
        fails = stage == self.failure
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(self.output if fails else "ok\n", encoding="utf-8")
        return CommandResult(1 if fails else 0, fails and self.host_timeout)


class HarnessTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        snapshot = self.root / "source"
        snapshot.mkdir()
        (snapshot / "parse.c").write_text("int main(void) { return 0; }\n")
        (snapshot / ".git").mkdir()
        (snapshot / ".git" / "future-commit").write_text("gold secret")
        self.meta = {"instance_id": "demo.cve-2020-1234", "base_commit": "abc123",
                     "work_dir": "/src/demo", "bug_description": "CVE-2020-1234 bounds check",
                     "sanitizer_report": "ERROR: AddressSanitizer: heap-buffer-overflow",
                     "patch": "PRIVATE GOLD DIFF", "exit_code": 1}
        self.public = prepare_case(self.meta, "case-001", snapshot, self.root / "data",
                                   poc_path_in_image="/testcase/poc", baseline_reproduced=True,
                                   functional_checks={"smoke-help": "demo --help"})
        self.private = self.root / "data/private/case-001/meta.json"

    def harness(self, runner=None, **kwargs):
        return DockerHarness(self.public, self.private, self.root / "logs", run_id="run-001",
                             runner=runner or FakeDocker(), **kwargs)

    def candidate(self, harness):
        case = harness.load_case()
        return case, PatchCandidate(case.case_id, case.base_commit, 1, "--- a/parse.c\n+++ b/parse.c\n")

    def test_public_view_redacts_and_separates_gold_history(self):
        harness = self.harness()
        case = harness.load_case()
        self.assertNotIn("CVE-", case.description)
        self.assertEqual(case.source, "")
        self.assertFalse((Path(case.snapshot_ref) / ".git").exists())
        self.assertNotIn("exit_code", self.public.read_text(encoding="utf-8"))
        self.assertEqual((self.private.parent / "gold.diff").read_text(), "PRIVATE GOLD DIFF")
        self.assertTrue(case.baseline_reproduced)

    def test_private_fields_in_public_rejected(self):
        raw = json.loads(self.public.read_text(encoding="utf-8"))
        raw["patch"] = "gold"
        self.public.write_text(json.dumps(raw))
        with self.assertRaises(ValueError):
            self.harness().load_case()

    def test_observation_cannot_point_into_private_directory(self):
        raw = json.loads(self.public.read_text(encoding="utf-8"))
        raw["observation_refs"][0]["artifact_ref"] = "../../private/case-001/gold.diff"
        self.public.write_text(json.dumps(raw))
        with self.assertRaises(ValueError):
            self.harness().load_case()

    def test_success_stages_identity_logs_and_cleanup(self):
        runner = FakeDocker()
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        records = harness.check_candidate(case, candidate, 1)
        self.assertEqual([r.stage for r in records], ["apply", "build", "repro", "functional"])
        self.assertTrue(all(r.status == "ok" and r.patch_id == candidate.patch_id for r in records))
        self.assertTrue(all((harness.logs_root / r.log_ref).is_file() for r in records))
        self.assertEqual(runner.calls[-1][1:3], ["rm", "-f"])
        create = next(c for c in runner.calls if "create" in c)
        self.assertNotIn("--volume", create)
        self.assertIn("none", create)

    def test_fresh_container_for_each_candidate(self):
        runner = FakeDocker()
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        harness.check_candidate(case, candidate, 1)
        harness.check_candidate(case, candidate, 2)
        names = [c[c.index("--name")+1] for c in runner.calls if "create" in c]
        self.assertEqual(len(set(names)), 2)

    def test_apply_and_build_short_circuit(self):
        for stage, count, reason in (("apply", 1, "apply_failed"), ("build", 2, "build_failed")):
            with self.subTest(stage=stage):
                runner = FakeDocker(stage)
                harness = self.harness(runner)
                case, candidate = self.candidate(harness)
                records = harness.check_candidate(case, candidate, 1)
                self.assertEqual(len(records), count)
                self.assertEqual(records[-1].reason_code, reason)
                self.assertIn("rm", runner.calls[-1])

    def test_sanitizer_before_large_tail_is_detected_and_bounded(self):
        runner = FakeDocker("repro", "ERROR: AddressSanitizer: heap-buffer-overflow\n" + "noise\n"*10000)
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        record = harness.check_candidate(case, candidate, 1)[-1]
        self.assertEqual(record.reason_code, "sanitizer_triggered")
        self.assertLessEqual(len(record.detail.encode()), 2048)
        self.assertGreater((harness.logs_root / record.log_ref).stat().st_size, 50000)

    def test_msan_and_ubsan(self):
        for text in ("WARNING: MemorySanitizer: use-of-uninitialized-value", "file.c:4: runtime error: out of bounds"):
            runner = FakeDocker("repro", text)
            harness = self.harness(runner)
            case, candidate = self.candidate(harness)
            self.assertEqual(harness.check_candidate(case, candidate, 1)[-1].reason_code, "sanitizer_triggered")

    def test_host_timeout_kills_container_and_is_not_success(self):
        runner = FakeDocker("build", host_timeout=True)
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        record = harness.check_candidate(case, candidate, 1)[-1]
        self.assertEqual(record.status, "timeout")
        self.assertTrue(any("kill" in c for c in runner.calls))

    def test_missing_image_returns_infra_error_and_real_log(self):
        runner = FakeDocker("create", "Error response from daemon: No such image: demo\n")
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        record = harness.check_candidate(case, candidate, 1)[0]
        self.assertEqual(record.reason_code, "infra_error")
        self.assertIsNone(record.returncode)
        self.assertTrue((harness.logs_root / record.log_ref).is_file())
        self.assertIn("No such image", (harness.logs_root / record.log_ref).read_text())
        self.assertIn("No such image", record.detail)
        self.assertIn("rm", runner.calls[-1])

    def test_cleanup_failure_is_reported(self):
        harness = self.harness(FakeDocker("cleanup"))
        case, candidate = self.candidate(harness)
        self.assertEqual(harness.check_candidate(case, candidate, 1)[-1].check_id, "container-cleanup")

    def test_baseline_mismatch_rejected_before_docker(self):
        runner = FakeDocker()
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        with self.assertRaises(ValueError):
            harness.check_candidate(case, replace(candidate, base_commit="other"), 1)
        self.assertEqual(runner.calls, [])

    def test_development_cannot_run_held_out_inputs(self):
        harness = self.harness()
        case, candidate = self.candidate(harness)
        env = harness.setup(case.case_id, patch_id=candidate.patch_id, attempt=1)
        with self.assertRaises(ValueError):
            harness.run_input(env, "variant", None, "v001")
        with self.assertRaises(ValueError):
            harness.run_input(env, "functional", "private.bin", "r1-b001")

    def test_final_reuses_built_container_for_inputs(self):
        runner = FakeDocker()
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        env = harness.setup(case.case_id, patch_id=candidate.patch_id, attempt=1, scope="final")
        harness.build_project(env)
        input_file = self.root / "v001.bin"
        input_file.write_bytes(b"variant")
        for check in ("v001", "v002"):
            harness.run_input(env, "variant", str(input_file), check)
        self.assertEqual(sum(c[-1] == "secb build" for c in runner.calls), 1)
        self.assertEqual(sum("create" in c for c in runner.calls), 1)

    def test_gold_image_is_committed_only_after_success(self):
        runner = FakeDocker()
        records = self.harness(runner).build_gold_image("vulnfixloop/case-001:gold")
        self.assertTrue(all(r.status == "ok" for r in records))
        self.assertEqual(sum("commit" in c for c in runner.calls), 1)
        failed = FakeDocker("build")
        records = self.harness(failed).build_gold_image("vulnfixloop/case-001:gold")
        self.assertEqual(records[-1].reason_code, "build_failed")
        self.assertFalse(any("commit" in c for c in failed.calls))

    def test_gold_commit_uses_configured_storage_timeout(self):
        runner = FakeDocker()
        harness = self.harness(runner, commit_timeout_s=777)
        harness.build_gold_image("vulnfixloop/case-001:gold")
        commit_timeout = next(t for argv, t in zip(runner.calls, runner.timeouts) if "commit" in argv)
        self.assertEqual(commit_timeout, 777)
        self.assertEqual(self.harness().commit_timeout_s, 900)

    def test_exit_codes_and_zero_exit_sanitizer(self):
        for code, text, expected in ((124, "", "timeout"), (137, "", "timeout"),
                                     (66, "bad input", "test_failed"),
                                     (0, "ERROR: AddressSanitizer: overflow", "sanitizer_triggered"),
                                     (1, "Cannot connect to the Docker daemon", "infra_error")):
            with self.subTest(code=code, expected=expected):
                fake = FakeDocker()
                def runner(argv, log, timeout):
                    result = fake(argv, log, timeout)
                    if "secb repro" in argv[-1]:
                        log.write_text(text, encoding="utf-8")
                        return CommandResult(code)
                    return result
                harness = self.harness(runner)
                case, candidate = self.candidate(harness)
                self.assertEqual(harness.check_candidate(case, candidate, 1)[-1].reason_code, expected)

    def test_mismatched_private_metadata_fails_before_container_creation(self):
        fake = FakeDocker()
        harness = self.harness(fake)
        harness.meta["base_commit"] = "different"
        case, candidate = self.candidate(harness)
        with self.assertRaises(ValueError):
            harness.check_candidate(case, candidate, 1)
        self.assertEqual(fake.calls, [])

    def test_unknown_baseline_is_not_assumed_reproduced(self):
        raw = json.loads(self.public.read_text(encoding="utf-8"))
        raw.pop("baseline_reproduced")
        self.public.write_text(json.dumps(raw), encoding="utf-8")
        self.assertIsNone(self.harness().load_case().baseline_reproduced)

    def test_preparation_refuses_to_overwrite_existing_case(self):
        with self.assertRaises(FileExistsError):
            prepare_case(self.meta, "case-001", self.root / "source", self.root / "data",
                         poc_path_in_image="/testcase/poc")

    def test_functional_usage_exit_code_is_configurable(self):
        runner = FakeDocker()
        harness = self.harness(runner)
        harness.meta["functional_checks"] = {"smoke-help": "demo -h"}
        harness.meta["functional_exit_ok"] = {"smoke-help": [0, 1]}
        case, candidate = self.candidate(harness)
        harness.check_candidate(case, candidate, 1)
        functional = [call for call in runner.calls if "demo -h" in " ".join(call)]
        self.assertTrue(functional)
        self.assertIn("case $rc in 0|1)", functional[-1][-1])

    def test_format_patch_preamble_is_stripped(self):
        patch = (
            "From 0123456789abcdef Mon Sep 17 00:00:00 2001\n"
            "From: Example <example@example.com>\n"
            "Subject: [PATCH] fix bounds check\n\n"
            "---\n parse.c | 1 +\n 1 file changed, 1 insertion(+)\n\n"
            "diff --git a/parse.c b/parse.c\n"
            "--- a/parse.c\n+++ b/parse.c\n@@ -1 +1 @@\n"
            "-int main(void) { return 0; }\n+int main(void) { return 1; }\n"
        )
        public = prepare_case(dict(self.meta, patch=patch), "case-002",
                              self.root / "source", self.root / "data",
                              poc_path_in_image="/testcase/poc")
        gold = (public.parents[2] / "private" / "case-002" / "gold.diff").read_text(
            encoding="utf-8")
        self.assertTrue(gold.startswith("diff --git a/parse.c"))

    def test_missing_functional_configuration_is_not_fabricated_pass(self):
        harness = self.harness()
        harness.meta["functional_checks"] = {}
        original_runner = harness.runner
        def runner(argv, log, timeout):
            result = original_runner(argv, log, timeout)
            if "VULNFIXLOOP_MISSING_POC" in argv[-1]:
                log.write_text("VULNFIXLOOP_MISSING_POC\n")
                return CommandResult(66)
            return result
        harness.runner = runner
        case, candidate = self.candidate(harness)
        self.assertEqual(harness.check_candidate(case, candidate, 1)[-1].reason_code, "missing_observation")

    def test_development_feedback_redacts_ids_but_preserves_private_raw_logs(self):
        runner = FakeDocker("repro", "ERROR: AddressSanitizer in njs.cve-2023-27727\n")
        harness = self.harness(runner)
        case, candidate = self.candidate(harness)
        record = harness.check_candidate(case, candidate, 1)[-1]
        self.assertEqual(record.reason_code, "sanitizer_triggered")
        self.assertNotIn("cve-2023-27727", record.detail.lower())
        self.assertIn("cve-2023-27727", (harness.logs_root / record.log_ref).read_text().lower())
        failed = self.harness(FakeDocker("create", "No image njs.cve-2023-27727"))
        case, candidate = self.candidate(failed)
        self.assertNotIn("cve-2023-27727", failed.check_candidate(case, candidate, 1)[0].detail.lower())


if __name__ == "__main__":
    unittest.main()
