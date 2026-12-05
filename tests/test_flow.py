import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vulnfixloop.__main__ import run_demo
from vulnfixloop.artifacts import save_run
from vulnfixloop.contracts import ExecutionRecord, PatchCandidate
from vulnfixloop.verification import verify_candidate


class FlowTest(unittest.TestCase):
    def test_success(self):
        state = run_demo("success", max_attempts=3)
        self.assertEqual(state["status"], "passed")
        self.assertEqual(state["verify"].security_verdict, "blocked")
        self.assertEqual(state["verify"].regression_status, "pass")
        self.assertEqual(state["verify"].scope, "development")
        self.assertEqual(len(state["verify"].checks), 4)
        self.assertEqual(
            [event["stage"] for event in state["trajectory"]],
            ["prepare", "diagnose", "patch", "verify", "finish"],
        )

    def test_regression_rewrites_patch(self):
        state = run_demo("regression", max_attempts=3)
        first, second = state["rounds"]
        self.assertEqual(state["status"], "passed")
        self.assertEqual(first[2].security_verdict, "blocked")
        self.assertEqual(first[2].regression_status, "fail")
        self.assertEqual(first[2].failure_type, "candidate_failed")
        self.assertEqual(second[2].regression_status, "pass")
        self.assertNotEqual(first[0].patch_id, second[0].patch_id)
        self.assertEqual([step[0].root_cause_version for step in state["rounds"]], [1, 1])

    def test_root_conflict_refreshes_analysis(self):
        state = run_demo("root-conflict", max_attempts=3)
        first, second = state["rounds"]
        self.assertEqual(state["status"], "passed")
        self.assertEqual(first[2].security_verdict, "repro")
        self.assertEqual(first[2].failure_type, "root_cause_conflict")
        self.assertEqual(second[2].security_verdict, "blocked")
        self.assertEqual([report.version for report in state["analyses"]], [1, 2])
        self.assertEqual([step[0].root_cause_version for step in state["rounds"]], [1, 2])
        self.assertGreater(
            len(state["analyses"][1].evidence_refs),
            len(state["analyses"][0].evidence_refs),
        )

    def test_infra_and_budget_have_distinct_endings(self):
        for scenario, expected in [
            ("infra-error", "inconclusive"),
            ("regression", "budget_exhausted"),
            ("root-conflict", "budget_exhausted"),
        ]:
            with self.subTest(scenario=scenario):
                state = run_demo(scenario, max_attempts=1)
                self.assertEqual(state["status"], expected)
                self.assertEqual(len(state["rounds"]), 1)

    def test_tool_call_budget_stops_early(self):
        state = run_demo("success", max_attempts=3, max_tool_calls=1)
        self.assertEqual(state["status"], "budget_exhausted")
        self.assertEqual(state["rounds"], ())

    def test_missing_evidence_ends_before_patch(self):
        state = run_demo("missing-evidence", max_attempts=3)
        self.assertEqual(state["status"], "needs_evidence")
        self.assertEqual(state["rounds"], ())

    def test_not_reproducible_ends_before_diagnose(self):
        state = run_demo("not-reproducible", max_attempts=3)
        self.assertEqual(state["status"], "not_reproducible")
        self.assertEqual(state["analyses"], ())
        self.assertEqual(state["rounds"], ())
        self.assertEqual(
            [event["stage"] for event in state["trajectory"]],
            ["prepare", "finish"],
        )

    def test_patch_id_normalizes_line_endings(self):
        lf = PatchCandidate("c1", "abc", 1, "--- a/f\n+++ b/f\n-x\n+y\n")
        crlf = PatchCandidate("c1", "abc", 1, "--- a/f\r\n+++ b/f\r\n-x\r\n+y\r\n")
        self.assertEqual(lf.patch_id, crlf.patch_id)

    def test_verify_build_failure_maps_to_candidate_failed(self):
        candidate = PatchCandidate("c1", "abc", 1, "--- a/f\n+++ b/f\n-x\n+y\n")
        records = (
            ExecutionRecord(candidate.patch_id, "apply", "ok", "none", "git-apply", 0, 10, "log#0", "ok"),
            ExecutionRecord(
                candidate.patch_id,
                "build",
                "error",
                "build_failed",
                "secb-build",
                2,
                500,
                "log#1",
                "编译报错",
            ),
        )
        report = verify_candidate(candidate, records, "final")
        self.assertEqual(report.scope, "final")
        self.assertEqual(report.security_verdict, "inconclusive")
        self.assertEqual(report.regression_status, "inconclusive")
        self.assertEqual(report.failure_type, "candidate_failed")

    def test_archive_binds_results_to_attempts(self):
        state = run_demo("root-conflict", max_attempts=3)
        with TemporaryDirectory() as folder:
            output = Path(folder)
            run_dir = save_run(state, output, "root-conflict")
            second_run_dir = save_run(state, output, "root-conflict")
            self.assertNotEqual(run_dir, second_run_dir)
            final = json.loads((run_dir / "verify.json").read_text(encoding="utf-8"))
            candidate = json.loads(
                (run_dir / "attempt-02" / "candidate.json").read_text(encoding="utf-8")
            )
            execution = json.loads(
                (run_dir / "attempt-02" / "execution.json").read_text(encoding="utf-8")
            )
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(final["patch_id"], candidate["patch_id"])
            self.assertEqual(candidate["root_cause_version"], 2)
            self.assertEqual(final["scope"], "development")
            self.assertEqual(final["security_verdict"], "blocked")
            self.assertEqual(final["regression_status"], "pass")
            self.assertEqual(final["mode"], "mock")
            self.assertEqual(len(execution["records"]), 4)
            self.assertGreater(summary["usage"]["tool_calls"], 0)
            self.assertTrue((run_dir / "root_cause-01.json").is_file())

    def test_archive_handles_not_reproducible(self):
        state = run_demo("not-reproducible", max_attempts=3)
        with TemporaryDirectory() as folder:
            run_dir = save_run(state, Path(folder), "not-reproducible")
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "not_reproducible")
            self.assertFalse((run_dir / "root_cause.json").exists())


if __name__ == "__main__":
    unittest.main()
