import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vulnfixloop.__main__ import run_demo
from vulnfixloop.artifacts import save_run


class FlowTest(unittest.TestCase):
    def test_success(self):
        state = run_demo("success", 3)
        self.assertEqual(state["status"], "passed")
        self.assertEqual(
            [event["stage"] for event in state["trajectory"]],
            ["prepare", "diagnose", "patch", "verify", "finish"],
        )

    def test_regression_rewrites_patch(self):
        state = run_demo("regression", 3)
        first, second = state["rounds"]
        self.assertEqual(state["status"], "passed")
        self.assertEqual(first[2].failure_type, "candidate_failed")
        self.assertNotEqual(first[0].patch_id, second[0].patch_id)
        self.assertEqual([step[0].root_cause_version for step in state["rounds"]], [1, 1])

    def test_root_conflict_refreshes_analysis(self):
        state = run_demo("root-conflict", 3)
        self.assertEqual(state["status"], "passed")
        self.assertEqual([report.version for report in state["analyses"]], [1, 2])
        self.assertEqual([step[0].root_cause_version for step in state["rounds"]], [1, 2])

    def test_infra_and_budget_have_distinct_endings(self):
        for scenario, expected in [
            ("infra-error", "inconclusive"),
            ("regression", "budget_exhausted"),
            ("root-conflict", "budget_exhausted"),
        ]:
            with self.subTest(scenario=scenario):
                state = run_demo(scenario, 1)
                self.assertEqual(state["status"], expected)
                self.assertEqual(len(state["rounds"]), 1)

    def test_missing_evidence_ends_before_patch(self):
        state = run_demo("missing-evidence", 3)
        self.assertEqual(state["status"], "needs_evidence")
        self.assertEqual(state["rounds"], ())

    def test_archive_binds_results_to_attempts(self):
        state = run_demo("root-conflict", 3)
        with TemporaryDirectory() as folder:
            output = Path(folder)
            run_dir = save_run(state, output, "root-conflict")
            second_run_dir = save_run(state, output, "root-conflict")
            self.assertNotEqual(run_dir, second_run_dir)
            final = json.loads((run_dir / "verify.json").read_text(encoding="utf-8"))
            candidate = json.loads(
                (run_dir / "attempt-02" / "candidate.json").read_text(encoding="utf-8")
            )
            self.assertEqual(final["patch_id"], candidate["patch_id"])
            self.assertEqual(candidate["root_cause_version"], 2)
            self.assertEqual(final["scope"], "development")
            self.assertEqual(final["mode"], "mock")
            self.assertTrue((run_dir / "root_cause-01.json").is_file())


if __name__ == "__main__":
    unittest.main()
