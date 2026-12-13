import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.experiment_report import collect, render_markdown, summarize


def write_summary(root: Path, run: str, **fields):
    folder = root / run
    folder.mkdir(parents=True)
    payload = {"mode": "real", "case_id": "case-001", "status": "passed", "resolved": True,
               "run_id": run, "attempts": 1, "failure_type": "none", "model": "m",
               "enable_subagents": True,
               "budget": {"max_attempts": 3, "max_tool_calls": 30},
               "usage": {"prompt_tokens": 10, "completion_tokens": 5, "duration_ms": 1000}}
    payload.update(fields)
    (folder / "summary.json").write_text(json.dumps(payload), encoding="utf-8")


class ExperimentReportTest(unittest.TestCase):
    def test_latest_per_case_and_rates(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_summary(root, "run-a", resolved=False, status="budget_exhausted",
                          failure_type="candidate_failed", attempts=3)
            write_summary(root, "run-b", resolved=True, status="passed", failure_type="none")
            write_summary(root, "run-c", case_id="case-002", resolved=False,
                          status="needs_evidence", failure_type="none", attempts=0)
            rows = collect(root)
            self.assertEqual({row["run_id"] for row in rows}, {"run-b", "run-c"})
            stats = summarize(rows)
            self.assertEqual((stats["cases"], stats["resolved"]), (2, 1))
            self.assertEqual(stats["resolved_rate"], 0.5)
            self.assertEqual(stats["failures"], {"needs_evidence": 1})
            text = render_markdown(rows, stats)
            self.assertIn("case-002", text)
            self.assertIn("成功率 0.5", text)

    def test_mock_runs_are_ignored(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_summary(root, "mock-run", mode="mock")
            self.assertEqual(collect(root), [])

    def test_experiment_log_is_authoritative(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            # summary.json alone has no resolved/poc_blocked fields; the append-only
            # log written by real_run carries them and must win.
            write_summary(root, "run-old", resolved=False, status="budget_exhausted")
            rows = [{
                "run_id": "b3-run", "case_id": "case-001", "mode": "real",
                "status": "passed", "resolved": True, "poc_blocked": True,
                "attempts": 1, "failure_type": "none", "model": "m",
                "enable_subagents": True, "diagnosis_source": "agent",
                "budget": {"max_attempts": 3, "max_tool_calls": 60},
                "usage": {"prompt_tokens": 7, "completion_tokens": 3, "duration_ms": 100},
            }]
            (root / "experiment-log.jsonl").write_text(
                "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            collected = collect(root)
            self.assertEqual([row["run_id"] for row in collected], ["b3-run"])
            stats = summarize(collected)
            self.assertEqual(stats["resolved"], 1)
            self.assertEqual(stats["poc_blocked"], 1)


if __name__ == "__main__":
    unittest.main()
