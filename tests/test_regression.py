from dataclasses import asdict, replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from vulnfixloop.__main__ import _parse_command, run_case
from vulnfixloop.contracts import (
    Budget, CaseInput, ExecutionRecord, PatchCandidate, RootCauseReport, Usage,
)
from vulnfixloop.graph import build_graph, select_final_candidate
from vulnfixloop.harness import CommandResult
from vulnfixloop.llm import LLMResponse
from vulnfixloop.observability import MemoryTracer
from vulnfixloop.regression import LLMRegressionAgent, RegressionConfig
from vulnfixloop.regression_tools import load_public_rules
from vulnfixloop.verification import verify_candidate


def response(*tests):
    return LLMResponse(json.dumps({"tests": tests}), "fake", Usage(0, 11, 2, 4), {})


class RegressionAgentTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.public = self.root / "public"
        self.public.mkdir()
        self.case = CaseInput("theme", "abc", "theme", str(self.public), work_dir="/src/theme")
        (self.public / "case.json").write_text(json.dumps(asdict(self.case)))
        self.catalog = self.public / "regression.json"
        self.analysis = RootCauseReport(
            "theme", "abc", 1, "ready", "theme", (), ("theme.py:resolve",), ("light theme",)
        )
        self.candidate = PatchCandidate("theme", "abc", 1, "--- a/ui.py\n+++ b/ui.py\n+display()\n")
        self.light = {
            "id": "light", "behavior": "light theme", "paths": ["theme.py"],
            "source": "spec", "ref": "docs/theme#light", "adapter": "theme",
            "input": "light", "stdout": "light\n", "allow_padding": True,
        }
        self.dark = {
            "id": "dark", "behavior": "dark theme", "paths": ["ui.py"],
            "source": "baseline", "ref": "public-observations#dark", "adapter": "theme",
            "input": "dark", "observations": ["dark\n", "dark\n"],
        }
        self.static = {
            "id": "help", "behavior": "print help", "paths": [], "source": "existing",
            "check_id": "smoke-help", "ref": "tests/help",
        }
        self.client = Mock()

    def write_rules(self, *rules):
        self.catalog.write_text(json.dumps({"case_id": "theme", "base_commit": "abc", "rules": rules}))

    def agent(self, *rules, config=RegressionConfig()):
        self.write_rules(*rules)
        loaded = load_public_rules(self.public, self.case, ("smoke-help",), ("theme",))
        return LLMRegressionAgent(self.client, loaded, ("smoke-help",), config)

    def record(self, stage, check_id):
        return ExecutionRecord(self.candidate.patch_id, stage, "ok", "none", check_id, 0, 1, "log", "ok")

    def test_reject_unknown_commands_assertions_and_unstable_baseline(self):
        agent = self.agent(self.light, {**self.dark, "paths": [], "observations": ["dark", "other"]})
        self.client.chat.side_effect = [
            response({"rule": "light", "command": "ignored"}, {"rule": "light", "stdout": "other"},
                     {"rule": "light", "input": "notApproved"}, {"rule": "dark"}),
            response({"rule": "light", "input": " light "}),
        ]
        plan = agent.plan_base(self.case, self.analysis, None, Budget())
        self.assertEqual(plan.requests, 2)
        self.assertEqual(plan.usage, Usage(0, 22, 4, 8))
        self.assertEqual(plan.rejected.count("invalid_fields"), 2)
        self.assertIn("unapproved_input", plan.rejected)
        self.assertIn("unstable_baseline", plan.rejected)
        self.assertEqual(plan.suite.uncovered_requirements, ("rule-dark",))
        self.assertEqual(len(plan.suite.tests), 1)
        self.assertEqual(plan.suite.tests[0].expected_stdout, "light\n")

    def test_base_and_incremental_are_monotonic_across_versions(self):
        agent = self.agent(self.light, self.dark, self.static)
        self.client.chat.side_effect = [
            response({"rule": "light"}), response({"rule": "dark"}, {"rule": "light"}),
            response({"rule": "light", "stdout": "changed"}),
        ]
        base = agent.plan_base(self.case, self.analysis, None, Budget())
        extension = agent.extend(self.case, self.analysis, self.candidate, base.suite, Budget())
        self.assertEqual(len(extension.added), 1)
        self.assertEqual(extension.reused, base.added)
        self.assertEqual(extension.suite.parent_suite_id, base.suite.suite_id)
        self.assertEqual(extension.suite.uncovered_requirements, ())
        self.assertEqual(extension.suite.planned_ids.count("smoke-help"), 1)
        context = json.loads(self.client.chat.call_args.args[0][1]["content"])
        self.assertEqual(context["diff"], self.candidate.diff)
        self.assertEqual(context["missing"], ["rule-dark"])
        updated = agent.plan_base(self.case, replace(self.analysis, version=2), extension.suite, Budget())
        self.assertEqual(updated.suite.tests, extension.suite.tests)
        self.assertEqual(updated.suite.suite_id, extension.suite.suite_id)
        self.assertEqual(updated.suite.root_cause_version, 2)
        with self.assertRaises(ValueError):
            agent.extend(self.case, self.analysis, self.candidate, updated.suite, Budget())

    def test_budget_and_test_limit(self):
        agent = self.agent(self.light, self.dark, config=RegressionConfig(total_limit=1))
        self.client.chat.side_effect = [
            response({"rule": "light"}), response({"rule": "dark"}),
        ]
        first = agent.plan_base(self.case, self.analysis, None, Budget(max_loops=0))
        self.assertEqual(first.requests, 0)
        self.assertTrue(first.suite.uncovered_requirements)
        second = agent.plan_base(self.case, self.analysis, None, Budget())
        extended = agent.extend(self.case, self.analysis, self.candidate, second.suite, Budget())
        self.assertIn("test_limit", extended.rejected)
        self.assertEqual(extended.suite.uncovered_requirements, ("rule-dark",))

    def test_invalid_catalog_and_symlink_rejected(self):
        for rule in ({**self.light, "command": "ignored"}, {**self.light, "input": "../other"},
                     {**self.light, "source": "candidate"}, {**self.light, "ref": "private/meta.json"}):
            with self.assertRaises(ValueError):
                self.agent(rule)
        self.write_rules(self.light)
        with self.assertRaises(ValueError):
            load_public_rules(self.public, replace(self.case, base_commit="other"), (), ())
        self.catalog.unlink()
        self.catalog.symlink_to(self.root / "missing")
        with self.assertRaises(ValueError):
            load_public_rules(self.public, self.case, (), ())

    def test_static_is_planned_even_if_complete_and_ids_must_match(self):
        agent = self.agent(self.static)
        self.client.chat.return_value = response()
        plan = agent.plan_base(self.case, replace(self.analysis, preserve=("print help",)), None, Budget())
        self.assertEqual(plan.requests, 1)
        self.assertFalse(plan.suite.uncovered_requirements)
        repro = self.record("repro", "orig-poc")
        smoke = self.record("functional", "smoke-help")
        for records in ((repro,), (repro, smoke, smoke), (repro, replace(smoke, check_id="unknown"))):
            with self.subTest(records=records):
                report = verify_candidate(self.candidate, records, regression_suite=plan.suite)
                self.assertEqual(report.regression_status, "inconclusive")
                self.assertEqual(report.security_verdict, "blocked")
                self.assertEqual(report.regression_coverage.execution_coverage, 0)
        with self.assertRaises(ValueError):
            verify_candidate(self.candidate, (repro, smoke), "final", regression_suite=plan.suite)
        good = verify_candidate(self.candidate, (repro, smoke), regression_suite=plan.suite)
        self.assertEqual(good.regression_status, "pass")
        self.assertIsNone(select_final_candidate([(self.candidate, (repro, smoke), good)], suite_id="other"))

    def test_cannot_claim_unrelated_coverage(self):
        agent = self.agent(self.static)
        self.client.chat.return_value = response({"rule": "help", "covers": ["light theme"]})
        plan = agent.plan_base(self.case, self.analysis, None, Budget())
        self.assertEqual(plan.rejected, ("invalid_fields", "invalid_fields"))
        self.assertEqual(len(plan.suite.uncovered_requirements), 1)
        self.assertTrue(plan.suite.uncovered_requirements[0].startswith("preserve-"))

    def test_duplicate_proposals_and_shared_assertions_run_once(self):
        agent = self.agent(self.light, {**self.light, "id": "light-ui", "ref": "ui.md"})
        self.client.chat.return_value = response({"rule": "light"}, {"rule": "light-ui"}, {"rule": "light"})
        plan = agent.plan_base(self.case, self.analysis, None, Budget())
        self.assertEqual(len(plan.suite.tests), 1)
        self.assertEqual(len(plan.suite.tests[0].evidence_refs), 2)
        self.assertEqual(plan.suite.uncovered_requirements, ())
        record = self.record("functional", plan.suite.tests[0].test_id)
        report = verify_candidate(
            self.candidate, (self.record("repro", "orig-poc"), self.record("functional", "smoke-help"), record),
            regression_suite=plan.suite,
        )
        self.assertEqual(report.failure_type, "infra_error")
        self.assertEqual(report.regression_status, "inconclusive")
        self.assertEqual(report.security_verdict, "blocked")

    def test_root_conflict_replans_and_reuses_static_suite(self):
        agent = self.agent(self.static)
        self.client.chat.return_value = response()
        base = replace(self.analysis, preserve=("print help",))
        diagnosis = Mock(side_effect=[base, replace(base, version=2)])
        retry = replace(self.candidate, root_cause_version=2, diff=self.candidate.diff + "+refresh()\n")
        records = tuple(self.record(stage, stage) for stage in ("apply", "build", "repro"))
        smoke = self.record("functional", "smoke-help")
        conflict = replace(records[-1], status="error", reason_code="root_cause_mismatch")
        checks = Mock(side_effect=[
            (*records[:2], conflict, smoke),
            tuple(replace(record, patch_id=retry.patch_id) for record in (*records, smoke)),
        ])
        graph = build_graph(
            lambda: self.case, diagnosis, Mock(side_effect=[self.candidate, retry]),
            checks, verify_candidate, regression_agent=agent,
        )
        state = graph.invoke({"budget": Budget()})
        self.assertEqual(state["status"], "passed")
        self.assertEqual(state["frozen_patch_id"], retry.patch_id)
        self.assertEqual(self.client.chat.call_count, 2)
        self.assertEqual([plan.requests for plan in state["regression_plans"]], [1, 0, 1, 0])
        self.assertEqual(state["regression_plans"][2].reused, ("smoke-help",))
        self.assertEqual(state["active_regression_suite"].root_cause_version, 2)

    def test_missing_evidence_stops_without_rewriting_patch(self):
        agent = self.agent(self.static)
        self.client.chat.side_effect = [RuntimeError(), response(), response()]
        patcher = Mock(return_value=self.candidate)
        records = tuple(self.record(stage, stage) for stage in ("apply", "build", "repro"))
        graph = build_graph(
            lambda: self.case, Mock(return_value=self.analysis), patcher,
            Mock(return_value=(*records, self.record("functional", "smoke-help"))),
            verify_candidate, regression_agent=agent,
        )
        state = graph.invoke({"budget": Budget()})
        self.assertEqual(state["status"], "inconclusive")
        self.assertEqual(state["verify"].security_verdict, "blocked")
        self.assertEqual(state["verify"].regression_status, "inconclusive")
        self.assertEqual(self.client.chat.call_count, 3)
        self.assertEqual(patcher.call_count, 1)
        self.assertEqual(state["regression_plans"][0].rejected, ("request_failed",))

    def test_live_assembly_retries_output_mismatch_and_archives(self):
        self.write_rules(self.static, self.light, self.dark)
        self.client.chat.side_effect = [
            response({"rule": "light", "input": " light "}), response({"rule": "dark"}), response(),
        ]
        commands = []
        outputs = iter(["wrong\n", "light\n"])

        def runner(command, timeout_s):
            commands.append(command)
            text = command[-1]
            if "./theme ' light '" in text:
                return CommandResult(0, next(outputs), "", 2)
            if "./theme dark" in text:
                return CommandResult(0, "dark\n", "", 2)
            if "cat /app/secb_helper.sh" in text:
                return CommandResult(0, "INPUT=/testcase/example.txt\n", "", 1)
            return CommandResult(0, "ok\n", "", 1)

        with (
            patch("vulnfixloop.harness._default_command_runner", runner),
            patch("vulnfixloop.__main__.LLMDiagnosis") as diagnose,
            patch("vulnfixloop.__main__.LLMPatcher") as patcher,
        ):
            diagnose.return_value.return_value = self.analysis
            patcher.return_value.side_effect = [
                self.candidate, replace(self.candidate, diff=self.candidate.diff + "+refresh()\n")
            ]
            state, run = run_case(
                self.public, output_dir=self.root / "runs", image_tag="theme:test",
                client=self.client, enable_reviewer_override=False,
                tracer=MemoryTracer(run_id="demo", case_id="theme"),
                dev_smoke_commands=(("smoke-help", "./theme --help"),),
                regression_adapters=(_parse_command("theme=./theme"),),
            )
        self.assertEqual(state["status"], "passed")
        self.assertEqual([event["stage"] for event in state["trajectory"]], [
            "prepare", "diagnose", "plan_regression", "patch", "extend_regression",
            "verify", "patch", "extend_regression", "verify", "finish",
        ])
        _, raw, first = state["rounds"][0]
        self.assertTrue(all(record.status == "ok" for record in raw))
        self.assertEqual((first.regression_status, first.failure_type), ("fail", "candidate_failed"))
        self.assertIn("light", first.detail)
        self.assertEqual(patcher.return_value.call_args.args[2], (first,))
        self.assertAlmostEqual(first.regression_coverage.pass_rate, 2 / 3)
        self.assertEqual(state["trajectory"][5]["coverage"]["functional"]["failed"], 1)
        self.assertEqual(sum("./theme --help" in command[-1] for command in commands), 2)
        self.assertEqual(sum(command[1] == "rm" for command in commands), 2)
        self.assertEqual(state["usage"].prompt_tokens, 33)
        summary = json.loads((run / "summary.json").read_text())
        self.assertEqual(summary["regression"]["usage"], asdict(Usage(0, 33, 6, 12)))
        self.assertEqual(summary["selected_attempt"], 2)
        self.assertEqual(summary["regression"]["frozen_root_cause_version"], 1)
        suite = json.loads((run / "regression/suite.json").read_text())
        coverage = json.loads((run / "attempt-02/regression.json").read_text())
        self.assertEqual(suite["suite_id"], summary["regression"]["frozen_suite_id"])
        self.assertEqual(coverage["suite_id"], suite["suite_id"])
        self.assertEqual(coverage["pass_rate"], 1)
        self.assertEqual(coverage["requirement_coverage"], 1)
        self.assertTrue((run / "regression/plan-03.json").is_file())

    def test_new_root_cause_version_replaces_stale_preserve_while_keeping_tests(self):
        agent = self.agent(self.light, self.static)
        self.client.chat.side_effect = [
            response({"rule": "light"}),
            response(),
            response(),
        ]
        v1 = replace(self.analysis, version=1, preserve=("light theme.", "stale custom note"))
        base = agent.plan_base(self.case, v1, None, Budget())
        self.assertEqual(len(base.suite.tests), 2)
        self.assertEqual(len(base.suite.uncovered_requirements), 2)

        # v2 修正为精确匹配公开描述后，保留已准入测试并清理 v1 遗留的无效 preserve 需求
        v2 = replace(self.analysis, version=2, preserve=("light theme", "print help"))
        updated = agent.plan_base(self.case, v2, base.suite, Budget())
        self.assertEqual(
            {t.test_id for t in updated.suite.tests},
            {t.test_id for t in base.suite.tests},
        )
        self.assertEqual(updated.suite.uncovered_requirements, ())
        light_test = next(t for t in updated.suite.tests if t.adapter_id == "theme")
        self.assertEqual(len(light_test.requirement_ids), 2)
        from hashlib import sha256

        v2_candidate = replace(self.candidate, root_cause_version=2)
        records = (
            self.record("repro", "orig-poc"),
            self.record("functional", "smoke-help"),
            replace(
                self.record("functional", light_test.test_id),
                stdout_sha256=sha256(b"light\n").hexdigest(),
            ),
        )
        report = verify_candidate(v2_candidate, records, regression_suite=updated.suite)
        self.assertEqual(report.regression_status, "pass")
        self.assertEqual(report.regression_coverage.requirement_coverage, 1.0)
