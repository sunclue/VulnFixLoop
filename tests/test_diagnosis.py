import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.contracts import Budget, CaseInput, CheckResult, EvidenceRef, VerifyReport
from vulnfixloop.diagnosis import analyze, load_action
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient


READ = dict(action="read", path="settings.py", start=1, end=2)
SOURCE = {"id": "read-1", "quote": "return value or 'system'"}
OBS = dict(statement="Whitespace passes through unchanged.", support=[SOURCE])
REPORT = dict(action="report", status="ready", claim="Whitespace is truthy and retained.",
              observation=OBS, mechanism_support=[SOURCE], edit_targets=[dict(read_id="read-1", required_change="Normalize theme before fallback.")],
              preserve=[dict(statement="Empty input uses system.", support=[SOURCE])],
              alternatives=[], open_questions=[])
PASS = dict(action="review", necessary_edit_ids=["read-1"], unsupported_or_blocking=[])


class DiagnosisTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root / "settings.py"
        self.original = b"def theme(value):\n    return value or 'system'\n"
        self.source.write_bytes(self.original)
        self.case = CaseInput("case", "baseline", "Check theme handling", folder.name)

    def diagnose(self, replies, feedback=None, calls=3, **kwargs):
        stream = iter(replies)

        self.requests = []

        def post(url, headers, payload, timeout):
            self.requests.append(payload["messages"])
            return {"choices": [{"message": {"content": json.dumps(next(stream))}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 2}}

        client = OpenAICompatibleClient(LLMConfig("offline", "test", "fake"), post_fn=post)
        return analyze(self.case, feedback, 2 if feedback else 1, Budget(max_tool_calls=calls),
                       client=client, **kwargs)

    def test_ready_readonly(self):
        result = self.diagnose([READ, REPORT, PASS])
        self.assertEqual((result.status, result.repair_targets), ("ready", ("settings.py:1-2",)))
        self.assertEqual(result.usage.tool_calls, 1)
        self.assertEqual(result.usage.prompt_tokens, 30)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_unknown_citation(self):
        gap = dict(action="gap", claim="引用不可用。", open_questions=["引用未登记，无法核对。"])
        result = self.diagnose([READ, dict(REPORT, mechanism_support=[dict(id="invented", quote="text")]), gap])
        self.assertEqual(result.status, "needs_evidence")
        self.assertTrue(result.open_questions)
        self.assertIn("citation_gap", self.requests[-1][-1]["content"])

    def test_invalid_output(self):
        result = self.diagnose([{}, {}, {}])
        self.assertEqual(result.status, "needs_evidence")
        self.assertEqual(result.usage.tool_calls, 0)

    def test_conflict_and_delegate(self):
        ref = EvidenceRef("check1", "execution", "public.log", "line 1", "Whitespace kept")
        feedback = VerifyReport("case", "candidate", "development", "repro", "pass",
                                "root_cause_conflict",
                                (CheckResult("theme", "functional", "fail", (ref,), ref.summary),),
                                ref.summary)
        request = dict(action="delegate", role="spec_tests", question_id="q1",
                       question="What is the default?", targets=["settings.py"])
        findings = dict(action="findings", findings="Empty uses system.", evidence_ids=["read-1"],
                        gaps=[])
        first = self.diagnose([READ, REPORT, PASS])
        revised = dict(REPORT, claim="Whitespace survives default selection before normalization.",
                       observation=dict(statement=ref.summary,
                                        support=[dict(id=ref.evidence_id, quote=ref.summary)]))
        result = self.diagnose([request, READ, findings, revised, PASS], feedback,
                               previous_report=first)
        self.assertEqual(json.loads(self.requests[0][1]["content"])["previous"]["claim"], first.claim)
        self.assertNotEqual(result.claim, first.claim)
        self.assertEqual(result.version, 2)
        self.assertEqual(result.status, "ready")
        self.assertIn(ref, result.evidence_refs)
        self.assertEqual(result.usage.tool_calls, 1)
        self.assertEqual(result.usage.prompt_tokens, 50)

    def test_valid_quote_unrelated_to_preserve(self):
        wrong = dict(statement="All numeric values are legal themes.", support=[SOURCE])
        review = dict(action="review", necessary_edit_ids=["read-1"], unsupported_or_blocking=["缺少数值主题的规格依据。"])
        result = self.diagnose([READ, dict(REPORT, preserve=[wrong]), review], calls=1)
        self.assertEqual(result.status, "needs_evidence")
        self.assertIn("数值主题", result.open_questions[0])
        self.assertEqual(result.usage.tool_calls, 1)

    def test_quote_outside_visible_excerpt(self):
        self.source.write_text("known = 1\n" + "x" * 18100 + "\nsecret_tail = 2\n")
        gap = dict(action="gap", claim="不可见。", open_questions=["引用的文本不在可见摘录中。"])
        result = self.diagnose([dict(READ, end=3), REPORT, gap])
        self.assertEqual(result.status, "needs_evidence")
        self.assertEqual(result.evidence_refs[0].locator, "settings.py:1-1")
        self.assertNotIn("secret_tail", str(self.requests[-1]))

    def test_unsupported_child_finding_is_not_adopted(self):
        req = dict(action="delegate", role="code_structure", question_id="owner",
                   question="Which caller establishes the fallback?", targets=["settings.py"])
        unsupported = dict(action="findings", findings="Invented caller", evidence_ids=[], gaps=[])
        result = self.diagnose([req, unsupported, READ, REPORT, PASS])
        self.assertEqual(result.status, "ready")
        self.assertNotIn("Invented caller", self.requests[2][-1]["content"])
        self.assertIn("error", self.requests[2][-1]["content"])

    def test_delegation_threshold_and_switch(self):
        for calls, enabled, expected in [(2, True, False), (3, True, True), (3, False, False)]:
            with self.subTest(calls=calls, enabled=enabled):
                self.diagnose([READ, REPORT, PASS], calls=calls, enable_subagents=enabled)
                self.assertEqual('"delegate"' in self.requests[0][0]["content"], expected)

    def test_ambiguous_contract(self):
        question = "Should whitespace select the default or be rejected?"
        result = self.diagnose([dict(REPORT, status="needs_evidence", open_questions=[question])])
        self.assertEqual(result.status, "needs_evidence")
        self.assertEqual(result.open_questions, (question,))

    def test_targets_must_be_supported_by_mechanism(self):
        gap = dict(action="gap", claim="目标缺少机制证据。", open_questions=["修改位置缺少直接证据。"])
        result = self.diagnose([READ, dict(READ, start=2),
                                dict(REPORT, edit_targets=[dict(read_id="read-2", required_change="Apply the default in the caller.")]),
                                gap])
        self.assertEqual(result.status, "needs_evidence")
        self.assertEqual(result.usage.tool_calls, 2)

    def test_report_distinguishes_caller_contract_from_callee_symptom(self):
        self.source.write_text("def theme(value):\n    return store(value)\n", encoding="utf8")
        (self.root / "store.py").write_text("def store(key):\n    return themes[key]\n", encoding="utf8")
        (self.root / "guide.txt").write_text("An empty theme selects system.\n", encoding="utf8")
        caller = dict(id="read-2", quote="return store(value)")
        guide = dict(id="read-3", quote="An empty theme selects system.")
        obs = dict(id="read-1", quote="return themes[key]")
        draft = dict(REPORT, claim="theme forwards the empty key without selecting its default.",
                     observation=dict(statement="store looks up the forwarded key.", support=[obs]),
                     mechanism_support=[caller, obs], edit_targets=[dict(read_id="read-2", required_change="Apply the default in the caller.")],
                     preserve=[dict(statement="Empty theme selects system.", support=[guide])])
        result = self.diagnose([dict(READ, path="store.py"), READ, dict(READ, path="guide.txt"),
                                draft, dict(PASS, necessary_edit_ids=["read-2"])])
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.repair_targets, ("settings.py:1-2",))
        self.assertEqual(result.usage.tool_calls, 3)

    def test_repeated_hypothesis_is_blocked_on_revision(self):
        first = self.diagnose([READ, REPORT, PASS])
        ref = EvidenceRef("conflict", "execution", "dev.log", "line 1", "Default selected too early.")
        check = CheckResult("fallback", "functional", "fail", (ref,), ref.summary)
        feedback = VerifyReport("case", "patch", "development", "repro", "fail",
                                "root_cause_conflict", (check,), ref.summary)
        draft = dict(REPORT, observation=dict(statement=ref.summary,
                     support=[dict(id=ref.evidence_id, quote=ref.summary)]))
        gap = dict(action="gap", claim="重复结论。", open_questions=["上一版结论重复，尚未解释冲突。"])
        result = self.diagnose([READ, draft, gap], feedback, previous_report=first)
        self.assertEqual(result.status, "needs_evidence")
        self.assertIn("上一版", result.open_questions[0])

    def test_log_location_seeds_visible_source_and_charges_once(self):
        from dataclasses import replace
        obs = EvidenceRef("log", "observation", "run.log", "line 12", "at settings.py:2")
        self.case = replace(self.case, observation_refs=(obs,))
        result = self.diagnose([REPORT, PASS])
        first = json.loads(self.requests[0][1]["content"])
        self.assertEqual(first["log_context"]["symptom_location"]["locator"], "settings.py:1-2")
        self.assertEqual(result.usage.tool_calls, 1)
        self.assertEqual(result.status, "ready")

    def test_cache_and_no_progress_stop(self):
        result = self.diagnose([READ, READ, READ, READ, REPORT, PASS])
        self.assertEqual(result.usage.tool_calls, 1)
        self.assertEqual(result.status, "ready")
        self.assertNotIn('"action":"read"', self.requests[-2][0]["content"])

    def test_reviewer_can_request_one_targeted_read(self):
        (self.root / "guide.txt").write_text("Empty selects system.")
        review = dict(action="review", necessary_edit_ids=["read-1"], unsupported_or_blocking=["Find the intended default."])
        revised = dict(REPORT, preserve=[dict(statement="Empty selects system.",
                       support=[dict(id="read-2", quote="Empty selects system.")])])
        result = self.diagnose([READ, REPORT, review, dict(READ, path="guide.txt"), revised, PASS])
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.usage.tool_calls, 2)
        self.assertIn("Find the intended default.", self.requests[3][-1]["content"])

    def test_review_cannot_accept_a_rewording_without_new_evidence(self):
        review = dict(action="review", necessary_edit_ids=["read-1"], unsupported_or_blocking=["Missing specification."])
        result = self.diagnose([READ, REPORT, review, REPORT])
        self.assertEqual(result.status, "needs_evidence")
        self.assertIn("Missing specification.", result.open_questions)

    def test_second_review_stops_even_when_budget_remains(self):
        (self.root / "guide.txt").write_text("May use system.")
        review = dict(action="review", necessary_edit_ids=["read-1"], unsupported_or_blocking=["Unclear default."])
        revised = dict(REPORT, preserve=[dict(statement="Always uses system.",
                       support=[dict(id="read-2", quote="May use system.")])])
        result = self.diagnose([READ, REPORT, review, dict(READ, path="guide.txt"), revised, review])
        self.assertEqual(result.status, "needs_evidence")
        self.assertEqual(result.usage.tool_calls, 2)

    def test_public_container_path_maps_to_snapshot_and_short_gap(self):
        from dataclasses import replace
        obs = EvidenceRef("log", "observation", "public.log", "line 1",
                          "frame /container/project/settings.py:2")
        self.case = replace(self.case, work_dir="/container/project", observation_refs=(obs,))
        gap = dict(action="gap", claim="The return expression explains the result.",
                   open_questions=["No public contract establishes the intended value."])
        result = self.diagnose([gap])
        self.assertEqual(result.status, "needs_evidence")
        self.assertEqual(result.usage.tool_calls, 1)
        self.assertEqual(result.open_questions, tuple(gap["open_questions"]))

    def test_review_filters_context_out_of_edit_targets(self):
        other = dict(READ, start=2)
        draft = dict(REPORT, mechanism_support=[SOURCE, dict(SOURCE, id="read-2")],
                     edit_targets=[*REPORT["edit_targets"],
                                   dict(read_id="read-2", required_change="Keep existing behavior.")])
        result = self.diagnose([READ, other, draft, PASS])
        self.assertEqual(result.repair_targets, ("settings.py:1-2",))
        self.assertIn("read-2", [ref.evidence_id for ref in result.evidence_refs])

    def test_multiline_quote_without_line_numbers_is_accepted(self):
        source = {"id": "read-1", "quote": "def theme(value):\n    return value or 'system'"}
        draft = dict(REPORT, observation=dict(statement="crash", support=[source]),
                     mechanism_support=[source],
                     preserve=[dict(statement="keep fallback", support=[source])])
        result = self.diagnose([READ, draft, PASS])
        self.assertEqual(result.status, "ready")

    def test_citation_gap_gets_one_correction_round(self):
        bad = {"id": "read-1", "quote": "completely different text"}
        draft = dict(REPORT, mechanism_support=[bad])
        result = self.diagnose([READ, draft, REPORT, PASS])
        self.assertEqual(result.status, "ready")
        self.assertTrue(any("citation_gap" in request[-1]["content"]
                            for request in self.requests))

    def test_load_action_takes_first_json_object(self):
        parsed = load_action('{"action":"read","path":"settings.py","start":1,"end":2}\n'
                             '{"action":"gap","claim":"x","open_questions":["y"]}')
        self.assertEqual(parsed["action"], "read")
        with self.assertRaises(ValueError):
            load_action("   ")

    def test_public_observation_file_is_readable(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        repo = root / "repo"
        repo.mkdir()
        (repo / "settings.py").write_text("def theme(value):\n    return value or 'system'\n")
        (root / "observations").mkdir()
        (root / "observations" / "baseline_san.log").write_text(
            "ERROR: AddressSanitizer: SEGV\n    #0 0x1 in theme settings.py:2\n")
        case = CaseInput("case", "baseline", "Check theme", str(repo),
                         observation_refs=(EvidenceRef(
                             "obs", "observation", "observations/baseline_san.log",
                             "sanitizer", "基线观测"),))
        source = {"id": "read-2", "quote": "    return value or 'system'"}
        draft = dict(action="report", status="ready", claim="Normalize theme before fallback.",
                     observation=dict(statement="Crash at theme.", support=[source]),
                     mechanism_support=[source],
                     edit_targets=[dict(read_id="read-2", required_change="normalize")],
                     preserve=[dict(statement="Keep the empty-input fallback.", support=[source])],
                     alternatives=[], open_questions=[])
        review = dict(action="review", necessary_edit_ids=["read-2"], unsupported_or_blocking=[])
        stream = iter([draft, review])
        requests = []

        def post(url, headers, payload, timeout):
            requests.append(payload["messages"])
            return {"choices": [{"message": {"content": json.dumps(next(stream))}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2}}

        client = OpenAICompatibleClient(LLMConfig("offline", "test", "fake"), post_fn=post)
        result = analyze(case, None, 1, Budget(max_tool_calls=6), client=client)
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.repair_targets, ("settings.py:1-2",))
        self.assertEqual(result.usage.tool_calls, 2)
        self.assertIn("observations/baseline_san.log", json.dumps(requests[0], ensure_ascii=False))
