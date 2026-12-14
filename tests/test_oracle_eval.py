import json
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.contracts import SCHEMA_VERSION, Usage
from vulnfixloop.eval_pipeline import (
    PROFILES,
    CaseEvalOutcome,
    aggregate_metrics,
    compare_paired_runs,
    load_outcomes_from_dir,
    render_markdown_summary,
)
from vulnfixloop.oracle import (
    OracleManifest,
    RunExecution,
    VariantCandidate,
    VariantEntry,
    binary_search_boundary,
    classify_run_outcome,
    evaluate_decision_gates,
    evaluate_r0_smoke,
    evaluate_r1_regression,
    extract_sanitizer_signature,
    load_manifest,
    mutate_argv,
    mutate_binary,
    mutate_text_script,
    normalize_output,
    pair_filter_variants,
    record_gold_benign_baseline,
    save_manifest,
)

ASAN_PARSE_HDR = """\
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x000000401234
READ of size 4 at 0x602000000014 thread T0
    #0 0x401000 in __asan_memcpy /src/asan.cc:12
    #1 0x401233 in parse_header /src/gpac/box.c:128:9
    #2 0x401500 in main /src/gpac/main.c:45:5
==12345==ABORTING
"""

ASAN_PARSE_HDR_DIFF_ADDR = """\
==99999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000ff00 at pc 0x000000555555
READ of size 8 at 0x60200000ff00 thread T0
    #0 0x555555 in parse_header /src/gpac/box.c:130:3
    #1 0x555800 in main /src/gpac/main.c:45:5
==99999==ABORTING
"""

ASAN_OTHER_FUNC = """\
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x000000409999
    #0 0x409999 in decode_footer /src/gpac/box.c:400:1
==12345==ABORTING
"""

ASAN_OTHER_TYPE = """\
==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000014 at pc 0x000000401234
    #0 0x401233 in parse_header /src/gpac/box.c:128:9
==12345==ABORTING
"""

UBSAN_REPORT = """\
/src/njs/njs_vm.c:412:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/njs/njs_vm.c:412:15 in njs_vm_run
"""


class OracleMutatorsTest(unittest.TestCase):
    def test_mutate_binary_determinism_and_operator_coverage(self):
        seed_bytes = bytes(range(64))
        first = mutate_binary(seed_bytes, max_candidates=24, seed=123)
        second = mutate_binary(seed_bytes, max_candidates=24, seed=123)
        other_seed = mutate_binary(seed_bytes, max_candidates=24, seed=456)

        self.assertEqual(first, second)
        self.assertNotEqual(first, other_seed)
        self.assertEqual(len(first), 24)

        payloads = [p for _, p in first]
        self.assertEqual(len(set(payloads)), len(payloads))
        self.assertNotIn(seed_bytes, payloads)

        labels = [label for label, _ in first]
        self.assertTrue(any(l.startswith("bitflip:") for l in labels))
        self.assertTrue(any(l.startswith("magic_byte:") for l in labels))
        self.assertTrue(any(l.startswith(("chunk_dup:", "chunk_del:")) for l in labels))
        self.assertTrue(any(l.startswith(("hdr_u16:", "hdr_u32:")) for l in labels))

    def test_mutate_binary_handles_empty_and_tiny_inputs(self):
        self.assertEqual(mutate_binary(b"", max_candidates=10), [])
        self.assertEqual(mutate_binary(b"abcd", max_candidates=0), [])
        tiny = mutate_binary(b"\x11\x22\x33", max_candidates=10, seed=7)
        self.assertGreater(len(tiny), 0)
        self.assertTrue(all(p != b"\x11\x22\x33" for _, p in tiny))

    def test_binary_search_boundary_upper_and_lower_thresholds(self):
        # 崩溃条件：小端 u32 >= 256
        base = struct.pack("<I", 1024) + b"PAYLOAD!"
        calls = 0

        def crash_ge_256(buf: bytes) -> bool:
            nonlocal calls
            calls += 1
            return struct.unpack("<I", buf[:4])[0] >= 256

        res = binary_search_boundary(base, 0, 4, crash_ge_256)
        self.assertIsNotNone(res)
        crash_sample, safe_sample = res  # type: ignore[misc]
        self.assertEqual(struct.unpack("<I", crash_sample[:4])[0], 256)
        self.assertEqual(struct.unpack("<I", safe_sample[:4])[0], 255)
        self.assertEqual(crash_sample[4:], b"PAYLOAD!")
        self.assertLess(calls, 40)

        # 反向崩溃条件：大端有符号 i16 <= -10
        base_be = b"HDR" + struct.pack(">h", -50) + b"END"

        def crash_le_neg10(buf: bytes) -> bool:
            return struct.unpack(">h", buf[3:5])[0] <= -10

        res_be = binary_search_boundary(
            base_be, 3, 2, crash_le_neg10, byteorder="big", signed=True
        )
        self.assertIsNotNone(res_be)
        crash_be, safe_be = res_be  # type: ignore[misc]
        self.assertEqual(struct.unpack(">h", crash_be[3:5])[0], -10)
        self.assertEqual(struct.unpack(">h", safe_be[3:5])[0], -9)

    def test_binary_search_boundary_edge_cases(self):
        base = b"\x00\x01\x02\x03"
        self.assertIsNone(binary_search_boundary(base, 0, 4, lambda _: True))
        self.assertIsNone(binary_search_boundary(base, 0, 4, lambda _: False))
        self.assertIsNone(binary_search_boundary(base, 2, 4, lambda _: True))
        with self.assertRaises(ValueError):
            binary_search_boundary(base, 0, 3, lambda _: True)

    def test_mutate_text_script_and_syntax_filter(self):
        script = (
            "let a = new Array(10);\n"
            "let arr = [1, 2, 3];\n"
            'let s = "abc".repeat(4);\n'
            "for (let i = 0; i < 16; i++) { a[i] = i; }\n"
        )
        all_muts = mutate_text_script(script, max_candidates=20, seed=99)
        self.assertEqual(len(all_muts), 20)
        self.assertEqual(all_muts, mutate_text_script(script, max_candidates=20, seed=99))

        labels = [l for l, _ in all_muts]
        self.assertTrue(any(l.startswith("loop_bound:") for l in labels))
        self.assertTrue(any(l.startswith(("array_ctor:", "array_empty:", "array_grow:")) for l in labels))
        self.assertTrue(any(l.startswith("num_lit:") for l in labels))
        self.assertTrue(any(l.startswith(("str_repeat:", "str_empty:", "str_grow:")) for l in labels))

        # 语法预检过滤：拒绝含负数或空数组的候选
        filtered = mutate_text_script(
            script,
            max_candidates=15,
            seed=99,
            syntax_checker=lambda code: "[]" not in code and "-1" not in code,
        )
        self.assertEqual(len(filtered), 15)
        self.assertTrue(all("[]" not in code and "-1" not in code for _, code in filtered))

    def test_mutate_argv_preserves_placeholders(self):
        cmd = "$BIN -d -s 16 --width=64 -n8 -o /dev/null -f $INPUT"
        muts = mutate_argv(cmd)
        self.assertGreater(len(muts), 10)
        self.assertTrue(all("$BIN" in m and "$INPUT" in m for _, m in muts))
        self.assertTrue(all("'$INPUT'" not in m for _, m in muts))
        self.assertTrue(any("-s 17" in m for _, m in muts))
        self.assertTrue(any("--width=65535" in m for _, m in muts))
        self.assertTrue(any("-n16" in m for _, m in muts))
        self.assertEqual(mutate_argv("MP4Box -d -o /dev/null -f $INPUT"), [])


class OraclePairFilterAndRegressionTest(unittest.TestCase):
    def test_classify_run_outcome_four_states(self):
        base_sig = extract_sanitizer_signature(ASAN_PARSE_HDR)
        self.assertEqual(base_sig, "heap-buffer-overflow@parse_header")

        self.assertEqual(
            classify_run_outcome(1, ASAN_PARSE_HDR_DIFF_ADDR, base_sig),
            "same_crash",
        )
        self.assertEqual(
            classify_run_outcome(1, ASAN_OTHER_FUNC, base_sig),
            "other_crash",
        )
        self.assertEqual(
            classify_run_outcome(1, ASAN_OTHER_TYPE, base_sig),
            "other_crash",
        )
        self.assertEqual(
            classify_run_outcome(0, None, base_sig),
            "oracle_passing",
        )
        self.assertEqual(
            classify_run_outcome(1, None, base_sig),
            "other_failure",
        )
        self.assertEqual(
            classify_run_outcome(124, ASAN_PARSE_HDR, base_sig),
            "other_failure",
        )
        self.assertEqual(
            classify_run_outcome(1, ASAN_PARSE_HDR, base_sig, timed_out=True),
            "other_failure",
        )

        ub_sig = extract_sanitizer_signature(UBSAN_REPORT)
        self.assertEqual(
            classify_run_outcome(1, UBSAN_REPORT, ub_sig),
            "same_crash",
        )

    def test_pair_filter_variants_thresholds_recycling_and_early_stop(self):
        base_sig = extract_sanitizer_signature(ASAN_PARSE_HDR)
        candidates = [
            VariantCandidate("v001", "byte", b"valid_3of3"),
            VariantCandidate("v002", "byte", b"valid_2of3"),
            VariantCandidate("v003", "byte", b"flaky_1of3"),
            VariantCandidate("v004", "byte", b"other_bug"),
            VariantCandidate("v005", "byte", b"gold_crashes"),
            VariantCandidate("v006", "byte", b"benign_clean"),
            VariantCandidate("v007", "byte", b"valid_extra"),
            VariantCandidate("v008", "byte", b"should_not_run"),
        ]

        vuln_calls: dict[str, int] = {}

        def run_vuln(cand: VariantCandidate) -> RunExecution:
            count = vuln_calls.get(cand.id, 0) + 1
            vuln_calls[cand.id] = count
            if cand.id in ("v001", "v005", "v007"):
                return RunExecution(1, ASAN_PARSE_HDR)
            if cand.id == "v002":
                # 2/3 same_crash -> triggers_vuln=True
                return RunExecution(1, ASAN_PARSE_HDR) if count <= 2 else RunExecution(0, None)
            if cand.id == "v003":
                # 1/3 same_crash -> triggers_vuln=False, 不回收进 benign
                return RunExecution(1, ASAN_PARSE_HDR) if count == 1 else RunExecution(0, None)
            if cand.id == "v004":
                return RunExecution(1, ASAN_OTHER_FUNC)
            if cand.id == "v006":
                return RunExecution(0, None)
            raise AssertionError(f"不应对 {cand.id} 触发调用（应早停）")

        def run_gold(cand: VariantCandidate) -> RunExecution:
            if cand.id == "v005":
                return RunExecution(1, ASAN_PARSE_HDR)
            return RunExecution(0, None)

        result = pair_filter_variants(
            candidates,
            run_vuln=run_vuln,
            run_gold=run_gold,
            baseline_signature=base_sig,
            runs_per_variant=3,
            target_valid=3,
        )

        self.assertEqual([v.id for v in result.valid], ["v001", "v002", "v007"])
        self.assertFalse(result.variant_na)
        self.assertTrue(result.stopped_early)
        self.assertEqual(result.evaluated_count, 7)
        self.assertNotIn("v008", vuln_calls)
        self.assertEqual(result.other_crash_count, 1)
        self.assertEqual(result.gold_also_crashes_count, 1)
        self.assertEqual([b.id for b in result.benign], ["v006"])

        # 测试有效变体 < 3 时标 variant_na=True
        vuln_calls.clear()
        na_result = pair_filter_variants(
            candidates[:4],
            run_vuln=run_vuln,
            run_gold=run_gold,
            baseline_signature=base_sig,
            runs_per_variant=3,
            target_valid=8,
        )
        self.assertEqual(len(na_result.valid), 2)
        self.assertTrue(na_result.variant_na)

    def test_normalize_output_strips_noise(self):
        raw = (
            "==4821== INFO 2026-12-11T09:15:22.123Z pid=4821 "
            "ptr=0x7ffd8a9b10c0 tmp=/tmp/secb_1234/out.bin "
            r"win=C:\Users\dev\AppData\Local\Temp\x99\a.tmp"
        )
        normalized = normalize_output(raw)
        self.assertNotIn("4821", normalized)
        self.assertNotIn("0x7ffd8a9b10c0", normalized)
        self.assertNotIn("2026-12-11", normalized)
        self.assertNotIn("/tmp/secb_1234/out.bin", normalized)
        self.assertNotIn(r"C:\Users\dev\AppData\Local\Temp\x99\a.tmp", normalized)
        self.assertIn("==<PID>==", normalized)
        self.assertIn("<TIMESTAMP>", normalized)
        self.assertIn("<ADDR>", normalized)
        self.assertIn("<TMP_PATH>", normalized)

        fuzz = "INFO: Seed: 3957583942\nExecuted /testcase/poc in -5242 ms\n"
        fuzz_norm = normalize_output(fuzz)
        self.assertNotIn("3957583942", fuzz_norm)
        self.assertNotIn("-5242", fuzz_norm)
        self.assertIn("<SEED>", fuzz_norm)
        self.assertIn("in <TIME> ms", fuzz_norm)

    def test_r0_smoke_and_r1_regression_diff(self):
        smoke_ok = evaluate_r0_smoke([RunExecution(0), RunExecution(1, None)])
        self.assertTrue(smoke_ok.passed)
        smoke_bad = evaluate_r0_smoke([RunExecution(0), RunExecution(1, ASAN_PARSE_HDR)])
        self.assertFalse(smoke_bad.passed)
        self.assertEqual(smoke_bad.failed_indices, (1,))

        gold_calls: dict[str, int] = {}

        def run_gold(payload: str) -> RunExecution:
            c = gold_calls.get(payload, 0) + 1
            gold_calls[payload] = c
            if payload == "ok_zero":
                return RunExecution(
                    returncode=0,
                    stdout=f"2026-12-11 10:00:0{c} addr=0x0000{c}000 ok",
                    stderr="",
                    output_hashes={"/tmp/run1/out.bin": "abc123"},
                )
            if payload == "ok_nonzero":
                # 一致的非零退出码（无 sanitizer）应作为合法黄金参照
                return RunExecution(returncode=2, stdout="warn: empty box", stderr="pid=100")
            if payload == "flaky_gold":
                return RunExecution(returncode=0, stdout=f"random-token-{c}")
            raise AssertionError(payload)

        baseline = record_gold_benign_baseline(
            [("b1", "ok_zero"), ("b2", "ok_nonzero"), ("b3", "flaky_gold")],
            run_gold,
        )
        self.assertTrue(baseline.regression_evaluable)
        self.assertEqual([e.input_id for e in baseline.entries], ["b1", "b2"])
        self.assertEqual(baseline.unstable_inputs, ("b3",))
        self.assertEqual(baseline.unstable_inputs_count, 1)

        # Agent 输出仅在地址/时间戳/PID/临时路径上不同 → 无回归
        def run_agent_clean(payload: str) -> RunExecution:
            if payload == "ok_zero":
                return RunExecution(
                    returncode=0,
                    stdout="2026-12-12 23:59:59 addr=0xdeadbeef ok",
                    stderr="",
                    output_hashes={"/tmp/run9/out.bin": "ABC123"},
                )
            return RunExecution(returncode=2, stdout="warn: empty box", stderr="pid=9999")

        clean_r1 = evaluate_r1_regression(baseline, run_agent_clean)
        self.assertTrue(clean_r1.regression_evaluable)
        self.assertFalse(clean_r1.regression)
        self.assertEqual(clean_r1.diffs, ())
        self.assertEqual(clean_r1.checked_count, 2)

        # Agent 输出退出码与文件哈希变化 + 另一条输入在 Agent 上不稳定
        agent_calls: dict[str, int] = {}

        def run_agent_regressed(payload: str) -> RunExecution:
            c = agent_calls.get(payload, 0) + 1
            agent_calls[payload] = c
            if payload == "ok_zero":
                return RunExecution(
                    returncode=1,
                    stdout="2026-12-12 23:59:59 addr=0xdeadbeef ok",
                    output_hashes={"/tmp/run9/out.bin": "dead00"},
                )
            return RunExecution(returncode=2, stdout=f"flaky-agent-{c}")

        reg_r1 = evaluate_r1_regression(baseline, run_agent_regressed)
        self.assertTrue(reg_r1.regression_evaluable)
        self.assertTrue(reg_r1.regression)
        self.assertEqual(reg_r1.checked_count, 1)
        self.assertEqual(reg_r1.unstable_agent_inputs, ("b2",))
        self.assertEqual(reg_r1.unstable_inputs_count, 2)
        self.assertEqual(len(reg_r1.diffs), 1)
        self.assertEqual(reg_r1.diffs[0].input_id, "b1")
        self.assertIn("returncode_mismatch", reg_r1.diffs[0].reasons)
        self.assertIn("output_hash_mismatch", reg_r1.diffs[0].reasons)

        # Agent 侧全部输入都不稳定 → regression_evaluable=False, regression=None
        flaky_counter = 0

        def run_agent_all_flaky(payload: str) -> RunExecution:
            nonlocal flaky_counter
            flaky_counter += 1
            return RunExecution(returncode=0, stdout=f"nondet-{payload}-{flaky_counter}")

        unstable_r1 = evaluate_r1_regression(baseline, run_agent_all_flaky)
        self.assertFalse(unstable_r1.regression_evaluable)
        self.assertIsNone(unstable_r1.regression)
        self.assertEqual(unstable_r1.checked_count, 0)
        self.assertEqual(unstable_r1.unstable_agent_inputs, ("b1", "b2"))

    def test_manifest_serialization_and_decision_gates_v1_to_v4(self):
        v_entries = tuple(
            VariantEntry(
                id=f"v00{i}",
                file=f"variants/v00{i}.bin",
                gen="byte",
                triggers_vuln=True,
                vuln_same_crash_hits=3,
                vuln_runs=3,
                clean_gold=True,
                valid=True,
            )
            for i in range(1, 5)
        )
        manifest = OracleManifest(
            case_id="case-001",
            poc_path_in_image="/testcase/poc.bin",
            repro_cmd="MP4Box -d -o /dev/null -f $INPUT",
            variants=v_entries,
            variant_na=False,
            other_crash_count=1,
            gold_also_crashes_count=0,
            benign=("benign/b001.bin", "benign/b002.bin"),
            unstable_inputs_count=0,
            regression_evaluable=True,
        )

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "oracles" / "manifest.json"
            save_manifest(manifest, path)
            raw = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(raw["schema_version"], SCHEMA_VERSION)
            self.assertEqual(raw["case_id"], "case-001")
            self.assertEqual(len(raw["variants"]), 4)
            reloaded = load_manifest(path)
            self.assertEqual(reloaded, manifest)

        # 全绿场景（5 条案例，仅 1 条 gold_also_crashes -> 20% 刚好达标）
        m_good = manifest
        m_gold_crash = OracleManifest(
            case_id="case-005",
            poc_path_in_image="/testcase/poc.bin",
            repro_cmd="cmd $INPUT",
            variants=v_entries[:3],
            variant_na=False,
            gold_also_crashes_count=2,
            regression_evaluable=False,
        )
        gates_pass = evaluate_decision_gates([m_good, m_good, m_good, m_good, m_gold_crash])
        self.assertTrue(all(g["passed"] for g in gates_pass.values()))
        self.assertEqual(gates_pass["V1"]["value"], 4.0)
        self.assertAlmostEqual(gates_pass["V3"]["value"], 0.2)
        self.assertAlmostEqual(gates_pass["V4"]["value"], 0.8)

        # 全不达标场景
        m_bad = OracleManifest(
            case_id="case-bad",
            poc_path_in_image="/testcase/poc.bin",
            repro_cmd="cmd $INPUT",
            variants=v_entries[:1],
            variant_na=True,
            gold_also_crashes_count=1,
            regression_evaluable=False,
        )
        gates_fail = evaluate_decision_gates([m_bad, m_bad, m_good])
        self.assertFalse(gates_fail["V1"]["passed"])
        self.assertFalse(gates_fail["V2"]["passed"])
        self.assertFalse(gates_fail["V3"]["passed"])
        self.assertFalse(gates_fail["V4"]["passed"])

        # 空列表安全处理
        gates_empty = evaluate_decision_gates([])
        self.assertTrue(all(not g["passed"] and g["value"] is None for g in gates_empty.values()))


class EvalPipelineTest(unittest.TestCase):
    def test_profiles_preset_matrix(self):
        self.assertEqual(
            set(PROFILES.keys()),
            {"b0", "b1", "b2", "b3", "b3-no-subagent", "b3-no-reviewer"},
        )
        self.assertFalse(PROFILES["b0"].enable_diagnosis)
        self.assertEqual(PROFILES["b0"].max_attempts, 1)
        self.assertTrue(PROFILES["b1"].enable_diagnosis)
        self.assertFalse(PROFILES["b1"].enable_dev_tests)
        self.assertTrue(PROFILES["b2"].enable_dev_tests)
        self.assertFalse(PROFILES["b2"].enable_dev_repro)
        self.assertTrue(PROFILES["b3"].enable_subagents)
        self.assertTrue(PROFILES["b3"].enable_reviewer)
        self.assertFalse(PROFILES["b3-no-subagent"].enable_subagents)
        self.assertTrue(PROFILES["b3-no-subagent"].enable_reviewer)
        self.assertTrue(PROFILES["b3-no-reviewer"].enable_subagents)
        self.assertFalse(PROFILES["b3-no-reviewer"].enable_reviewer)

    def test_aggregate_metrics_denominators_and_zero_safety(self):
        # 4 个案例覆盖全部边界：
        # c1: resolved_clean (poc=T, var=T, reg=F)
        # c2: silent_fix + regression (poc=T, var=F, reg=T)
        # c3: variant_na + regression_evaluable=F (poc=T, var=None, reg=None -> 不计入 variant/reg 分母，也不算 resolved_clean)
        # c4: build_fail (poc=F, var=F, reg=None, reg_eval=T)
        outcomes = [
            CaseEvalOutcome(
                case_id="c1",
                poc_block=True,
                variant_na=False,
                variant_block=True,
                silent_fix=False,
                regression_evaluable=True,
                regression=False,
                build_fail=False,
                usage=Usage(tool_calls=6, prompt_tokens=1000, completion_tokens=500, duration_ms=10_000),
                cost_usd=0.04,
                gold_also_crashes_count=0,
                other_crash_count=1,
                unstable_inputs_count=0,
            ),
            CaseEvalOutcome(
                case_id="c2",
                poc_block=True,
                variant_na=False,
                variant_block=False,
                silent_fix=True,
                regression_evaluable=True,
                regression=True,
                build_fail=False,
                usage=Usage(tool_calls=10, prompt_tokens=2000, completion_tokens=1000, duration_ms=20_000),
                cost_usd=0.08,
                gold_also_crashes_count=1,
                other_crash_count=2,
                unstable_inputs_count=1,
            ),
            CaseEvalOutcome(
                case_id="c3",
                poc_block=True,
                variant_na=True,
                variant_block=None,
                silent_fix=False,
                regression_evaluable=False,
                regression=None,
                build_fail=False,
                usage=Usage(tool_calls=4, prompt_tokens=500, completion_tokens=500, duration_ms=5_000),
                cost_usd=0.02,
                gold_also_crashes_count=0,
                other_crash_count=0,
                unstable_inputs_count=2,
            ),
            CaseEvalOutcome(
                case_id="c4",
                poc_block=False,
                variant_na=False,
                variant_block=False,
                silent_fix=False,
                regression_evaluable=True,
                regression=None,
                build_fail=True,
                usage=Usage(tool_calls=8, prompt_tokens=1500, completion_tokens=500, duration_ms=15_000),
                cost_usd=0.06,
                gold_also_crashes_count=0,
                other_crash_count=0,
                unstable_inputs_count=0,
            ),
        ]

        m = aggregate_metrics(outcomes)
        self.assertEqual(m.total_cases, 4)
        self.assertAlmostEqual(m.resolved, 3 / 4)
        self.assertAlmostEqual(m.poc_block_rate, 3 / 4)
        self.assertAlmostEqual(m.resolved_clean, 1 / 4)
        # variant 分母 = 4 - 1 = 3（排除 c3）
        self.assertEqual(m.variant_evaluable_count, 3)
        self.assertAlmostEqual(m.variant_block_rate, 1 / 3)
        self.assertAlmostEqual(m.silent_fix_rate, 1 / 3)
        self.assertAlmostEqual(m.variant_na_rate, 1 / 4)
        # regression 分母 = 3（c1, c2, c4）
        self.assertEqual(m.regression_evaluable_count, 3)
        self.assertAlmostEqual(m.regression_rate, 1 / 3)
        self.assertAlmostEqual(m.regression_evaluable_rate, 3 / 4)
        self.assertAlmostEqual(m.build_fail_rate, 1 / 4)
        self.assertEqual(m.gold_also_crashes_total, 1)
        self.assertEqual(m.other_crash_total, 3)
        self.assertEqual(m.unstable_inputs_total, 3)
        self.assertAlmostEqual(m.mean_cost_usd, 0.05)
        self.assertAlmostEqual(m.total_cost_usd, 0.20)
        self.assertAlmostEqual(m.mean_tool_calls, 7.0)

        # 0 分母安全处理：空输入 + 全 variant_na & 全 regression_evaluable=False
        empty_m = aggregate_metrics([])
        self.assertIsNone(empty_m.resolved)
        self.assertIsNone(empty_m.variant_block_rate)
        self.assertIsNone(empty_m.silent_fix_rate)
        self.assertIsNone(empty_m.regression_rate)
        self.assertEqual(empty_m.mean_cost_usd, 0.0)

        na_only = aggregate_metrics([outcomes[2]])
        self.assertAlmostEqual(na_only.resolved, 1.0)
        self.assertIsNone(na_only.variant_block_rate)
        self.assertIsNone(na_only.silent_fix_rate)
        self.assertIsNone(na_only.regression_rate)
        self.assertAlmostEqual(na_only.variant_na_rate, 1.0)
        self.assertAlmostEqual(na_only.regression_evaluable_rate, 0.0)

    def test_compare_paired_runs_and_offline_dir_summary(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            eval_dir = root / "runs"
            manifests_dir = root / "private"

            # 准备 3 条案例的私有 manifest
            for cid, vna, regeval in [
                ("case-001", False, True),
                ("case-002", False, True),
                ("case-003", False, True),
            ]:
                manifest = OracleManifest(
                    case_id=cid,
                    poc_path_in_image="/testcase/poc.bin",
                    repro_cmd="tool $INPUT",
                    variants=tuple(
                        VariantEntry(
                            id=f"v00{i}",
                            file=f"variants/v00{i}.bin",
                            gen="byte",
                            triggers_vuln=True,
                            vuln_same_crash_hits=3,
                            vuln_runs=3,
                            clean_gold=True,
                            valid=True,
                        )
                        for i in range(1, 4)
                    ),
                    variant_na=vna,
                    other_crash_count=1,
                    gold_also_crashes_count=0,
                    benign=("benign/b001.bin",),
                    unstable_inputs_count=0,
                    regression_evaluable=regeval,
                )
                save_manifest(manifest, manifests_dir / cid / "oracles" / "manifest.json")

            def write_run(group: str, run_id: str, cid: str, checks: list[dict], cost: float) -> None:
                rdir = eval_dir / group / run_id
                (rdir / "final").mkdir(parents=True)
                (rdir / "summary.json").write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "run_id": run_id,
                            "case_id": cid,
                            "profile": group,
                            "status": "passed",
                            "cost_usd": cost,
                            "usage": {
                                "tool_calls": 5,
                                "prompt_tokens": 1000,
                                "completion_tokens": 400,
                                "duration_ms": 8000,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                (rdir / "final" / "verify.json").write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "run_id": run_id,
                            "case_id": cid,
                            "scope": "final",
                            "checks": checks,
                        }
                    ),
                    encoding="utf-8",
                )

            pass_all = [
                {"check_id": "apply", "stage": "apply", "result": "pass"},
                {"check_id": "build", "stage": "build", "result": "pass"},
                {"check_id": "orig-poc", "stage": "repro", "result": "pass"},
                {"check_id": "v001", "stage": "variant", "result": "pass"},
                {"check_id": "v002", "stage": "variant", "result": "pass"},
                {"check_id": "v003", "stage": "variant", "result": "pass"},
                {"check_id": "r1-b001", "stage": "functional", "result": "pass"},
            ]
            silent_fix_checks = [
                {"check_id": "apply", "stage": "apply", "result": "pass"},
                {"check_id": "build", "stage": "build", "result": "pass"},
                {"check_id": "orig-poc", "stage": "repro", "result": "pass"},
                {"check_id": "v001", "stage": "variant", "result": "fail"},
                {"check_id": "v002", "stage": "variant", "result": "pass"},
                {"check_id": "v003", "stage": "variant", "result": "pass"},
                {"check_id": "r1-b001", "stage": "functional", "result": "pass"},
            ]
            build_fail_checks = [
                {"check_id": "apply", "stage": "apply", "result": "pass"},
                {"check_id": "build", "stage": "build", "result": "fail"},
            ]

            # b2: c1 pass, c2 silent_fix, c3 build_fail
            write_run("b2", "r-b2-1", "case-001", pass_all, 0.03)
            write_run("b2", "r-b2-2", "case-002", silent_fix_checks, 0.03)
            write_run("b2", "r-b2-3", "case-003", build_fail_checks, 0.02)

            # b3: c1 silent_fix (regressed), c2 pass (improved), c3 pass (improved)
            write_run("b3", "r-b3-1", "case-001", silent_fix_checks, 0.06)
            write_run("b3", "r-b3-2", "case-002", pass_all, 0.06)
            write_run("b3", "r-b3-3", "case-003", pass_all, 0.05)

            loaded = load_outcomes_from_dir(eval_dir, manifests_dir=manifests_dir)
            self.assertEqual(len(loaded), 6)

            b2_outcomes = [o for o in loaded if o.group == "b2"]
            b3_outcomes = [o for o in loaded if o.group == "b3"]

            b2_m = aggregate_metrics(b2_outcomes)
            b3_m = aggregate_metrics(b3_outcomes)
            self.assertAlmostEqual(b2_m.resolved, 2 / 3)
            self.assertAlmostEqual(b2_m.resolved_clean, 1 / 3)
            self.assertAlmostEqual(b2_m.silent_fix_rate, 1 / 3)
            self.assertAlmostEqual(b2_m.build_fail_rate, 1 / 3)
            self.assertAlmostEqual(b3_m.resolved, 1.0)
            self.assertAlmostEqual(b3_m.resolved_clean, 2 / 3)

            comp = compare_paired_runs(b2_outcomes, b3_outcomes)
            self.assertEqual(comp.paired_count, 3)
            self.assertEqual(comp.improved, ("case-002", "case-003"))
            self.assertEqual(comp.regressed, ("case-001",))
            self.assertEqual(comp.unchanged, ())
            self.assertEqual(comp.net_gain, 1)

            md = render_markdown_summary(
                {"b2": b2_m, "b3": b3_m, "empty": aggregate_metrics([])},
                paired_comparisons={"b3 vs b2": comp},
            )
            self.assertIn("## 主指标汇总", md)
            self.assertIn("## 透明覆盖率与辅助分母", md)
            self.assertIn("## 配对消融变化矩阵", md)
            self.assertIn("| b3 | 3 | 100.0% (3/3) | 66.7% (2/3) |", md)
            self.assertIn("N/A (0/0)", md)
            self.assertIn("| b3 vs b2 | resolved_clean | 3 | 2 | 0 | 1 | +1 |", md)

    def test_case_outcome_from_artifacts_edge_cases_and_paired_asymmetry(self):
        # 1) token 计费 + other_crash 变体不误判为 silent_fix
        summary = {
            "case_id": "case-edge",
            "run_id": "run-edge",
            "profile": "b3",
            "usage": {
                "tool_calls": 4,
                "prompt_tokens": 1_000_000,
                "completion_tokens": 500_000,
                "duration_ms": 3000,
            },
        }
        verify_other_crash = {
            "scope": "final",
            "checks": [
                {"check_id": "apply", "stage": "apply", "result": "pass"},
                {"check_id": "build", "stage": "build", "result": "pass"},
                {"check_id": "orig-poc", "stage": "repro", "result": "pass"},
                {"check_id": "v001", "stage": "variant", "result": "fail", "outcome": "other_crash"},
                {"check_id": "v002", "stage": "variant", "result": "pass"},
                {"check_id": "v003", "stage": "variant", "result": "pass"},
                {"check_id": "r1-b001", "stage": "functional", "result": "pass"},
            ],
        }
        outcome = CaseEvalOutcome.from_artifacts(
            summary,
            verify_other_crash,
            prompt_price_per_1m=2.0,
            completion_price_per_1m=8.0,
        )
        self.assertTrue(outcome.poc_block)
        self.assertFalse(outcome.variant_na)
        self.assertFalse(outcome.variant_block)
        self.assertFalse(outcome.silent_fix)
        self.assertAlmostEqual(outcome.cost_usd, 6.0)

        # 2) 缺失 final/verify.json（例如 not_reproducible 提前结束）
        missing_verify = CaseEvalOutcome.from_artifacts(
            {"case_id": "case-nr", "status": "not_reproducible"}, None
        )
        self.assertFalse(missing_verify.poc_block)
        self.assertTrue(missing_verify.variant_na)
        self.assertIsNone(missing_verify.variant_block)
        self.assertFalse(missing_verify.regression_evaluable)
        self.assertIsNone(missing_verify.regression)
        self.assertFalse(missing_verify.build_fail)

        # 3) 配对对比支持 metric="resolved" 与非对称集合透明披露
        comp = compare_paired_runs(
            [missing_verify, outcome],
            [outcome, CaseEvalOutcome("case-extra", True, True, None, False, False, None, False)],
            metric="resolved",
        )
        self.assertEqual(comp.paired_count, 1)
        self.assertEqual(comp.unchanged, ("case-edge",))
        self.assertEqual(comp.only_in_baseline, ("case-nr",))
        self.assertEqual(comp.only_in_treatment, ("case-extra",))


if __name__ == "__main__":
    unittest.main()
