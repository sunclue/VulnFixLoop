from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.contracts import Budget, EvidenceRef, PatchCandidate, RootCauseReport
from vulnfixloop.graph import build_graph
from vulnfixloop.harness import (
    CommandResult,
    SecBenchDockerHarness,
    extract_sanitizer_report,
    parse_repro_from_secb_sh,
    prepare_case_views,
    sanitize_description,
    truncate_detail,
    verify_public_view_isolation,
)
from vulnfixloop.verification import verify_candidate

SAMPLE_SECB_SH = """#!/bin/bash
set -euo pipefail

BIN="/src/njs/build/njs"
INPUT="/testcase/poc.js"

build() {
    cd /src/njs && ./configure && make -j4
}

patch() {
    git apply /testcase/model_patch.diff
}

repro() {
    "$BIN" "$INPUT"
}
"""

SAMPLE_ASAN_REPORT = """Running testcase...
=================================================================
==4217==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000038 at pc 0x00000048a210 bp 0x7ffc12345670 sp 0x7ffc12345668
READ of size 8 at 0x602000000038 thread T0
    #0 0x48a20f in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802
    #1 0x451234 in njs_vm_start /src/njs/src/njs_vm.c:510
    #2 0x402100 in main /src/njs/src/njs_shell.c:304
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/njs/src/njs_vmcode.c:802 in njs_vmcode_interpreter
==4217==ABORTING
"""

SAMPLE_RAW_RECORD = {
    "instance_id": "njs.cve-2022-32414",
    "repo": "nginx/njs",
    "project_name": "njs",
    "lang": "c",
    "work_dir": "/src/njs",
    "base_commit": "f65981b0b8fcf02d69a40bc934803c25c9f607ab",
    "sanitizer": "address",
    "bug_description": (
        "Heap-buffer-overflow in njs_vmcode_interpreter reported as CVE-2022-32414.\n"
        "Fixed in commit 8a9b0c1d2e3f4a5b6c7d8e9f.\n"
        "See https://github.com/nginx/njs/commit/8a9b0c1d2e3f4a5b6c7d8e9f for upstream patch.\n"
        "Crash occurs when iterating an invalidated promise reaction record."
    ),
    "bug_report": (
        "Triggering async promise error handler causes OOB read in src/njs_vmcode.c:802.\n"
        "Commit References:\n"
        "- https://github.com/nginx/njs/pull/512\n"
    ),
    "sanitizer_report": SAMPLE_ASAN_REPORT,
    "build_sh": "./configure && make",
    "secb_sh": SAMPLE_SECB_SH,
    "patch": (
        "diff --git a/src/njs_vmcode.c b/src/njs_vmcode.c\n"
        "--- a/src/njs_vmcode.c\n"
        "+++ b/src/njs_vmcode.c\n"
        "@@ -800,3 +800,5 @@\n"
        "+    if (value == NULL) return NJS_ERROR;\n"
    ),
    "exit_code": 0,
}


class FakeDockerRunner:
    """离线模拟 Docker CLI 行为并记录完整调用轨迹。"""

    def __init__(
        self,
        *,
        container_id: str = "cid-test-001",
        run_result: CommandResult | None = None,
        secb_sh_content: str = SAMPLE_SECB_SH,
        apply_result: CommandResult | None = None,
        build_result: CommandResult | None = None,
        repro_results: list[CommandResult] | None = None,
        smoke_results: dict[str, CommandResult] | None = None,
        cp_fail_on: str | None = None,
    ) -> None:
        self.container_id = container_id
        self.run_result = run_result or CommandResult(0, f"{container_id}\n", "", 30)
        self.secb_sh_content = secb_sh_content
        self.apply_result = apply_result or CommandResult(0, "Applying patch... ok\n", "", 40)
        self.build_result = build_result or CommandResult(0, "Build complete\n", "", 250)
        self.repro_results = list(
            repro_results if repro_results is not None else [CommandResult(0, "ok\n", "", 50)]
        )
        self.smoke_results = dict(smoke_results or {})
        self.cp_fail_on = cp_fail_on
        self.calls: list[tuple[list[str], float]] = []
        self.copied_inputs: list[tuple[str, str]] = []
        self.cleaned_containers: list[str] = []
        self._repro_idx = 0

    def __call__(self, cmd: list[str] | tuple[str, ...], timeout_s: float) -> CommandResult:
        argv = list(cmd)
        self.calls.append((argv, timeout_s))
        sub = argv[1] if len(argv) > 1 else ""

        if sub == "run":
            return self.run_result

        if sub == "rm":
            self.cleaned_containers.append(argv[-1])
            return CommandResult(0, f"{argv[-1]}\n", "", 10)

        if sub == "cp":
            src, dst = argv[2], argv[3]
            self.copied_inputs.append((src, dst))
            if self.cp_fail_on and self.cp_fail_on in dst:
                return CommandResult(
                    None,
                    "",
                    "Error response from daemon: no such container",
                    15,
                    infra_error="docker cp daemon error",
                )
            return CommandResult(0, "", "", 12)

        if sub == "exec":
            tail_cmd = argv[-1]
            if argv[3:5] == ["cat", "/app/secb_helper.sh"]:
                return CommandResult(0, self.secb_sh_content, "", 10)
            if "secb patch" in tail_cmd:
                return self.apply_result
            if "secb build" in tail_cmd:
                return self.build_result
            if "secb repro" in tail_cmd:
                idx = min(self._repro_idx, len(self.repro_results) - 1)
                self._repro_idx += 1
                return self.repro_results[idx]
            for marker, res in self.smoke_results.items():
                if marker in tail_cmd:
                    return res
            return CommandResult(0, "smoke ok\n", "", 20)

        return CommandResult(1, "", f"unexpected command: {argv}", 5)


class HelperFunctionsTest(unittest.TestCase):
    def test_extract_sanitizer_report_variants(self):
        asan = extract_sanitizer_report(SAMPLE_ASAN_REPORT)
        self.assertIsNotNone(asan)
        assert asan is not None
        self.assertTrue(asan.startswith("==4217==ERROR: AddressSanitizer:"))
        self.assertTrue(asan.endswith("==4217==ABORTING"))

        msan_log = (
            "init ok\n"
            "==88==WARNING: MemorySanitizer: use-of-uninitialized-value\n"
            "    #0 0x401122 in decode_frame /src/dec.c:91\n"
            "    #1 0x400abc in main /src/main.c:20\n"
            "done\n"
        )
        msan = extract_sanitizer_report(msan_log)
        self.assertIsNotNone(msan)
        assert msan is not None
        self.assertIn("MemorySanitizer: use-of-uninitialized-value", msan)
        self.assertIn("decode_frame", msan)

        lsan_log = (
            "==99==ERROR: LeakSanitizer: detected memory leaks\n"
            "Direct leak of 64 byte(s) in 1 object(s)\n"
            "    #0 0x4a1122 in malloc\n"
            "SUMMARY: AddressSanitizer: 64 byte(s) leaked in 1 allocation(s).\n"
        )
        lsan = extract_sanitizer_report(lsan_log)
        self.assertIsNotNone(lsan)
        assert lsan is not None
        self.assertIn("LeakSanitizer", lsan)
        self.assertIn("64 byte(s) leaked", lsan)

        ubsan_log = (
            "src/math.c:45:12: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented\n"
            "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/math.c:45:12\n"
        )
        ubsan = extract_sanitizer_report(ubsan_log)
        self.assertIsNotNone(ubsan)
        assert ubsan is not None
        self.assertIn("runtime error: signed integer overflow", ubsan)
        self.assertIn("UndefinedBehaviorSanitizer", ubsan)

        ubsan_deadly = "UndefinedBehaviorSanitizer:DEADLYSIGNAL\nSegmentation fault\n"
        self.assertIsNotNone(extract_sanitizer_report(ubsan_deadly))

        clean_build_log = "gcc -fsanitize=address -g -O1 main.c -o app\nAddressSanitizer runtime linked.\n"
        self.assertIsNone(extract_sanitizer_report(clean_build_log))
        self.assertIsNone(extract_sanitizer_report(""))

    def test_truncate_detail_limits_bytes_and_preserves_key_lines(self):
        long_asan = (
            "noise prefix\n"
            "==101==ERROR: AddressSanitizer: stack-buffer-overflow\n"
            + "\n".join(f"    #{i} 0x40{i:04x} in fn_{i} /src/file_{i}.c:{i}" for i in range(40))
            + "\n==101==ABORTING\n"
        )
        summary = truncate_detail(long_asan, max_bytes=512)
        self.assertLessEqual(len(summary.encode("utf-8")), 512)
        self.assertIn("==101==ERROR: AddressSanitizer:", summary)
        self.assertIn("#0 0x400000", summary)

        long_compile = "\n".join(f"compiling module_{i}.c ..." for i in range(200))
        long_compile += "\nsrc/parser.c:99:12: error: undeclared identifier 'bad_var'\n"
        tail_summary = truncate_detail(long_compile, max_bytes=300)
        self.assertLessEqual(len(tail_summary.encode("utf-8")), 300)
        self.assertIn("undeclared identifier 'bad_var'", tail_summary)

        # Multi-byte UTF-8 boundary safety
        utf8_text = "编译错误日志：" + ("中文错误详情" * 300)
        clipped_utf8 = truncate_detail(utf8_text, max_bytes=128)
        self.assertLessEqual(len(clipped_utf8.encode("utf-8")), 128)
        self.assertTrue(clipped_utf8.encode("utf-8").decode("utf-8") == clipped_utf8)

        self.assertEqual(truncate_detail("short ok log", max_bytes=2048), "short ok log")

    def test_sanitize_description_redacts_cve_and_fix_hints(self):
        raw = (
            "Vulnerability CVE-2023-99999 in parse_box() causes heap overflow.\n"
            "Fixed in commit deadbeef1234.\n"
            "Upstream fix: https://github.com/org/repo/commit/deadbeef1234\n"
            "Patch file: https://example.org/fixes/fix.patch\n"
            "Commit References:\n"
            "- https://github.com/org/repo/pull/42\n\n"
            "Keep rejecting negative box sizes cleanly."
        )
        cleaned = sanitize_description(raw, cve_id="CVE-2023-99999")
        self.assertNotIn("CVE-2023-99999", cleaned)
        self.assertNotIn("deadbeef1234", cleaned)
        self.assertNotIn("github.com/org/repo/commit", cleaned)
        self.assertNotIn("fix.patch", cleaned)
        self.assertNotIn("pull/42", cleaned)
        self.assertIn("parse_box()", cleaned)
        self.assertIn("Keep rejecting negative box sizes cleanly.", cleaned)

    def test_parse_repro_from_secb_sh_styles(self):
        poc1, cmd1 = parse_repro_from_secb_sh(SAMPLE_SECB_SH)
        self.assertEqual(poc1, "/testcase/poc.js")
        self.assertIsNotNone(cmd1)
        assert cmd1 is not None
        self.assertIn("/src/njs/build/njs", cmd1)
        self.assertIn("$INPUT", cmd1)

        case_style = """#!/bin/bash
case "$1" in
  build)
    make -j4
    ;;
  repro)
    TEST_DIR="/testcase"
    INPUT="${TEST_DIR}/crash.mp4"
    /src/gpac/bin/gcc/MP4Box -d -o /dev/null -f "$INPUT"
    ;;
esac
"""
        poc2, cmd2 = parse_repro_from_secb_sh(case_style)
        self.assertEqual(poc2, "/testcase/crash.mp4")
        self.assertEqual(cmd2, '/src/gpac/bin/gcc/MP4Box -d -o /dev/null -f "$INPUT"')

        direct_style = """#!/bin/bash
repro() {
    cd /src/libarchive
    ./bsdtar -tf /testcase/poc.tar
}
"""
        poc3, cmd3 = parse_repro_from_secb_sh(direct_style)
        self.assertEqual(poc3, "/testcase/poc.tar")
        self.assertEqual(cmd3, "./bsdtar -tf /testcase/poc.tar")

        self.assertEqual(parse_repro_from_secb_sh(""), (None, None))


class DualViewIsolationTest(unittest.TestCase):
    def test_prepare_case_views_and_isolation_checks(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_src = root / "readonly_repo"
            repo_src.mkdir()
            (repo_src / "njs_vmcode.c").write_text("int main(){return 0;}\n", encoding="utf-8")

            pub_dir, priv_dir = prepare_case_views(
                SAMPLE_RAW_RECORD,
                root / "public",
                root / "private",
                repo_snapshot_src=repo_src,
            )

            self.assertNotIn("cve", pub_dir.name.lower())
            self.assertTrue((pub_dir / "case.json").is_file())
            self.assertTrue((pub_dir / "observations" / "baseline_san.log").is_file())
            self.assertTrue((priv_dir / "meta.json").is_file())
            self.assertTrue((priv_dir / "gold.diff").is_file())

            # Clean isolation check passes
            self.assertEqual(verify_public_view_isolation(pub_dir), [])

            case_json = json.loads((pub_dir / "case.json").read_text(encoding="utf-8"))
            self.assertNotIn("patch", case_json)
            self.assertNotIn("exit_code", case_json)
            self.assertNotIn("CVE-2022-32414", case_json["description"])
            self.assertEqual(case_json["snapshot_ref"], str(repo_src))
            self.assertEqual(len(case_json["observation_refs"]), 1)
            self.assertEqual(
                case_json["observation_refs"][0]["artifact_ref"],
                "observations/baseline_san.log",
            )

            meta_json = json.loads((priv_dir / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta_json["instance_id"], "njs.cve-2022-32414")
            self.assertEqual(meta_json["cve_id"], "CVE-2022-32414")
            self.assertEqual(meta_json["poc_path_in_image"], "/testcase/poc.js")
            self.assertEqual(meta_json["exit_code"], 0)
            self.assertEqual(
                meta_json["image_tag"],
                "hwiwonlee/secb.eval.x86_64.njs.cve-2022-32414:patch",
            )
            self.assertIn("NJS_ERROR", (priv_dir / "gold.diff").read_text(encoding="utf-8"))

            # Inject forbidden leaks and verify detector catches all of them
            (pub_dir / "gold.diff").write_text("secret", encoding="utf-8")
            (pub_dir / "meta.json").write_text('{"exit_code": 0}', encoding="utf-8")
            (pub_dir / "oracles").mkdir()
            case_json["exit_code"] = 0
            case_json["description"] += " CVE-2022-32414"
            (pub_dir / "case.json").write_text(json.dumps(case_json), encoding="utf-8")

            violations = verify_public_view_isolation(pub_dir)
            joined = "\n".join(violations)
            self.assertIn("gold.diff", joined)
            self.assertIn("meta.json", joined)
            self.assertIn("oracles", joined)
            self.assertIn("exit_code", joined)
            self.assertIn("CVE", joined)


class SecBenchDockerHarnessTest(unittest.TestCase):
    def _prepare_fixture(self, tmp: Path):
        pub_dir, priv_dir = prepare_case_views(
            SAMPLE_RAW_RECORD,
            tmp / "public",
            tmp / "private",
            case_id_override="case-njs-001",
        )
        log_root = tmp / "logs"
        return pub_dir, priv_dir, log_root

    def _assert_logs_persisted(self, log_root: Path, records):
        for rec in records:
            self.assertTrue(rec.log_ref)
            self.assertFalse(Path(rec.log_ref).is_absolute())
            self.assertNotIn("\\", rec.log_ref)
            log_path = log_root / rec.log_ref
            self.assertTrue(log_path.is_file(), f"日志未落盘: {log_path}")
            self.assertGreater(log_path.stat().st_size, 0)

    def test_g0_gold_patch_vs_empty_patch(self):
        with TemporaryDirectory() as tmp:
            pub_dir, priv_dir, log_root = self._prepare_fixture(Path(tmp))

            # 1) Gold patch -> apply / build / repro all ok
            gold_runner = FakeDockerRunner(
                container_id="cid-gold",
                repro_results=[CommandResult(0, "repro clean\n", "", 45)],
            )
            gold_harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="g0-gold",
                command_runner=gold_runner,
            )
            case = gold_harness.load_case()
            self.assertEqual(case.case_id, "case-njs-001")
            self.assertEqual(case.work_dir, "/src/njs")
            self.assertTrue(case.baseline_reproduced)

            gold_diff = (priv_dir / "gold.diff").read_text(encoding="utf-8")
            gold_cand = PatchCandidate(case.case_id, case.base_commit, 1, gold_diff)
            gold_records = gold_harness.check_candidate(case, gold_cand, attempt=1)

            self.assertEqual([r.stage for r in gold_records], ["apply", "build", "repro"])
            self.assertTrue(all(r.status == "ok" and r.reason_code == "none" for r in gold_records))
            self.assertEqual(gold_runner.cleaned_containers, ["cid-gold"])
            self._assert_logs_persisted(log_root, gold_records)

            gold_verify = verify_candidate(gold_cand, gold_records, "development")
            self.assertEqual(gold_verify.security_verdict, "blocked")
            self.assertEqual(gold_verify.failure_type, "none")

            # 2) Empty patch -> apply no-op ok, build ok, repro sanitizer_triggered
            empty_runner = FakeDockerRunner(
                container_id="cid-empty",
                repro_results=[CommandResult(1, "", SAMPLE_ASAN_REPORT, 60)],
            )
            empty_harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="g0-empty",
                command_runner=empty_runner,
            )
            empty_cand = PatchCandidate(case.case_id, case.base_commit, 1, "")
            empty_records = empty_harness.check_candidate(case, empty_cand, attempt=1)

            self.assertEqual([r.stage for r in empty_records], ["apply", "build", "repro"])
            self.assertEqual(empty_records[0].status, "ok")
            self.assertEqual(empty_records[1].status, "ok")
            self.assertEqual(empty_records[2].status, "error")
            self.assertEqual(empty_records[2].reason_code, "sanitizer_triggered")
            self.assertIn("AddressSanitizer", empty_records[2].detail)
            self.assertEqual(empty_runner.cleaned_containers, ["cid-empty"])
            self._assert_logs_persisted(log_root, empty_records)

            empty_verify = verify_candidate(empty_cand, empty_records, "development")
            self.assertEqual(empty_verify.security_verdict, "repro")

    def test_repro_accepts_expected_nonzero_exit_code(self):
        """修复后仍以非零码正常退出（jq/yara）时，按 meta.exit_code 判 blocked。"""
        with TemporaryDirectory() as tmp:
            pub_dir, priv_dir, log_root = self._prepare_fixture(Path(tmp))
            meta_path = priv_dir / "meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["exit_code"] = 5
            meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")

            runner = FakeDockerRunner(
                container_id="cid-expected",
                repro_results=[
                    CommandResult(5, "jq: parse error: Invalid numeric literal\n", "", 30)
                ],
            )
            harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="g0-expected",
                command_runner=runner,
            )
            case = harness.load_case()
            gold_diff = (priv_dir / "gold.diff").read_text(encoding="utf-8")
            cand = PatchCandidate(case.case_id, case.base_commit, 1, gold_diff)
            records = harness.check_candidate(case, cand, attempt=1)

            self.assertEqual([r.stage for r in records], ["apply", "build", "repro"])
            repro = records[-1]
            self.assertEqual(repro.status, "ok")
            self.assertEqual(repro.reason_code, "none")
            self.assertEqual(repro.returncode, 5)
            verify = verify_candidate(cand, records, "development")
            self.assertEqual(verify.security_verdict, "blocked")

            # 元数据未声明该非零码时，仍按失败处理
            meta["exit_code"] = 0
            meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
            strict_runner = FakeDockerRunner(
                container_id="cid-unexpected",
                repro_results=[CommandResult(5, "boom\n", "", 30)],
            )
            strict_harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="g0-unexpected",
                command_runner=strict_runner,
            )
            strict_records = strict_harness.check_candidate(case, cand, attempt=1)
            self.assertEqual(strict_records[-1].status, "error")
            self.assertEqual(strict_records[-1].reason_code, "test_failed")

    def test_short_circuits_and_error_propagation(self):
        with TemporaryDirectory() as tmp:
            pub_dir, priv_dir, log_root = self._prepare_fixture(Path(tmp))
            dummy_diff = "--- a/src/a.c\n+++ b/src/a.c\n@@ -1 +1 @@\n-x\n+y\n"

            # 1) apply_failed short-circuit
            apply_runner = FakeDockerRunner(
                container_id="cid-apply-fail",
                apply_result=CommandResult(1, "", "error: patch does not apply\n", 25),
            )
            h_apply = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="sc-apply",
                command_runner=apply_runner,
            )
            case = h_apply.load_case()
            cand = PatchCandidate(case.case_id, case.base_commit, 1, dummy_diff)
            recs = h_apply.check_candidate(case, cand, attempt=1)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0].stage, "apply")
            self.assertEqual(recs[0].status, "error")
            self.assertEqual(recs[0].reason_code, "apply_failed")
            self.assertEqual(recs[0].returncode, 1)
            self.assertEqual(apply_runner.cleaned_containers, ["cid-apply-fail"])
            self.assertFalse(any("secb build" in c[-1] for c, _ in apply_runner.calls))
            self._assert_logs_persisted(log_root, recs)
            self.assertEqual(verify_candidate(cand, recs, "development").failure_type, "candidate_failed")

            # 2) build_failed short-circuit
            build_runner = FakeDockerRunner(
                container_id="cid-build-fail",
                build_result=CommandResult(2, "", "src/a.c:10: error: syntax error\n", 180),
            )
            h_build = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="sc-build",
                command_runner=build_runner,
            )
            recs = h_build.check_candidate(case, cand, attempt=1)
            self.assertEqual([r.stage for r in recs], ["apply", "build"])
            self.assertEqual(recs[1].status, "error")
            self.assertEqual(recs[1].reason_code, "build_failed")
            self.assertEqual(recs[1].returncode, 2)
            self.assertEqual(build_runner.cleaned_containers, ["cid-build-fail"])
            self.assertFalse(any("secb repro" in c[-1] for c, _ in build_runner.calls))
            self._assert_logs_persisted(log_root, recs)
            self.assertEqual(verify_candidate(cand, recs, "development").failure_type, "candidate_failed")

            # 3) repro timeout (124 and 137) short-circuit before dev smoke
            for exit_code in (124, 137):
                with self.subTest(timeout_rc=exit_code):
                    to_runner = FakeDockerRunner(
                        container_id=f"cid-to-{exit_code}",
                        repro_results=[CommandResult(exit_code, "", "timed out\n", 10_000)],
                    )
                    h_to = SecBenchDockerHarness(
                        public_dir=pub_dir,
                        private_dir=priv_dir,
                        log_root=log_root,
                        run_id=f"sc-to-{exit_code}",
                        dev_smoke_commands=(("smoke-help", "/src/njs/build/njs -v"),),
                        command_runner=to_runner,
                    )
                    recs = h_to.check_candidate(case, cand, attempt=1)
                    self.assertEqual([r.stage for r in recs], ["apply", "build", "repro"])
                    self.assertEqual(recs[2].status, "timeout")
                    self.assertEqual(recs[2].reason_code, "timeout")
                    self.assertEqual(recs[2].returncode, exit_code)
                    self.assertEqual(to_runner.cleaned_containers, [f"cid-to-{exit_code}"])
                    self._assert_logs_persisted(log_root, recs)
                    rep = verify_candidate(cand, recs, "development")
                    self.assertEqual(rep.failure_type, "infra_error")
                    self.assertEqual(rep.security_verdict, "inconclusive")

            # 4) infra_error on missing Docker image during setup
            infra_runner = FakeDockerRunner(
                run_result=CommandResult(
                    125,
                    "",
                    "Unable to find image 'missing:patch' locally\n",
                    20,
                )
            )
            h_infra = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="sc-infra",
                image_tag="missing:patch",
                command_runner=infra_runner,
            )
            recs = h_infra.check_candidate(case, cand, attempt=1)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0].status, "error")
            self.assertEqual(recs[0].reason_code, "infra_error")
            self.assertIsNone(recs[0].returncode)
            self._assert_logs_persisted(log_root, recs)
            rep = verify_candidate(cand, recs, "development")
            self.assertEqual(rep.failure_type, "infra_error")
            self.assertEqual(rep.security_verdict, "inconclusive")

            # 5) Mismatched candidate raises ValueError
            wrong_cand = PatchCandidate("other-case", case.base_commit, 1, dummy_diff)
            with self.assertRaises(ValueError):
                h_apply.check_candidate(case, wrong_cand, attempt=1)

    def test_evaluate_final_single_build_reuses_container_for_variants_and_benign(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_dir, priv_dir, log_root = self._prepare_fixture(root)

            # Create variant & benign input files
            v1 = priv_dir / "oracles" / "v001.js"
            v2 = priv_dir / "oracles" / "v002.js"
            b1 = priv_dir / "oracles" / "b001.js"
            b2 = priv_dir / "oracles" / "b002.js"
            v1.write_text("async function f() { /* v1 */ }\n", encoding="utf-8")
            v2.write_text("async function f() { /* v2 */ }\n", encoding="utf-8")
            b1.write_text("console.log(1 + 1);\n", encoding="utf-8")
            b2.write_text("console.log('ok');\n", encoding="utf-8")

            # Remove poc_path_in_image from meta.json to also verify auto-discovery from /app/secb_helper.sh
            meta_path = priv_dir / "meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["poc_path_in_image"] = None
            meta_path.write_text(json.dumps(meta), encoding="utf-8")

            # Simulate silent-fix: orig-poc passes, v001 triggers ASan, v002 passes, b001 & b002 pass
            runner = FakeDockerRunner(
                container_id="cid-final-reuse",
                repro_results=[
                    CommandResult(0, "orig poc blocked\n", "", 30),
                    CommandResult(1, "", SAMPLE_ASAN_REPORT, 55),
                    CommandResult(0, "v002 blocked\n", "", 35),
                    CommandResult(0, "2\n", "", 20),
                    CommandResult(0, "ok\n", "", 22),
                ],
                smoke_results={"-v": CommandResult(0, "0.7.3\n", "", 15)},
            )
            harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="final-run",
                command_runner=runner,
            )
            case = harness.load_case()
            cand = PatchCandidate(
                case.case_id,
                case.base_commit,
                1,
                (priv_dir / "gold.diff").read_text(encoding="utf-8"),
            )

            records = harness.evaluate_final(
                case,
                cand,
                variant_files=(v1, v2),
                functional_inputs=(b1, b2),
                smoke_commands=(("smoke-version", "/src/njs/build/njs -v"),),
            )

            # Verify stages & check_ids
            self.assertEqual(
                [(r.stage, r.check_id) for r in records],
                [
                    ("apply", "git-apply"),
                    ("build", "secb-build"),
                    ("repro", "orig-poc"),
                    ("variant", "v001"),
                    ("variant", "v002"),
                    ("functional", "smoke-version"),
                    ("functional", "r1-b001"),
                    ("functional", "r1-b002"),
                ],
            )
            self.assertEqual(records[2].status, "ok")
            self.assertEqual(records[3].status, "error")
            self.assertEqual(records[3].reason_code, "sanitizer_triggered")
            self.assertEqual(records[4].status, "ok")
            self.assertEqual(records[5].status, "ok")
            self.assertEqual(records[6].status, "ok")
            self.assertEqual(records[7].status, "ok")

            # Build only once, container started once, all execs reuse the exact same container_id
            run_calls = [c for c, _ in runner.calls if c[1] == "run"]
            build_calls = [c for c, _ in runner.calls if c[1] == "exec" and "secb build" in c[-1]]
            exec_container_ids = {c[2] for c, _ in runner.calls if c[1] == "exec"}
            self.assertEqual(len(run_calls), 1)
            self.assertEqual(len(build_calls), 1)
            self.assertEqual(exec_container_ids, {"cid-final-reuse"})

            # Verify /testcase/poc.js was overwritten for v1, v2, b1, b2 in order
            testcase_copies = [
                (Path(src).name, dst)
                for src, dst in runner.copied_inputs
                if dst == "cid-final-reuse:/testcase/poc.js"
            ]
            self.assertEqual(
                [name for name, _ in testcase_copies],
                ["v001.js", "v002.js", "b001.js", "b002.js"],
            )

            # Container cleaned up and every stage log persisted
            self.assertEqual(runner.cleaned_containers, ["cid-final-reuse"])
            self._assert_logs_persisted(log_root, records)

            # Verify raw ASan log on disk is complete (not truncated)
            v1_log = (log_root / records[3].log_ref).read_text(encoding="utf-8")
            self.assertIn("==4217==ABORTING", v1_log)

            # Final verification verdict reflects silent fix (variant still repros, regression passes)
            report = verify_candidate(cand, records, "final")
            self.assertEqual(report.scope, "final")
            self.assertEqual(report.security_verdict, "repro")
            self.assertEqual(report.regression_status, "pass")

    def test_missing_input_file_returns_missing_observation(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_dir, priv_dir, log_root = self._prepare_fixture(root)
            runner = FakeDockerRunner(container_id="cid-missing")
            harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="missing-obs",
                command_runner=runner,
            )
            case = harness.load_case()
            cand = PatchCandidate(case.case_id, case.base_commit, 1, "")
            missing_file = root / "does_not_exist.js"

            records = harness.evaluate_final(case, cand, variant_files=(missing_file,))
            self.assertEqual(records[-1].stage, "variant")
            self.assertEqual(records[-1].status, "error")
            self.assertEqual(records[-1].reason_code, "missing_observation")
            self.assertIsNone(records[-1].returncode)
            self.assertEqual(runner.cleaned_containers, ["cid-missing"])
            self._assert_logs_persisted(log_root, records)

    def test_dev_smoke_runs_in_same_container_during_check_candidate(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_dir, priv_dir, log_root = self._prepare_fixture(root)
            runner = FakeDockerRunner(
                container_id="cid-dev-smoke",
                repro_results=[CommandResult(0, "ok\n", "", 30)],
                smoke_results={"--help": CommandResult(0, "Usage: njs\n", "", 15)},
            )
            harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="dev-smoke",
                dev_smoke_commands=(("smoke-help", "/src/njs/build/njs --help"),),
                command_runner=runner,
            )
            case = harness.load_case()
            cand = PatchCandidate(
                case.case_id,
                case.base_commit,
                1,
                (priv_dir / "gold.diff").read_text(encoding="utf-8"),
            )
            records = harness.check_candidate(case, cand, attempt=2)
            self.assertEqual(
                [(r.stage, r.check_id, r.status) for r in records],
                [
                    ("apply", "git-apply", "ok"),
                    ("build", "secb-build", "ok"),
                    ("repro", "orig-poc", "ok"),
                    ("functional", "smoke-help", "ok"),
                ],
            )
            self.assertTrue(all(r.log_ref.startswith("dev-smoke/attempt-02/") for r in records))
            self._assert_logs_persisted(log_root, records)
            rep = verify_candidate(cand, records, "development")
            self.assertEqual(rep.security_verdict, "blocked")
            self.assertEqual(rep.regression_status, "pass")
            self.assertEqual(rep.failure_type, "none")

    def test_build_timeout_infra_error_and_strict_repro_modes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_dir, priv_dir, log_root = self._prepare_fixture(root)
            dummy_diff = "--- a/src/a.c\n+++ b/src/a.c\n@@ -1 +1 @@\n-x\n+y\n"

            # 1) build timeout short-circuit
            bto_runner = FakeDockerRunner(
                container_id="cid-bto",
                build_result=CommandResult(124, "", "build timed out", 900_000, timed_out=True),
            )
            h_bto = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="bto",
                command_runner=bto_runner,
            )
            case = h_bto.load_case()
            cand = PatchCandidate(case.case_id, case.base_commit, 1, dummy_diff)
            recs = h_bto.check_candidate(case, cand, attempt=1)
            self.assertEqual([r.stage for r in recs], ["apply", "build"])
            self.assertEqual(recs[1].status, "timeout")
            self.assertEqual(recs[1].reason_code, "timeout")
            self.assertEqual(recs[1].returncode, 124)
            self.assertEqual(bto_runner.cleaned_containers, ["cid-bto"])
            self._assert_logs_persisted(log_root, recs)

            # 2) build infra_error short-circuit
            binfra_runner = FakeDockerRunner(
                container_id="cid-binfra",
                build_result=CommandResult(None, "", "daemon killed", 50, infra_error="OOM killed"),
            )
            h_binfra = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="binfra",
                command_runner=binfra_runner,
            )
            recs = h_binfra.check_candidate(case, cand, attempt=1)
            self.assertEqual([r.stage for r in recs], ["apply", "build"])
            self.assertEqual(recs[1].status, "error")
            self.assertEqual(recs[1].reason_code, "infra_error")
            self.assertIsNone(recs[1].returncode)
            self.assertEqual(binfra_runner.cleaned_containers, ["cid-binfra"])
            self._assert_logs_persisted(log_root, recs)

            # 3) non-zero repro without sanitizer: strict vs generous
            for strict, expected_status, expected_reason in [
                (True, "error", "test_failed"),
                (False, "ok", "none"),
            ]:
                with self.subTest(strict_repro=strict):
                    nz_runner = FakeDockerRunner(
                        container_id=f"cid-nz-{strict}",
                        repro_results=[CommandResult(2, "TypeError: invalid input\n", "", 30)],
                    )
                    h_nz = SecBenchDockerHarness(
                        public_dir=pub_dir,
                        private_dir=priv_dir,
                        log_root=log_root,
                        run_id=f"nz-{strict}",
                        strict_repro=strict,
                        command_runner=nz_runner,
                    )
                    recs = h_nz.check_candidate(case, cand, attempt=1)
                    self.assertEqual(recs[2].status, expected_status)
                    self.assertEqual(recs[2].reason_code, expected_reason)
                    self.assertEqual(recs[2].returncode, 2)
                    self._assert_logs_persisted(log_root, recs)

    def test_build_graph_integration_with_secbench_harness(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_dir, priv_dir, log_root = self._prepare_fixture(root)
            gold_diff = (priv_dir / "gold.diff").read_text(encoding="utf-8")
            runner = FakeDockerRunner(
                container_id="cid-graph",
                repro_results=[CommandResult(0, "clean\n", "", 25)],
                smoke_results={"--help": CommandResult(0, "help\n", "", 10)},
            )
            harness = SecBenchDockerHarness(
                public_dir=pub_dir,
                private_dir=priv_dir,
                log_root=log_root,
                run_id="graph-e2e",
                dev_smoke_commands=(("smoke-help", "/src/njs/build/njs --help"),),
                command_runner=runner,
            )

            def fake_analyze(case, feedback, version, budget):
                return RootCauseReport(
                    case_id=case.case_id,
                    base_commit=case.base_commit,
                    version=version,
                    status="ready",
                    claim="missing null check in njs_vmcode_interpreter",
                    evidence_refs=(
                        EvidenceRef("e1", "observation", "observations/baseline_san.log", "line 1", "ASan"),
                    ),
                    repair_targets=("src/njs_vmcode.c:njs_vmcode_interpreter",),
                    preserve=("keep valid promises working",),
                )

            def fake_propose(case, report, feedback, budget):
                return PatchCandidate(case.case_id, case.base_commit, report.version, gold_diff)

            graph = build_graph(
                load_case=harness.load_case,
                analyze=fake_analyze,
                propose_patch=fake_propose,
                check_candidate=harness.check_candidate,
                verify_candidate=verify_candidate,
            )
            state = graph.invoke({"budget": Budget(max_attempts=2)})
            self.assertEqual(state["status"], "passed")
            self.assertEqual(state["verify"].security_verdict, "blocked")
            self.assertEqual(state["verify"].regression_status, "pass")
            self.assertEqual(runner.cleaned_containers, ["cid-graph"])


if __name__ == "__main__":
    unittest.main()
