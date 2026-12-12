"""SEC-Bench 离线评测流水线 CLI（G0 门禁、阶段 0 Oracle 准备、阶段 2 Final 评测与离线汇总）。

严格对齐 docs/specs/harness.md、docs/specs/verification.md 与 docs/specs/oracle-eval.md：
- `g0`：零 LLM 消耗准入门禁（公开视图隔离 + 空补丁判 repro + gold.diff 判 blocked）；
- `prepare-oracles`：阶段 0 构建可复用 :vuln-built / :gold 镜像、层 1 结构化变异 + 可选层 2 LLM 兜底、
  四态配对过滤、R1 良性语料黄金基线录制与 manifest.json 落盘；
- `eval-final`：阶段 2 对冻结的 runs/<run_id>/patch.diff 执行一次构建 + 原 PoC / 私有变体 / R0+R1 差分，
  落盘 final/verify.json 与 final/execution.json；
- `report`：纯离线从 runs/ 与 manifest.json 复算 B0–B3 主表、透明覆盖率与配对消融矩阵。
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from .contracts import (
    SCHEMA_VERSION,
    CaseInput,
    ExecutionRecord,
    PatchCandidate,
)
from .eval_pipeline import (
    aggregate_metrics,
    compare_paired_runs,
    load_outcomes_from_dir,
    render_markdown_summary,
)
from .harness import (
    CommandResult,
    SecBenchDockerHarness,
    extract_sanitizer_report,
    truncate_detail,
    verify_public_view_isolation,
)
from .llm import LLMConfig, OpenAICompatibleClient
from .oracle import (
    BenignBaselineResult,
    GoldenBenignEntry,
    NormalizedSnapshot,
    OracleManifest,
    PairFilterResult,
    RunExecution,
    VariantCandidate,
    VariantEntry,
    classify_run_outcome,
    evaluate_decision_gates,
    evaluate_r1_regression,
    extract_sanitizer_signature,
    load_manifest,
    mutate_binary,
    mutate_text_script,
    pair_filter_variants,
    record_gold_benign_baseline,
    save_manifest,
)
from .verification import verify_candidate

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".rb",
        ".py",
        ".php",
        ".lua",
        ".sh",
        ".txt",
        ".json",
        ".xml",
        ".html",
        ".htm",
        ".svg",
        ".css",
        ".sql",
        ".yaml",
        ".yml",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".conf",
        ".cfg",
        ".ini",
    }
)

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def _write_payload(path: Path, payload: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, bytes):
        path.write_bytes(payload)
    else:
        path.write_text(payload, encoding="utf-8", newline="\n")
    return path


def _is_text_payload(poc_ext: str, raw_bytes: bytes) -> bool:
    if poc_ext.lower() in TEXT_EXTENSIONS:
        try:
            raw_bytes.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    if b"\x00" in raw_bytes:
        return False
    try:
        raw_bytes.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _cmd_result_to_run_execution(
    res: CommandResult,
    san_report: str | None,
) -> RunExecution:
    return RunExecution(
        returncode=res.returncode,
        sanitizer_report=san_report,
        timed_out=bool(res.timed_out or res.returncode in (124, 137)),
        stdout=res.stdout,
        stderr=res.stderr,
    )


def _docker_image_exists(harness: SecBenchDockerHarness, image_tag: str) -> bool:
    res = harness._command_runner([harness.docker_bin, "image", "inspect", image_tag], 15.0)
    return res.returncode == 0


def _read_private_meta(private_dir: Path) -> dict[str, Any]:
    meta_path = private_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"缺少私有元数据文件: {meta_path}")
    return json.loads(meta_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# G0 门禁（零 LLM 消耗）
# ---------------------------------------------------------------------------


def run_g0_gate(
    public_dir: Path,
    private_dir: Path,
    *,
    output_dir: Path = Path("runs/g0"),
    harness: SecBenchDockerHarness | None = None,
) -> dict[str, Any]:
    """执行 G0 门禁：公开视图隔离 + 空补丁判 repro + gold.diff 判 blocked。"""
    violations = verify_public_view_isolation(public_dir)
    if violations:
        raise RuntimeError(f"公开视图隔离检查未通过: {violations}")

    gold_path = private_dir / "gold.diff"
    if not gold_path.is_file():
        raise FileNotFoundError(f"缺少 gold.diff: {gold_path}")
    gold_diff = gold_path.read_text(encoding="utf-8")

    active_harness = harness or SecBenchDockerHarness(
        public_dir=public_dir,
        private_dir=private_dir,
        log_root=output_dir,
        run_id=f"g0-{public_dir.name}",
    )
    case = active_harness.load_case()

    empty_cand = PatchCandidate(case.case_id, case.base_commit, 1, "")
    empty_recs = active_harness.check_candidate(case, empty_cand, attempt=1)
    empty_report = verify_candidate(empty_cand, empty_recs, "development")

    gold_cand = PatchCandidate(case.case_id, case.base_commit, 1, gold_diff)
    gold_recs = active_harness.check_candidate(case, gold_cand, attempt=2)
    gold_report = verify_candidate(gold_cand, gold_recs, "development")

    empty_repro_san = any(
        r.stage == "repro" and r.reason_code == "sanitizer_triggered" for r in empty_recs
    )
    passed = (
        empty_report.security_verdict == "repro"
        and empty_repro_san
        and gold_report.security_verdict == "blocked"
        and gold_report.failure_type == "none"
    )
    result = {
        "case_id": case.case_id,
        "isolation_violations": violations,
        "empty": {
            "stages": [(r.stage, r.status, r.reason_code, r.returncode) for r in empty_recs],
            "security_verdict": empty_report.security_verdict,
            "failure_type": empty_report.failure_type,
            "sanitizer_triggered": empty_repro_san,
        },
        "gold": {
            "stages": [(r.stage, r.status, r.reason_code, r.returncode) for r in gold_recs],
            "security_verdict": gold_report.security_verdict,
            "failure_type": gold_report.failure_type,
        },
        "passed": passed,
    }
    return result


# ---------------------------------------------------------------------------
# 阶段 0：良性语料收集、层 2 LLM 变体兜底、基线序列化与 Oracle 准备
# ---------------------------------------------------------------------------


def collect_repo_benign_fixtures(
    repo_dir: Path,
    poc_ext: str,
    *,
    limit: int = 10,
) -> list[tuple[str, bytes | str]]:
    """从仓库测试目录收集独立可运行的良性样本（支持 NJS Test262 `.t.js` 内联装配）。"""
    if not repo_dir.is_dir() or limit <= 0:
        return []

    ext = poc_ext.lower()
    collected: list[tuple[str, bytes | str]] = []

    # NJS / Test262 风格：将 test/harness/*.js 按 test/prepare 规则内联成独立 JS 文件
    harness_dir = repo_dir / "test" / "harness"
    js_test_dir = repo_dir / "test" / "js"
    if ext == ".js" and (harness_dir / "assert.js").is_file() and js_test_dir.is_dir():
        all_tjs = sorted(js_test_dir.glob("*.t.js"))
        priority = [
            p
            for p in all_tjs
            if p.name.startswith(("promise_", "async_", "for_", "array_", "typed_array"))
        ]
        others = [p for p in all_tjs if p not in priority]
        ordered = priority + others

        for path in ordered:
            if len(collected) >= limit:
                break
            try:
                body = path.read_text(encoding="utf-8")
            except OSError:
                continue
            if "negative:" in body or "paths:" in body or "raw" in body:
                continue
            if "require(" in body or "import " in body:
                continue
            includes = ["assert.js", "sta.js"]
            inc_match = re.search(r"includes:\s*\[([^\]]*)\]", body)
            if inc_match:
                extra = [
                    tok.strip()
                    for tok in inc_match.group(1).replace(",", " ").split()
                    if tok.strip()
                ]
                includes.extend(extra)
            flags_match = re.search(r"flags:\s*\[([^\]]*)\]", body)
            if flags_match and "async" in flags_match.group(1):
                includes = ["compatPrint.js", "doneprintHandle.js", *includes]

            chunks: list[str] = []
            missing_inc = False
            for inc_name in includes:
                inc_path = harness_dir / inc_name
                if not inc_path.is_file():
                    missing_inc = True
                    break
                chunks.append(inc_path.read_text(encoding="utf-8"))
            if missing_inc:
                continue
            chunks.append(body)
            stem = re.sub(r"[^A-Za-z0-9_-]+", "_", path.stem)
            collected.append((f"repo_{stem}", "\n".join(chunks)))
        return collected

    # 通用回退：扫描 tests/ 或 test/ 下同扩展名小文件
    for sub in ("tests", "test", "fixtures"):
        base = repo_dir / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob(f"*{ext}")):
            if len(collected) >= limit:
                break
            if not path.is_file() or path.stat().st_size > 65_536:
                continue
            stem = re.sub(r"[^A-Za-z0-9_-]+", "_", path.stem)
            if ext in TEXT_EXTENSIONS:
                try:
                    collected.append((f"repo_{stem}", path.read_text(encoding="utf-8")))
                except (OSError, UnicodeDecodeError):
                    continue
            else:
                try:
                    collected.append((f"repo_{stem}", path.read_bytes()))
                except OSError:
                    continue
    return collected


def generate_llm_text_variants(
    client: OpenAICompatibleClient,
    case: CaseInput,
    orig_poc_text: str,
    baseline_san: str,
    *,
    count: int = 12,
) -> list[tuple[str, str]]:
    """层 2 LLM 兜底变体生成器（仅接收公开描述 + sanitizer 栈 + 原 PoC，严禁读取 gold.diff）。"""
    system_prompt = (
        "You are a security testing engineer generating diverse regression/variant PoC inputs "
        "to test whether a vulnerability patch fixes the underlying root cause rather than overfitting "
        "to one PoC.\n"
        "Strict rules:\n"
        "1. Output ONLY a JSON object with a single key `variants`, whose value is a list of objects "
        'with keys `label` (short ASCII identifier) and `code` (complete standalone runnable input).\n'
        "2. Each variant must exercise the same root vulnerability via meaningfully different APIs, "
        "control flow, container/type choices, or edge values (not just renaming variables).\n"
        "3. Do NOT include markdown commentary outside the JSON."
    )
    user_prompt = (
        f"Target language: {case.lang}\n"
        f"Sanitizer: {case.sanitizer}\n"
        f"Bug description:\n{case.description[:2500]}\n\n"
        f"Baseline sanitizer stack:\n{baseline_san[:1500]}\n\n"
        f"Original PoC:\n```\n{orig_poc_text[:3000]}\n```\n\n"
        f"Generate {count} diverse standalone PoC variants that should trigger the same vulnerability "
        "on the unpatched binary while executing cleanly once properly fixed."
    )
    resp = client.chat(
        [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        name="oracle.llm_variants",
        temperature=0.4,
        metadata={"case_id": case.case_id},
    )
    raw = resp.content.strip()
    match = _JSON_FENCE_RE.search(raw)
    if match:
        raw = match.group(1).strip()
    data = json.loads(raw)
    items = data.get("variants") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return []
    results: list[tuple[str, str]] = []
    seen = {orig_poc_text.strip()}
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "").strip()
        if not code or code in seen:
            continue
        seen.add(code)
        raw_label = str(item.get("label") or f"s{idx:02d}")
        safe_label = re.sub(r"[^A-Za-z0-9_-]+", "_", raw_label).strip("_") or f"s{idx:02d}"
        results.append((f"llm:{safe_label}", code + "\n"))
    return results


def save_benign_baseline(
    baseline: BenignBaselineResult,
    benign_rel_paths: dict[str, str],
    path: Path,
) -> Path:
    """将录制好的 :gold R1 良性黄金基线序列化落盘，供阶段 2 离线差分复用。"""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "regression_evaluable": baseline.regression_evaluable,
        "unstable_inputs": list(baseline.unstable_inputs),
        "unstable_inputs_count": baseline.unstable_inputs_count,
        "entries": [
            {
                "input_id": entry.input_id,
                "file": benign_rel_paths.get(entry.input_id, ""),
                "snapshot": {
                    "returncode": entry.snapshot.returncode,
                    "stdout": entry.snapshot.stdout,
                    "stderr": entry.snapshot.stderr,
                    "output_hashes": [list(pair) for pair in entry.snapshot.output_hashes],
                    "has_sanitizer": entry.snapshot.has_sanitizer,
                    "timed_out": entry.snapshot.timed_out,
                },
            }
            for entry in baseline.entries
        ],
    }
    return _atomic_write_json(path, payload)


def load_benign_baseline(path: Path, oracles_dir: Path) -> BenignBaselineResult:
    """从 benign_baseline.json 反序列化 BenignBaselineResult（payload 为文件路径）。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    entries: list[GoldenBenignEntry] = []
    for item in data.get("entries") or []:
        snap_raw = item["snapshot"]
        snap = NormalizedSnapshot(
            returncode=snap_raw.get("returncode"),
            stdout=str(snap_raw.get("stdout", "")),
            stderr=str(snap_raw.get("stderr", "")),
            output_hashes=tuple((str(k), str(v)) for k, v in (snap_raw.get("output_hashes") or ())),
            has_sanitizer=bool(snap_raw.get("has_sanitizer", False)),
            timed_out=bool(snap_raw.get("timed_out", False)),
        )
        rel_file = str(item.get("file") or "")
        entries.append(
            GoldenBenignEntry(
                input_id=str(item["input_id"]),
                payload=oracles_dir / rel_file if rel_file else None,
                snapshot=snap,
            )
        )
    unstable = tuple(str(x) for x in (data.get("unstable_inputs") or ()))
    return BenignBaselineResult(
        entries=tuple(entries),
        unstable_inputs=unstable,
        unstable_inputs_count=int(data.get("unstable_inputs_count", len(unstable))),
        regression_evaluable=bool(data.get("regression_evaluable", len(entries) > 0)),
    )


def prepare_oracles_for_case(
    public_dir: Path,
    private_dir: Path,
    *,
    gold_image_tag: str | None = None,
    vuln_image_tag: str | None = None,
    max_candidates: int = 30,
    target_valid: int = 8,
    min_valid: int = 3,
    runs_per_variant: int = 3,
    benign_limit: int = 10,
    enable_llm_fallback: bool = True,
    force_rebuild_images: bool = False,
    client: OpenAICompatibleClient | None = None,
    base_harness: SecBenchDockerHarness | None = None,
    vuln_harness: SecBenchDockerHarness | None = None,
    gold_harness: SecBenchDockerHarness | None = None,
) -> tuple[OracleManifest, dict[str, dict[str, Any]]]:
    """阶段 0 完整执行：构建 :vuln-built / :gold 镜像、配对过滤变体、录制 R1 黄金基线并落盘 manifest。"""
    violations = verify_public_view_isolation(public_dir)
    if violations:
        raise RuntimeError(f"公开视图隔离检查未通过: {violations}")

    meta = _read_private_meta(private_dir)
    gold_diff = (private_dir / "gold.diff").read_text(encoding="utf-8")

    oracles_dir = private_dir / "oracles"
    variants_dir = oracles_dir / "variants"
    benign_dir = oracles_dir / "benign"
    oracles_dir.mkdir(parents=True, exist_ok=True)
    variants_dir.mkdir(parents=True, exist_ok=True)
    benign_dir.mkdir(parents=True, exist_ok=True)

    active_base = base_harness or SecBenchDockerHarness(
        public_dir=public_dir,
        private_dir=private_dir,
        log_root=oracles_dir / "logs",
        run_id="phase0-build",
    )
    case = active_base.load_case()
    resolved_vuln_tag = vuln_image_tag or f"secb-vuln-built:{case.case_id}"
    resolved_gold_tag = gold_image_tag or f"secb-gold:{case.case_id}"

    poc_path_in_image = str(meta.get("poc_path_in_image") or "/testcase/poc")
    repro_cmd = str(meta.get("repro_cmd") or "secb repro")
    poc_ext = Path(poc_path_in_image).suffix or ".bin"
    orig_poc_local = oracles_dir / f"orig_poc{poc_ext}"

    # 1) 构建并缓存 :vuln-built 镜像（同时拷出原始 PoC）
    if vuln_harness is None and (
        force_rebuild_images or not _docker_image_exists(active_base, resolved_vuln_tag)
    ):
        env_v = active_base.setup(case.case_id, attempt="build-vuln")
        try:
            cp_out = active_base._command_runner(
                [
                    active_base.docker_bin,
                    "cp",
                    f"{env_v.container_id}:{env_v.poc_path_in_image or poc_path_in_image}",
                    str(orig_poc_local),
                ],
                30.0,
            )
            if cp_out.returncode != 0:
                raise RuntimeError(f"从镜像导出原 PoC 失败: {cp_out.stderr or cp_out.stdout}")
            build_rec = active_base.build_project(env_v, "vuln-baseline")
            if build_rec.status != "ok":
                raise RuntimeError(f"构建漏洞基线镜像失败: {build_rec.detail}")
            commit_res = active_base.commit_image(env_v, resolved_vuln_tag)
            if commit_res.returncode != 0:
                raise RuntimeError(f"commit :vuln-built 镜像失败: {commit_res.stderr}")
        finally:
            active_base.cleanup(env_v)

    # 若 :vuln-built 已存在但本地尚未导出 orig_poc，则从基础镜像拷出
    if not orig_poc_local.is_file():
        env_tmp = active_base.setup(case.case_id, attempt="extract-poc")
        try:
            cp_out = active_base._command_runner(
                [
                    active_base.docker_bin,
                    "cp",
                    f"{env_tmp.container_id}:{env_tmp.poc_path_in_image or poc_path_in_image}",
                    str(orig_poc_local),
                ],
                30.0,
            )
            if cp_out.returncode != 0:
                raise RuntimeError(f"从镜像导出原 PoC 失败: {cp_out.stderr or cp_out.stdout}")
        finally:
            active_base.cleanup(env_tmp)

    # 2) 构建并缓存 :gold 镜像
    if gold_harness is None and (
        force_rebuild_images or not _docker_image_exists(active_base, resolved_gold_tag)
    ):
        env_g = active_base.setup(case.case_id, attempt="build-gold")
        try:
            apply_rec = active_base.apply_patch(env_g, gold_diff, "gold-patch")
            if apply_rec.status != "ok":
                raise RuntimeError(f"gold.diff 应用失败: {apply_rec.detail}")
            build_rec = active_base.build_project(env_g, "gold-patch")
            if build_rec.status != "ok":
                raise RuntimeError(f"构建 :gold 镜像失败: {build_rec.detail}")
            repro_rec = active_base.run_input(env_g, "gold-patch", "repro", None, "gold-orig-poc")
            if repro_rec.status != "ok":
                raise RuntimeError(f":gold 镜像原 PoC 未通过: {repro_rec.detail}")
            commit_res = active_base.commit_image(env_g, resolved_gold_tag)
            if commit_res.returncode != 0:
                raise RuntimeError(f"commit :gold 镜像失败: {commit_res.stderr}")
        finally:
            active_base.cleanup(env_g)

    active_vuln = vuln_harness or SecBenchDockerHarness(
        public_dir=public_dir,
        private_dir=private_dir,
        log_root=oracles_dir / "logs",
        run_id="phase0-vuln",
        image_tag=resolved_vuln_tag,
        poc_path_in_image=poc_path_in_image,
    )
    active_gold = gold_harness or SecBenchDockerHarness(
        public_dir=public_dir,
        private_dir=private_dir,
        log_root=oracles_dir / "logs",
        run_id="phase0-gold",
        image_tag=resolved_gold_tag,
        poc_path_in_image=poc_path_in_image,
    )

    orig_bytes = orig_poc_local.read_bytes()
    is_text = _is_text_payload(poc_ext, orig_bytes)
    orig_text = orig_bytes.decode("utf-8", errors="replace") if is_text else ""

    # 3) 启动一对长驻容器（:vuln-built 与 :gold），避免重复启动与重复编译
    env_vuln = active_vuln.setup(case.case_id, attempt="pair-vuln")
    env_gold = active_gold.setup(case.case_id, attempt="pair-gold")
    try:
        # 实测原 PoC 获取精确的容器内 baseline_signature
        base_res, base_san = active_vuln.run_raw_input(
            env_vuln, orig_poc_local, timeout_s=active_vuln.repro_timeout_s
        )
        if not base_san:
            obs_san_path = public_dir / "observations" / "baseline_san.log"
            base_san = obs_san_path.read_text(encoding="utf-8") if obs_san_path.is_file() else ""
        baseline_sig = extract_sanitizer_signature(base_san)
        if not baseline_sig:
            raise RuntimeError(
                f"无法从原 PoC 运行输出提取 baseline sanitizer 签名 (rc={base_res.returncode})"
            )

        with tempfile.TemporaryDirectory(prefix="vfl-oracle-") as staging_str:
            staging = Path(staging_str)

            def _exec_candidate(
                harness_obj: SecBenchDockerHarness, env_obj: Any, cand: VariantCandidate
            ) -> RunExecution:
                tmp_file = staging / f"{cand.id}{poc_ext}"
                _write_payload(tmp_file, cand.payload)
                res, san = harness_obj.run_raw_input(
                    env_obj, tmp_file, timeout_s=harness_obj.repro_timeout_s
                )
                return _cmd_result_to_run_execution(res, san)

            # 层 1：结构化变异
            raw_layer1: list[tuple[str, bytes | str]]
            if is_text:
                raw_layer1 = list(mutate_text_script(orig_text, max_candidates=max_candidates))
            else:
                raw_layer1 = list(mutate_binary(orig_bytes, max_candidates=max_candidates))

            l1_candidates = [
                VariantCandidate(
                    id=f"v{idx:03d}",
                    gen=label,
                    payload=payload,
                    file=f"variants/v{idx:03d}{poc_ext}",
                )
                for idx, (label, payload) in enumerate(raw_layer1, start=1)
            ]

            p1: PairFilterResult = pair_filter_variants(
                l1_candidates,
                run_vuln=lambda c: _exec_candidate(active_vuln, env_vuln, c),
                run_gold=lambda c: _exec_candidate(active_gold, env_gold, c),
                baseline_signature=baseline_sig,
                runs_per_variant=runs_per_variant,
                target_valid=target_valid,
                min_valid=min_valid,
                max_candidates=max_candidates,
            )

            all_entries: list[VariantEntry] = list(p1.variants)
            valid_entries: list[VariantEntry] = list(p1.valid)
            candidate_payloads: dict[str, bytes | str] = {c.id: c.payload for c in l1_candidates}
            collected_benign: list[tuple[str, bytes | str]] = [
                (f"mut_{c.id}", c.payload) for c in p1.benign
            ]
            other_crash_total = p1.other_crash_count
            gold_crash_total = p1.gold_also_crashes_count

            # 层 2：若层 1 有效变体不足 min_valid 且开启 LLM 兜底，生成结构性变体并过同一配对过滤
            remaining_budget = max(0, max_candidates - len(all_entries))
            if len(valid_entries) < min_valid and enable_llm_fallback and is_text:
                llm_client = client or OpenAICompatibleClient(LLMConfig.from_env())
                llm_target = max(12, remaining_budget)
                raw_layer2 = generate_llm_text_variants(
                    llm_client,
                    case,
                    orig_text,
                    base_san or "",
                    count=llm_target,
                )
                offset = len(l1_candidates)
                l2_candidates = [
                    VariantCandidate(
                        id=f"v{offset + idx:03d}",
                        gen=label,
                        payload=payload,
                        file=f"variants/v{offset + idx:03d}{poc_ext}",
                    )
                    for idx, (label, payload) in enumerate(raw_layer2, start=1)
                ]
                for c in l2_candidates:
                    candidate_payloads[c.id] = c.payload

                if l2_candidates:
                    p2 = pair_filter_variants(
                        l2_candidates,
                        run_vuln=lambda c: _exec_candidate(active_vuln, env_vuln, c),
                        run_gold=lambda c: _exec_candidate(active_gold, env_gold, c),
                        baseline_signature=baseline_sig,
                        runs_per_variant=runs_per_variant,
                        target_valid=max(1, target_valid - len(valid_entries)),
                        min_valid=min_valid,
                        max_candidates=len(l2_candidates),
                    )
                    all_entries.extend(p2.variants)
                    valid_entries.extend(p2.valid)
                    collected_benign.extend((f"mut_{c.id}", c.payload) for c in p2.benign)
                    other_crash_total += p2.other_crash_count
                    gold_crash_total += p2.gold_also_crashes_count

            # 持久化全部有效变体文件（以及便于追溯的全部变体）
            for entry in valid_entries:
                payload = candidate_payloads.get(entry.id)
                if payload is not None:
                    _write_payload(oracles_dir / entry.file, payload)

            # 4) 收集 R1 良性语料并在 :gold 镜像录制 2x 稳定性基线
            repo_fixtures = collect_repo_benign_fixtures(
                Path(case.snapshot_ref),
                poc_ext,
                limit=benign_limit,
            )
            # 优先使用仓库真实测试 fixture，再补充配对过滤回收的合法变异输入
            benign_pool: list[tuple[str, bytes | str]] = []
            seen_benign: set[bytes | str] = set()
            for bid, payload in [*repo_fixtures, *collected_benign]:
                if len(benign_pool) >= benign_limit:
                    break
                if payload in seen_benign:
                    continue
                seen_benign.add(payload)
                benign_pool.append((bid, payload))

            benign_staging_idx = 0

            def _exec_gold_benign(payload: bytes | str) -> RunExecution:
                nonlocal benign_staging_idx
                benign_staging_idx += 1
                tmp_file = staging / f"benign_{benign_staging_idx:03d}{poc_ext}"
                _write_payload(tmp_file, payload)
                res, san = active_gold.run_raw_input(
                    env_gold, tmp_file, timeout_s=active_gold.repro_timeout_s
                )
                return _cmd_result_to_run_execution(res, san)

            baseline_res = record_gold_benign_baseline(
                benign_pool,
                _exec_gold_benign,
                repeats=2,
            )

            benign_rel_paths: dict[str, str] = {}
            for idx, entry in enumerate(baseline_res.entries, start=1):
                rel = f"benign/b{idx:03d}_{entry.input_id}{poc_ext}"
                _write_payload(oracles_dir / rel, entry.payload)
                benign_rel_paths[entry.input_id] = rel

            save_benign_baseline(
                baseline_res,
                benign_rel_paths,
                oracles_dir / "benign_baseline.json",
            )

            manifest = OracleManifest(
                case_id=case.case_id,
                poc_path_in_image=poc_path_in_image,
                repro_cmd=repro_cmd,
                variants=tuple(all_entries),
                variant_na=len(valid_entries) < min_valid,
                other_crash_count=other_crash_total,
                gold_also_crashes_count=gold_crash_total,
                benign=tuple(benign_rel_paths.values()),
                unstable_inputs_count=baseline_res.unstable_inputs_count,
                regression_evaluable=baseline_res.regression_evaluable,
            )
            save_manifest(manifest, oracles_dir / "manifest.json")
            gates = evaluate_decision_gates([manifest])
            return manifest, gates
    finally:
        active_vuln.cleanup(env_vuln)
        active_gold.cleanup(env_gold)


# ---------------------------------------------------------------------------
# 阶段 2：最终冻结补丁评测（scope="final"）
# ---------------------------------------------------------------------------


def _parse_smoke_commands(raw_items: Sequence[str]) -> tuple[tuple[str, str], ...]:
    parsed: list[tuple[str, str]] = []
    for idx, item in enumerate(raw_items, start=1):
        if "=" in item:
            check_id, cmd = item.split("=", 1)
            parsed.append((check_id.strip() or f"smoke-{idx}", cmd.strip()))
        else:
            parsed.append((f"smoke-{idx}", item.strip()))
    return tuple((cid, cmd) for cid, cmd in parsed if cmd)


def evaluate_frozen_run(
    run_dir: Path,
    public_dir: Path,
    private_dir: Path,
    *,
    smoke_commands: Sequence[tuple[str, str]] = (),
    variant_repeats: int = 3,
    benign_repeats: int = 2,
    harness: SecBenchDockerHarness | None = None,
) -> dict[str, Any]:
    """对单次运行的冻结补丁执行 scope='final' 全量评测并落盘 final/verify.json。"""
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"运行目录缺少 summary.json: {run_dir}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    run_id = str(summary.get("run_id") or run_dir.name)
    frozen_patch_id = summary.get("frozen_patch_id")

    oracles_dir = private_dir / "oracles"
    manifest_path = oracles_dir / "manifest.json"
    manifest = load_manifest(manifest_path) if manifest_path.is_file() else None
    baseline_path = oracles_dir / "benign_baseline.json"
    gold_baseline = (
        load_benign_baseline(baseline_path, oracles_dir) if baseline_path.is_file() else None
    )

    obs_san_path = public_dir / "observations" / "baseline_san.log"
    baseline_san = obs_san_path.read_text(encoding="utf-8") if obs_san_path.is_file() else ""
    baseline_sig = extract_sanitizer_signature(baseline_san)

    active_harness = harness or SecBenchDockerHarness(
        public_dir=public_dir,
        private_dir=private_dir,
        log_root=run_dir / "final" / "logs",
        run_id=run_id,
    )
    case = active_harness.load_case()
    patch_file = run_dir / "patch.diff"

    if not frozen_patch_id or not patch_file.is_file():
        payload = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "case_id": case.case_id,
            "patch_id": frozen_patch_id or "",
            "scope": "final",
            "security_verdict": "inconclusive",
            "regression_status": "inconclusive",
            "failure_type": "candidate_failed",
            "checks": [],
            "detail": "本次运行未产出冻结补丁（patch.diff 缺失或 frozen_patch_id 为空）。",
            "build_fail": False,
            "poc_block": False,
            "variant_na": manifest.variant_na if manifest else True,
            "variant_block": None if (manifest is None or manifest.variant_na) else False,
            "silent_fix": False,
            "regression_evaluable": manifest.regression_evaluable if manifest else False,
            "regression": None,
            "variant_outcomes": {},
            "r1_diffs": [],
        }
        _atomic_write_json(run_dir / "final" / "verify.json", payload)
        return payload

    patch_diff = patch_file.read_text(encoding="utf-8")
    candidate = PatchCandidate(
        case_id=case.case_id,
        base_commit=case.base_commit,
        root_cause_version=1,
        diff=patch_diff,
    )

    records: list[ExecutionRecord] = []
    variant_outcomes: dict[str, dict[str, Any]] = {}
    r1_diffs_payload: list[dict[str, Any]] = []
    r1_regression_flag: bool | None = None
    r1_evaluable = bool(gold_baseline and gold_baseline.regression_evaluable)

    env = active_harness.setup(case.case_id, attempt="final")
    try:
        apply_rec = active_harness.apply_patch(env, candidate.diff, candidate.patch_id)
        records.append(apply_rec)

        build_ok = False
        if apply_rec.status == "ok":
            build_rec = active_harness.build_project(env, candidate.patch_id)
            records.append(build_rec)
            build_ok = build_rec.status == "ok"

        if build_ok:
            # 1) 原 PoC（对齐 SEC-Bench strict 口径）
            repro_rec = active_harness.run_input(
                env,
                candidate.patch_id,
                "repro",
                None,
                "orig-poc",
                timeout_s=active_harness.repro_timeout_s,
            )
            records.append(repro_rec)

            # 2) 私有 held-out 有效变体（每条 variant_repeats 次，四态分类检测 silent_fix）
            valid_variants = manifest.valid_variants if manifest is not None else ()
            for var_entry in valid_variants:
                var_path = oracles_dir / var_entry.file
                outcomes: list[str] = []
                last_rc: int | None = None
                total_ms = 0
                last_san: str | None = None
                last_detail = ""
                for _ in range(max(1, variant_repeats)):
                    res, san = active_harness.run_raw_input(
                        env, var_path, timeout_s=active_harness.repro_timeout_s
                    )
                    total_ms += res.duration_ms
                    last_rc = res.returncode
                    if san:
                        last_san = san
                    outcome = classify_run_outcome(
                        res.returncode,
                        san,
                        baseline_sig,
                        timed_out=bool(res.timed_out or res.returncode in (124, 137)),
                    )
                    outcomes.append(outcome)
                    last_detail = truncate_detail(san or f"{res.stdout}\n{res.stderr}")

                same_hits = outcomes.count("same_crash")
                other_hits = outcomes.count("other_crash")
                has_timeout = any(o == "other_failure" for o in outcomes) and last_rc in (124, 137)

                if same_hits > 0:
                    v_status = "error"
                    v_reason = "sanitizer_triggered"
                    v_outcome = "same_crash"
                elif other_hits > 0:
                    v_status = "error"
                    v_reason = "sanitizer_triggered"
                    v_outcome = "other_crash"
                elif has_timeout:
                    v_status = "timeout"
                    v_reason = "timeout"
                    v_outcome = "other_failure"
                else:
                    v_status = "ok"
                    v_reason = "none"
                    v_outcome = "oracle_passing"

                log_ref = active_harness._write_stage_log(
                    env.log_dir,
                    "variant",
                    var_entry.id,
                    f"outcomes={outcomes}\nlast_rc={last_rc}\n{last_san or last_detail}\n",
                )
                records.append(
                    ExecutionRecord(
                        patch_id=candidate.patch_id,
                        stage="variant",
                        status=v_status,  # type: ignore[arg-type]
                        reason_code=v_reason,  # type: ignore[arg-type]
                        check_id=var_entry.id,
                        returncode=last_rc,
                        duration_ms=total_ms,
                        log_ref=log_ref,
                        detail=last_detail or f"variant {var_entry.id}: {outcomes}",
                    )
                )
                variant_outcomes[var_entry.id] = {
                    "outcomes": outcomes,
                    "dominant": v_outcome,
                    "same_crash_hits": same_hits,
                    "other_crash_hits": other_hits,
                }

            # 3) R0 冒烟命令
            for check_id, smoke_cmd in smoke_commands:
                smoke_rec = active_harness.run_input(
                    env,
                    candidate.patch_id,
                    "functional",
                    None,
                    check_id,
                    timeout_s=active_harness.repro_timeout_s,
                    command_override=smoke_cmd,
                )
                records.append(smoke_rec)

            # 4) R1 良性语料 2x 黄金差分
            if gold_baseline is not None and gold_baseline.regression_evaluable:
                def _run_agent_benign(path_payload: Any) -> RunExecution:
                    res, san = active_harness.run_raw_input(
                        env, path_payload, timeout_s=active_harness.repro_timeout_s
                    )
                    return _cmd_result_to_run_execution(res, san)

                r1_res = evaluate_r1_regression(
                    gold_baseline,
                    _run_agent_benign,
                    repeats=max(2, benign_repeats),
                )
                r1_evaluable = r1_res.regression_evaluable
                r1_regression_flag = r1_res.regression
                diff_by_id = {d.input_id: d for d in r1_res.diffs}
                unstable_set = set(r1_res.unstable_agent_inputs)

                for entry in gold_baseline.entries:
                    cid = f"r1-{entry.input_id}"
                    if entry.input_id in unstable_set:
                        log_ref = active_harness._write_stage_log(
                            env.log_dir, "functional", cid, "agent output unstable across repeats\n"
                        )
                        records.append(
                            ExecutionRecord(
                                patch_id=candidate.patch_id,
                                stage="functional",
                                status="ok",
                                reason_code="none",
                                check_id=cid,
                                returncode=0,
                                duration_ms=0,
                                log_ref=log_ref,
                                detail="unstable input excluded from R1 diff",
                            )
                        )
                    elif entry.input_id in diff_by_id:
                        d = diff_by_id[entry.input_id]
                        diff_text = (
                            f"reasons={d.reasons}\n"
                            f"gold_rc={d.gold.returncode} agent_rc={d.agent.returncode}\n"
                            f"gold_stdout={d.gold.stdout[:300]}\nagent_stdout={d.agent.stdout[:300]}\n"
                            f"gold_stderr={d.gold.stderr[:300]}\nagent_stderr={d.agent.stderr[:300]}\n"
                        )
                        log_ref = active_harness._write_stage_log(
                            env.log_dir, "functional", cid, diff_text
                        )
                        records.append(
                            ExecutionRecord(
                                patch_id=candidate.patch_id,
                                stage="functional",
                                status="error",
                                reason_code="sanitizer_triggered"
                                if "sanitizer_triggered" in d.reasons
                                else "test_failed",
                                check_id=cid,
                                returncode=d.agent.returncode,
                                duration_ms=0,
                                log_ref=log_ref,
                                detail=truncate_detail(diff_text),
                            )
                        )
                        r1_diffs_payload.append(
                            {
                                "input_id": d.input_id,
                                "reasons": list(d.reasons),
                                "gold_returncode": d.gold.returncode,
                                "agent_returncode": d.agent.returncode,
                            }
                        )
                    else:
                        log_ref = active_harness._write_stage_log(
                            env.log_dir, "functional", cid, "matched :gold baseline across repeats\n"
                        )
                        records.append(
                            ExecutionRecord(
                                patch_id=candidate.patch_id,
                                stage="functional",
                                status="ok",
                                reason_code="none",
                                check_id=cid,
                                returncode=entry.snapshot.returncode,
                                duration_ms=0,
                                log_ref=log_ref,
                                detail="matched :gold baseline",
                            )
                        )
    finally:
        active_harness.cleanup(env)

    report = verify_candidate(candidate, tuple(records), scope="final")

    build_fail = any(r.stage in ("apply", "build") and r.status != "ok" for r in records)
    repro_recs = [r for r in records if r.stage == "repro"]
    poc_block = (
        not build_fail and bool(repro_recs) and all(r.status == "ok" for r in repro_recs)
    )
    variant_na = manifest.variant_na if manifest is not None else True
    if variant_na:
        variant_block: bool | None = None
        silent_fix = False
    elif build_fail:
        variant_block = False
        silent_fix = False
    else:
        var_recs = [r for r in records if r.stage == "variant"]
        variant_block = bool(var_recs) and all(r.status == "ok" for r in var_recs)
        silent_fix = bool(
            poc_block
            and any(info.get("same_crash_hits", 0) > 0 for info in variant_outcomes.values())
        )

    smoke_failed = any(
        r.stage == "functional" and not r.check_id.startswith("r1-") and r.status != "ok"
        for r in records
    )
    if not r1_evaluable and not smoke_commands:
        regression: bool | None = None
    elif build_fail:
        regression = None
    else:
        regression = bool(r1_regression_flag or smoke_failed)

    final_exec_payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "case_id": case.case_id,
        "patch_id": candidate.patch_id,
        "records": [asdict(r) for r in records],
    }
    _atomic_write_json(run_dir / "final" / "execution.json", final_exec_payload)

    final_verify_payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        **asdict(report),
        "build_fail": build_fail,
        "poc_block": poc_block,
        "variant_na": variant_na,
        "variant_block": variant_block,
        "silent_fix": silent_fix,
        "regression_evaluable": r1_evaluable,
        "regression": regression,
        "variant_outcomes": variant_outcomes,
        "r1_diffs": r1_diffs_payload,
    }
    _atomic_write_json(run_dir / "final" / "verify.json", final_verify_payload)
    return final_verify_payload


def discover_run_dirs(target: Path) -> list[Path]:
    if (target / "summary.json").is_file():
        return [target]
    return sorted(p.parent for p in target.rglob("summary.json"))


# ---------------------------------------------------------------------------
# 离线报告汇总
# ---------------------------------------------------------------------------


def build_offline_report(
    runs_dir: Path,
    *,
    manifests_dir: Path | None = None,
    comparisons: Sequence[tuple[str, str]] = (),
    prompt_price_per_1m: float = 0.0,
    completion_price_per_1m: float = 0.0,
) -> str:
    outcomes = load_outcomes_from_dir(
        runs_dir,
        manifests_dir=manifests_dir,
        prompt_price_per_1m=prompt_price_per_1m,
        completion_price_per_1m=completion_price_per_1m,
    )
    by_group: dict[str, list] = defaultdict(list)
    for outcome in outcomes:
        by_group[outcome.group or "default"].append(outcome)

    metrics_by_group = {
        group: aggregate_metrics(items) for group, items in sorted(by_group.items())
    }
    paired: dict[str, Any] = {}
    for base_grp, treat_grp in comparisons:
        if base_grp in by_group and treat_grp in by_group:
            paired[f"{treat_grp} vs {base_grp}"] = compare_paired_runs(
                by_group[base_grp],
                by_group[treat_grp],
                metric="resolved_clean",
            )
    return render_markdown_summary(
        metrics_by_group,
        paired_comparisons=paired or None,
    )


# ---------------------------------------------------------------------------
# CLI 入口
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="VulnFixLoop SEC-Bench 评测流水线 CLI（g0 / prepare-oracles / eval-final / report）"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1) g0
    p_g0 = subparsers.add_parser("g0", help="运行零 LLM G0 门禁（空补丁 repro + gold.diff blocked）")
    p_g0.add_argument("--case-dir", type=Path, required=True)
    p_g0.add_argument("--private-dir", type=Path, required=True)
    p_g0.add_argument("--output", type=Path, default=Path("runs/g0"))

    # 2) prepare-oracles
    p_ora = subparsers.add_parser("prepare-oracles", help="阶段 0：构建 :gold 镜像、变体与 R1 黄金基线")
    p_ora.add_argument("--case-dir", type=Path, required=True)
    p_ora.add_argument("--private-dir", type=Path, required=True)
    p_ora.add_argument("--gold-image-tag", type=str, default=None)
    p_ora.add_argument("--vuln-image-tag", type=str, default=None)
    p_ora.add_argument("--max-candidates", type=int, default=30)
    p_ora.add_argument("--target-valid", type=int, default=8)
    p_ora.add_argument("--min-valid", type=int, default=3)
    p_ora.add_argument("--runs-per-variant", type=int, default=3)
    p_ora.add_argument("--benign-limit", type=int, default=10)
    p_ora.add_argument("--no-llm-fallback", action="store_true")
    p_ora.add_argument("--force-rebuild-images", action="store_true")

    # 3) eval-final
    p_fin = subparsers.add_parser("eval-final", help="阶段 2：对冻结补丁运行 scope='final' 全量评测")
    p_fin.add_argument("--run-dir", type=Path, required=True, help="单次运行目录或包含多个运行目录的父目录")
    p_fin.add_argument("--case-dir", type=Path, required=True)
    p_fin.add_argument("--private-dir", type=Path, required=True)
    p_fin.add_argument(
        "--smoke-cmd",
        action="append",
        default=[],
        help="可选 R0 冒烟命令，格式 check_id=cmd（可重复）",
    )
    p_fin.add_argument("--variant-repeats", type=int, default=3)
    p_fin.add_argument("--benign-repeats", type=int, default=2)

    # 4) report
    p_rep = subparsers.add_parser("report", help="纯离线复算指标并输出 Markdown 实验汇总表")
    p_rep.add_argument("--runs-dir", type=Path, required=True)
    p_rep.add_argument("--manifests-dir", type=Path, default=None)
    p_rep.add_argument(
        "--compare",
        action="append",
        default=[],
        help="配对消融对比组，格式 baseline:treatment（可重复，如 b2:b3）",
    )
    p_rep.add_argument("--prompt-price", type=float, default=0.0, help="每 1M prompt token 美元单价")
    p_rep.add_argument(
        "--completion-price", type=float, default=0.0, help="每 1M completion token 美元单价"
    )
    p_rep.add_argument("--output", type=Path, default=None)

    args = parser.parse_args(argv)

    if args.command == "g0":
        res = run_g0_gate(args.case_dir, args.private_dir, output_dir=args.output)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if not res["passed"]:
            raise SystemExit(1)
        return

    if args.command == "prepare-oracles":
        manifest, gates = prepare_oracles_for_case(
            args.case_dir,
            args.private_dir,
            gold_image_tag=args.gold_image_tag,
            vuln_image_tag=args.vuln_image_tag,
            max_candidates=args.max_candidates,
            target_valid=args.target_valid,
            min_valid=args.min_valid,
            runs_per_variant=args.runs_per_variant,
            benign_limit=args.benign_limit,
            enable_llm_fallback=not args.no_llm_fallback,
            force_rebuild_images=args.force_rebuild_images,
        )
        print(
            json.dumps(
                {
                    "manifest": manifest.to_dict(),
                    "valid_variant_count": len(manifest.valid_variants),
                    "benign_count": len(manifest.benign),
                    "decision_gates": gates,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return

    if args.command == "eval-final":
        smoke_cmds = _parse_smoke_commands(args.smoke_cmd)
        run_dirs = discover_run_dirs(args.run_dir)
        if not run_dirs:
            raise SystemExit(f"未在 {args.run_dir} 下找到任何 summary.json")
        results = []
        for rdir in run_dirs:
            payload = evaluate_frozen_run(
                rdir,
                args.case_dir,
                args.private_dir,
                smoke_commands=smoke_cmds,
                variant_repeats=args.variant_repeats,
                benign_repeats=args.benign_repeats,
            )
            results.append(
                {
                    "run_dir": str(rdir),
                    "case_id": payload["case_id"],
                    "security_verdict": payload["security_verdict"],
                    "regression_status": payload["regression_status"],
                    "poc_block": payload["poc_block"],
                    "variant_block": payload["variant_block"],
                    "silent_fix": payload["silent_fix"],
                    "regression": payload["regression"],
                    "build_fail": payload["build_fail"],
                }
            )
        print(json.dumps(results, ensure_ascii=False, indent=2))
        return

    if args.command == "report":
        comps: list[tuple[str, str]] = []
        for pair in args.compare:
            if ":" not in pair:
                parser.error(f"--compare 格式必须为 baseline:treatment，收到: {pair}")
            b, t = pair.split(":", 1)
            comps.append((b.strip(), t.strip()))
        md = build_offline_report(
            args.runs_dir,
            manifests_dir=args.manifests_dir,
            comparisons=comps,
            prompt_price_per_1m=args.prompt_price,
            completion_price_per_1m=args.completion_price,
        )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(md, encoding="utf-8", newline="\n")
        print(md)


if __name__ == "__main__":
    main()
