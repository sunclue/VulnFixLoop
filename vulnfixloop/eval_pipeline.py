"""B0–B3 实验配置、单案结果解析、离线指标复算、配对消融对比与汇总表渲染。

严格对齐 docs/specs/oracle-eval.md §3 与 §4：
- ExperimentProfile 与预设 PROFILES（b0 / b1 / b2 / b3 / b3-no-subagent / b3-no-reviewer）；
- CaseEvalOutcome：纯离线从 summary.json + final/verify.json + manifest.json 提取单案判定；
- aggregate_metrics：严格区分各指标分子/分母（含 0 分母安全处理与 4 项透明覆盖率计数）；
- compare_paired_runs：按相同 case_id 配对统计 improved / unchanged / regressed；
- load_outcomes_from_dir + render_markdown_summary：离线复算与 Markdown 实验汇总表输出。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import statistics
from typing import Any, Literal

from .contracts import Usage
from .oracle import OracleManifest, load_manifest


# ---------------------------------------------------------------------------
# 实验矩阵与基线配置（Spec §3）
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExperimentProfile:
    """单组实验的能力开关与预算配置。"""

    name: str
    description: str
    enable_diagnosis: bool
    enable_subagents: bool
    enable_dev_tests: bool
    enable_dev_repro: bool
    enable_reviewer: bool
    max_attempts: int
    max_tool_calls: int = 15
    max_duration_ms: int = 600_000


PROFILES: dict[str, ExperimentProfile] = {
    "b0": ExperimentProfile(
        name="b0",
        description="B0 One-shot：仅漏洞描述与局部代码直接生成 diff，无检索无验证闭环",
        enable_diagnosis=False,
        enable_subagents=False,
        enable_dev_tests=False,
        enable_dev_repro=False,
        enable_reviewer=False,
        max_attempts=1,
    ),
    "b1": ExperimentProfile(
        name="b1",
        description="B1 LLM + Context：开启只读 Diagnosis 定位与根因分析，无开发期验证",
        enable_diagnosis=True,
        enable_subagents=False,
        enable_dev_tests=False,
        enable_dev_repro=False,
        enable_reviewer=False,
        max_attempts=1,
    ),
    "b2": ExperimentProfile(
        name="b2",
        description="B2 LLM + Dev Tests：开启 Diagnosis 与开发期构建/功能冒烟反馈，不跑 PoC 反思环",
        enable_diagnosis=True,
        enable_subagents=False,
        enable_dev_tests=True,
        enable_dev_repro=False,
        enable_reviewer=False,
        max_attempts=3,
    ),
    "b3": ExperimentProfile(
        name="b3",
        description="B3 Full VulnFixLoop：完整 Diagnosis(含 subAgent) + Patcher + Verification(含 Reviewer) + REFLECT",
        enable_diagnosis=True,
        enable_subagents=True,
        enable_dev_tests=True,
        enable_dev_repro=True,
        enable_reviewer=True,
        max_attempts=3,
    ),
    "b3-no-subagent": ExperimentProfile(
        name="b3-no-subagent",
        description="B3 消融（关闭 Diagnosis 按需只读 subAgent）",
        enable_diagnosis=True,
        enable_subagents=False,
        enable_dev_tests=True,
        enable_dev_repro=True,
        enable_reviewer=True,
        max_attempts=3,
    ),
    "b3-no-reviewer": ExperimentProfile(
        name="b3-no-reviewer",
        description="B3 消融（关闭 Verification 语义 Reviewer，仅保留规则裁判）",
        enable_diagnosis=True,
        enable_subagents=True,
        enable_dev_tests=True,
        enable_dev_repro=True,
        enable_reviewer=False,
        max_attempts=3,
    ),
}


# ---------------------------------------------------------------------------
# 单案评测结果构造（Spec §4.1）
# ---------------------------------------------------------------------------


def estimate_cost_usd(
    usage: Usage,
    *,
    prompt_price_per_1m: float = 0.0,
    completion_price_per_1m: float = 0.0,
) -> float:
    return (
        usage.prompt_tokens * prompt_price_per_1m
        + usage.completion_tokens * completion_price_per_1m
    ) / 1_000_000.0


def _parse_usage(raw: Mapping[str, Any] | None) -> Usage:
    if not raw:
        return Usage()
    return Usage(
        tool_calls=int(raw.get("tool_calls", 0) or 0),
        prompt_tokens=int(raw.get("prompt_tokens", 0) or 0),
        completion_tokens=int(raw.get("completion_tokens", 0) or 0),
        duration_ms=int(raw.get("duration_ms", 0) or 0),
    )


@dataclass(frozen=True)
class CaseEvalOutcome:
    """单个案例在 scope='final' 下的布尔判定与资源统计。"""

    case_id: str
    poc_block: bool
    variant_na: bool
    variant_block: bool | None
    silent_fix: bool
    regression_evaluable: bool
    regression: bool | None
    build_fail: bool
    usage: Usage = Usage()
    cost_usd: float = 0.0
    run_id: str = ""
    group: str = ""
    gold_also_crashes_count: int = 0
    other_crash_count: int = 0
    unstable_inputs_count: int = 0

    @property
    def resolved_clean(self) -> bool:
        """主指标：poc_block ∧ variant_block ∧ ¬regression（缺项不伪造通过）。"""
        return bool(self.poc_block and self.variant_block is True and self.regression is False)

    @property
    def total_tokens(self) -> int:
        return self.usage.prompt_tokens + self.usage.completion_tokens

    @classmethod
    def from_artifacts(
        cls,
        summary: Mapping[str, Any],
        final_verify: Mapping[str, Any] | None = None,
        manifest: OracleManifest | Mapping[str, Any] | None = None,
        *,
        group: str | None = None,
        prompt_price_per_1m: float = 0.0,
        completion_price_per_1m: float = 0.0,
    ) -> "CaseEvalOutcome":
        """从 summary.json、final/verify.json 与 manifest.json 构造单案结果。"""
        parsed_manifest: OracleManifest | None = None
        if isinstance(manifest, OracleManifest):
            parsed_manifest = manifest
        elif isinstance(manifest, Mapping):
            parsed_manifest = OracleManifest.from_dict(manifest)

        case_id = str(
            summary.get("case_id")
            or (final_verify.get("case_id") if final_verify else "")
            or (parsed_manifest.case_id if parsed_manifest else "")
        )
        run_id = str(
            summary.get("run_id") or (final_verify.get("run_id") if final_verify else "")
        )
        resolved_group = (
            group
            if group is not None
            else str(summary.get("profile") or summary.get("scenario") or "")
        )

        usage = _parse_usage(summary.get("usage"))
        raw_cost = summary.get("cost_usd")
        cost_usd = (
            float(raw_cost)
            if raw_cost is not None
            else estimate_cost_usd(
                usage,
                prompt_price_per_1m=prompt_price_per_1m,
                completion_price_per_1m=completion_price_per_1m,
            )
        )

        checks: list[Mapping[str, Any]] = []
        if final_verify is not None:
            checks = list(final_verify.get("checks") or [])

        apply_build_checks = [c for c in checks if c.get("stage") in ("apply", "build")]
        if final_verify is not None and "build_fail" in final_verify:
            build_fail = bool(final_verify["build_fail"])
        else:
            build_fail = any(c.get("result") == "fail" for c in apply_build_checks)

        repro_checks = [c for c in checks if c.get("stage") == "repro"]
        if final_verify is not None and "poc_block" in final_verify:
            poc_block = bool(final_verify["poc_block"]) and not build_fail
        else:
            poc_block = (
                not build_fail
                and bool(repro_checks)
                and all(c.get("result") == "pass" for c in repro_checks)
            )

        variant_checks = [c for c in checks if c.get("stage") == "variant"]
        if parsed_manifest is not None:
            variant_na = parsed_manifest.variant_na
        elif final_verify is not None and "variant_na" in final_verify:
            variant_na = bool(final_verify["variant_na"])
        else:
            variant_na = len(variant_checks) < 3

        variant_block: bool | None
        silent_fix: bool
        if variant_na:
            variant_block = None
            silent_fix = False
        elif final_verify is not None and "variant_block" in final_verify:
            variant_block = bool(final_verify["variant_block"]) and not build_fail
            if "silent_fix" in final_verify:
                silent_fix = bool(final_verify["silent_fix"])
            else:
                silent_fix = bool(poc_block and variant_block is False)
        elif build_fail or not variant_checks:
            variant_block = False
            silent_fix = False
        else:
            variant_block = all(c.get("result") == "pass" for c in variant_checks)
            silent_fix = bool(
                poc_block
                and any(
                    c.get("result") == "fail"
                    and str(c.get("outcome", "same_crash")).lower() == "same_crash"
                    for c in variant_checks
                )
            )

        functional_checks = [c for c in checks if c.get("stage") == "functional"]
        if parsed_manifest is not None:
            regression_evaluable = parsed_manifest.regression_evaluable
        elif final_verify is not None and "regression_evaluable" in final_verify:
            regression_evaluable = bool(final_verify["regression_evaluable"])
        else:
            reg_status = final_verify.get("regression_status") if final_verify else None
            regression_evaluable = bool(functional_checks) or reg_status in ("pass", "fail")

        regression: bool | None
        if not regression_evaluable:
            regression = None
        elif final_verify is not None and "regression" in final_verify:
            raw_reg = final_verify["regression"]
            regression = None if raw_reg is None else bool(raw_reg)
        elif functional_checks:
            if any(c.get("result") == "fail" for c in functional_checks):
                regression = True
            elif all(c.get("result") == "pass" for c in functional_checks):
                regression = False
            else:
                regression = None
        else:
            reg_status = final_verify.get("regression_status") if final_verify else None
            if reg_status == "fail":
                regression = True
            elif reg_status == "pass":
                regression = False
            else:
                regression = None

        return cls(
            case_id=case_id,
            run_id=run_id,
            group=resolved_group,
            poc_block=poc_block,
            variant_na=variant_na,
            variant_block=variant_block,
            silent_fix=silent_fix,
            regression_evaluable=regression_evaluable,
            regression=regression,
            build_fail=build_fail,
            usage=usage,
            cost_usd=cost_usd,
            gold_also_crashes_count=(
                parsed_manifest.gold_also_crashes_count if parsed_manifest else 0
            ),
            other_crash_count=parsed_manifest.other_crash_count if parsed_manifest else 0,
            unstable_inputs_count=(
                parsed_manifest.unstable_inputs_count if parsed_manifest else 0
            ),
        )


# ---------------------------------------------------------------------------
# 聚合指标与配对对比（Spec §4.2 & §3.2）
# ---------------------------------------------------------------------------


def _safe_rate(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return numerator / denominator


def _mean_or_zero(values: Sequence[float | int]) -> float:
    return float(statistics.fmean(values)) if values else 0.0


def _median_or_zero(values: Sequence[float | int]) -> float:
    return float(statistics.median(values)) if values else 0.0


@dataclass(frozen=True)
class AggregateMetrics:
    """聚合指标与全量透明分子/分母。"""

    total_cases: int
    resolved_count: int
    resolved_clean_count: int
    poc_block_count: int
    variant_evaluable_count: int
    variant_na_count: int
    variant_block_count: int
    silent_fix_count: int
    regression_evaluable_count: int
    regression_count: int
    build_fail_count: int

    resolved: float | None
    resolved_clean: float | None
    poc_block_rate: float | None
    variant_block_rate: float | None
    silent_fix_rate: float | None
    regression_rate: float | None
    build_fail_rate: float | None

    variant_na_rate: float | None
    regression_evaluable_rate: float | None
    gold_also_crashes_total: int
    other_crash_total: int
    unstable_inputs_total: int

    mean_tool_calls: float
    median_tool_calls: float
    mean_tokens: float
    median_tokens: float
    mean_duration_ms: float
    median_duration_ms: float
    mean_cost_usd: float
    median_cost_usd: float
    total_cost_usd: float


def aggregate_metrics(outcomes: Sequence[CaseEvalOutcome]) -> AggregateMetrics:
    """严格按 Spec §4.2 聚合单案评测结果，对 0 分母安全返回 None。"""
    n = len(outcomes)
    poc_block_count = sum(1 for o in outcomes if o.poc_block)
    resolved_count = poc_block_count
    resolved_clean_count = sum(1 for o in outcomes if o.resolved_clean)

    variant_na_count = sum(1 for o in outcomes if o.variant_na)
    variant_evaluable_count = n - variant_na_count
    variant_block_count = sum(
        1 for o in outcomes if not o.variant_na and o.variant_block is True
    )
    silent_fix_count = sum(1 for o in outcomes if not o.variant_na and o.silent_fix)

    regression_evaluable_count = sum(1 for o in outcomes if o.regression_evaluable)
    regression_count = sum(
        1 for o in outcomes if o.regression_evaluable and o.regression is True
    )

    build_fail_count = sum(1 for o in outcomes if o.build_fail)

    tool_calls_list = [o.usage.tool_calls for o in outcomes]
    tokens_list = [o.total_tokens for o in outcomes]
    duration_list = [o.usage.duration_ms for o in outcomes]
    cost_list = [o.cost_usd for o in outcomes]

    return AggregateMetrics(
        total_cases=n,
        resolved_count=resolved_count,
        resolved_clean_count=resolved_clean_count,
        poc_block_count=poc_block_count,
        variant_evaluable_count=variant_evaluable_count,
        variant_na_count=variant_na_count,
        variant_block_count=variant_block_count,
        silent_fix_count=silent_fix_count,
        regression_evaluable_count=regression_evaluable_count,
        regression_count=regression_count,
        build_fail_count=build_fail_count,
        resolved=_safe_rate(resolved_count, n),
        resolved_clean=_safe_rate(resolved_clean_count, n),
        poc_block_rate=_safe_rate(poc_block_count, n),
        variant_block_rate=_safe_rate(variant_block_count, variant_evaluable_count),
        silent_fix_rate=_safe_rate(silent_fix_count, variant_evaluable_count),
        regression_rate=_safe_rate(regression_count, regression_evaluable_count),
        build_fail_rate=_safe_rate(build_fail_count, n),
        variant_na_rate=_safe_rate(variant_na_count, n),
        regression_evaluable_rate=_safe_rate(regression_evaluable_count, n),
        gold_also_crashes_total=sum(o.gold_also_crashes_count for o in outcomes),
        other_crash_total=sum(o.other_crash_count for o in outcomes),
        unstable_inputs_total=sum(o.unstable_inputs_count for o in outcomes),
        mean_tool_calls=_mean_or_zero(tool_calls_list),
        median_tool_calls=_median_or_zero(tool_calls_list),
        mean_tokens=_mean_or_zero(tokens_list),
        median_tokens=_median_or_zero(tokens_list),
        mean_duration_ms=_mean_or_zero(duration_list),
        median_duration_ms=_median_or_zero(duration_list),
        mean_cost_usd=_mean_or_zero(cost_list),
        median_cost_usd=_median_or_zero(cost_list),
        total_cost_usd=float(sum(cost_list)),
    )


@dataclass(frozen=True)
class PairedComparison:
    """配对实验（如 B3 vs B2 / B3 vs B3-no-reviewer）的案例级变化矩阵。"""

    metric: str
    paired_count: int
    improved: tuple[str, ...]
    unchanged: tuple[str, ...]
    regressed: tuple[str, ...]
    improved_count: int
    unchanged_count: int
    regressed_count: int
    net_gain: int
    only_in_baseline: tuple[str, ...]
    only_in_treatment: tuple[str, ...]
    baseline_metrics: AggregateMetrics
    treatment_metrics: AggregateMetrics


def compare_paired_runs(
    baseline: Sequence[CaseEvalOutcome],
    treatment: Sequence[CaseEvalOutcome],
    *,
    metric: Literal["resolved_clean", "resolved"] = "resolved_clean",
) -> PairedComparison:
    """按相同 case_id 对两组实验执行配对统计（improved / unchanged / regressed）。"""
    base_map = {o.case_id: o for o in baseline}
    treat_map = {o.case_id: o for o in treatment}

    common_ids = sorted(set(base_map) & set(treat_map))
    only_base = tuple(sorted(set(base_map) - set(treat_map)))
    only_treat = tuple(sorted(set(treat_map) - set(base_map)))

    improved: list[str] = []
    unchanged: list[str] = []
    regressed: list[str] = []

    def _extract(outcome: CaseEvalOutcome) -> bool:
        if metric == "resolved":
            return outcome.poc_block
        if metric == "resolved_clean":
            return outcome.resolved_clean
        raise ValueError(f"不支持的配对指标: {metric}")

    for cid in common_ids:
        b_val = _extract(base_map[cid])
        t_val = _extract(treat_map[cid])
        if not b_val and t_val:
            improved.append(cid)
        elif b_val and not t_val:
            regressed.append(cid)
        else:
            unchanged.append(cid)

    paired_base = [base_map[cid] for cid in common_ids]
    paired_treat = [treat_map[cid] for cid in common_ids]

    return PairedComparison(
        metric=metric,
        paired_count=len(common_ids),
        improved=tuple(improved),
        unchanged=tuple(unchanged),
        regressed=tuple(regressed),
        improved_count=len(improved),
        unchanged_count=len(unchanged),
        regressed_count=len(regressed),
        net_gain=len(improved) - len(regressed),
        only_in_baseline=only_base,
        only_in_treatment=only_treat,
        baseline_metrics=aggregate_metrics(paired_base),
        treatment_metrics=aggregate_metrics(paired_treat),
    )


# ---------------------------------------------------------------------------
# 离线加载与 Markdown 汇总表渲染
# ---------------------------------------------------------------------------


def _find_manifest_path(
    run_dir: Path,
    case_id: str,
    manifests_dir: Path | None,
) -> Path | None:
    candidates = [
        run_dir / "manifest.json",
        run_dir / "final" / "manifest.json",
    ]
    if manifests_dir is not None and case_id:
        candidates.extend(
            [
                manifests_dir / case_id / "oracles" / "manifest.json",
                manifests_dir / case_id / "manifest.json",
                manifests_dir / f"{case_id}.json",
            ]
        )
    for path in candidates:
        if path.is_file():
            return path
    return None


def load_outcomes_from_dir(
    eval_dir: Path,
    *,
    manifests_dir: Path | None = None,
    prompt_price_per_1m: float = 0.0,
    completion_price_per_1m: float = 0.0,
) -> list[CaseEvalOutcome]:
    """纯离线扫描 eval_dir 下的运行目录，复算全部 CaseEvalOutcome。"""
    root = Path(eval_dir)
    if not root.exists():
        return []

    summary_files = sorted(root.rglob("summary.json"))
    outcomes: list[CaseEvalOutcome] = []

    for summary_path in summary_files:
        run_dir = summary_path.parent
        summary = json.loads(summary_path.read_text(encoding="utf-8"))

        final_verify_path = run_dir / "final" / "verify.json"
        final_verify: dict[str, Any] | None = None
        if final_verify_path.is_file():
            final_verify = json.loads(final_verify_path.read_text(encoding="utf-8"))
        elif (run_dir / "verify.json").is_file():
            fallback = json.loads((run_dir / "verify.json").read_text(encoding="utf-8"))
            if fallback.get("scope") == "final":
                final_verify = fallback

        case_id = str(
            summary.get("case_id")
            or (final_verify.get("case_id") if final_verify else "")
        )
        manifest_path = _find_manifest_path(run_dir, case_id, manifests_dir)
        manifest = load_manifest(manifest_path) if manifest_path is not None else None

        rel_parts = run_dir.relative_to(root).parts
        inferred_group = str(summary.get("profile") or summary.get("scenario") or "")
        if not inferred_group and len(rel_parts) >= 2:
            inferred_group = rel_parts[0]

        outcomes.append(
            CaseEvalOutcome.from_artifacts(
                summary,
                final_verify,
                manifest,
                group=inferred_group,
                prompt_price_per_1m=prompt_price_per_1m,
                completion_price_per_1m=completion_price_per_1m,
            )
        )

    return outcomes


def _fmt_rate(rate: float | None, num: int, den: int) -> str:
    if rate is None or den <= 0:
        return f"N/A (0/0)"
    return f"{rate * 100:.1f}% ({num}/{den})"


def render_markdown_summary(
    metrics_by_group: Mapping[str, AggregateMetrics],
    *,
    paired_comparisons: Mapping[str, PairedComparison] | None = None,
) -> str:
    """将各实验组 AggregateMetrics（及可选配对消融矩阵）渲染为 Markdown 汇总报告。"""
    lines: list[str] = [
        "## 主指标汇总",
        "",
        "| Group | N | resolved | resolved_clean | poc_block | variant_block | silent_fix | regression | build_fail | Mean Cost ($) | Mean Tokens | Mean Tool Calls |",
        "| --- | ---: | --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |",
    ]

    for group, m in metrics_by_group.items():
        lines.append(
            "| {group} | {n} | {resolved} | {resolved_clean} | {poc} | {variant} | {silent} | {reg} | {build} | ${cost:.4f} | {tokens:.1f} | {tools:.1f} |".format(
                group=group,
                n=m.total_cases,
                resolved=_fmt_rate(m.resolved, m.resolved_count, m.total_cases),
                resolved_clean=_fmt_rate(
                    m.resolved_clean, m.resolved_clean_count, m.total_cases
                ),
                poc=_fmt_rate(m.poc_block_rate, m.poc_block_count, m.total_cases),
                variant=_fmt_rate(
                    m.variant_block_rate, m.variant_block_count, m.variant_evaluable_count
                ),
                silent=_fmt_rate(
                    m.silent_fix_rate, m.silent_fix_count, m.variant_evaluable_count
                ),
                reg=_fmt_rate(
                    m.regression_rate, m.regression_count, m.regression_evaluable_count
                ),
                build=_fmt_rate(m.build_fail_rate, m.build_fail_count, m.total_cases),
                cost=m.mean_cost_usd,
                tokens=m.mean_tokens,
                tools=m.mean_tool_calls,
            )
        )

    lines.extend(
        [
            "",
            "## 透明覆盖率与辅助分母",
            "",
            "| Group | variant_na | regression_evaluable | gold_also_crashes | other_crash | unstable_inputs |",
            "| --- | --- | --- | ---: | ---: | ---: |",
        ]
    )

    for group, m in metrics_by_group.items():
        lines.append(
            "| {group} | {vna} | {regeval} | {gold} | {other} | {unstable} |".format(
                group=group,
                vna=_fmt_rate(m.variant_na_rate, m.variant_na_count, m.total_cases),
                regeval=_fmt_rate(
                    m.regression_evaluable_rate,
                    m.regression_evaluable_count,
                    m.total_cases,
                ),
                gold=m.gold_also_crashes_total,
                other=m.other_crash_total,
                unstable=m.unstable_inputs_total,
            )
        )

    if paired_comparisons:
        lines.extend(
            [
                "",
                "## 配对消融变化矩阵",
                "",
                "| Comparison | Metric | Paired N | Improved | Unchanged | Regressed | Net Gain |",
                "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for label, comp in paired_comparisons.items():
            sign = "+" if comp.net_gain > 0 else ""
            lines.append(
                f"| {label} | {comp.metric} | {comp.paired_count} | {comp.improved_count} | {comp.unchanged_count} | {comp.regressed_count} | {sign}{comp.net_gain} |"
            )

    return "\n".join(lines) + "\n"
