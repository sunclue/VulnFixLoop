"""Summarize real Agent runs from ``runs/<run_id>/summary.json``.

Each real run writes one summary (mode="real"). This module keeps the latest run
per (case, configuration) and reports case-level outcomes, the resolved rate and
cost totals, so experiment tables are recomputed offline from archived runs.
"""
import argparse
import json
from dataclasses import dataclass
from pathlib import Path



def _config_key(summary: dict) -> tuple:
    return (
        summary.get("diagnosis_source"),
        summary.get("model"),
        summary.get("enable_subagents"),
        summary.get("budget", {}).get("max_attempts"),
        summary.get("budget", {}).get("max_tool_calls"),
    )


def _fallback_rows(runs_root: Path) -> list[dict]:
    rows = []
    paths = sorted(runs_root.glob("*/summary.json"),
                   key=lambda p: (p.stat().st_mtime_ns, str(p)))
    for path in paths:
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if summary.get("mode") != "real":
            continue
        rows.append({
            **summary,
            "resolved": bool(summary.get("resolved", summary.get("status") == "passed")),
            "poc_blocked": bool(summary.get("poc_blocked", False)),
            "failure_type": summary.get("failure_type"),
            "diagnosis_source": summary.get("diagnosis_source", "agent"),
            "summary_path": str(path),
        })
    return rows


def collect(runs_root: Path, *, latest_per_case: bool = True) -> list[dict]:
    """Read the append-only experiment log (authoritative), then deduplicate."""
    runs_root = Path(runs_root)
    log_path = runs_root / "experiment-log.jsonl"
    rows = []
    if log_path.exists():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("mode") != "real":
                continue
            rows.append(dict(row))
    if not rows:
        rows = _fallback_rows(runs_root)
    if not latest_per_case:
        return rows
    latest = {}
    for row in rows:
        latest[(row.get("case_id"), _config_key(row))] = row
    return list(latest.values())


def summarize(rows: list[dict]) -> dict:
    total = len(rows)
    resolved = sum(1 for row in rows if row.get("resolved"))
    poc_blocked = sum(1 for row in rows if row.get("poc_blocked"))
    failures = {}
    for row in rows:
        if row.get("resolved"):
            continue
        key = row.get("failure_type")
        if not key or key == "none":
            key = row.get("status") or "unknown"
        failures[key] = failures.get(key, 0) + 1
    prompt = sum(row.get("usage", {}).get("prompt_tokens", 0) for row in rows)
    completion = sum(row.get("usage", {}).get("completion_tokens", 0) for row in rows)
    duration_ms = sum(row.get("usage", {}).get("duration_ms", 0) for row in rows)
    attempts = sum(row.get("attempts", 0) for row in rows)
    return {
        "cases": total,
        "resolved": resolved,
        "resolved_rate": round(resolved / total, 4) if total else None,
        "poc_blocked": poc_blocked,
        "poc_blocked_rate": round(poc_blocked / total, 4) if total else None,
        "attempts_total": attempts,
        "attempts_mean": round(attempts / total, 2) if total else None,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "duration_ms": duration_ms,
        "failures": failures,
    }


def render_markdown(rows: list[dict], stats: dict, title: str = "Agent 自动修复实验结果") -> str:
    lines = [f"# {title}", "",
             "本表由 `python -m vulnfixloop.experiment_report` 从 `runs/experiment-log.jsonl`（每个真实运行追加一行；"
             "缺失时回退到 `runs/*/summary.json`）离线复算，每个案例的同一配置只取最近一次运行。", "",
             "| 案例 | 根因来源 | 状态 | 修复成功(含R0) | PoC 阻断 | 轮次 | 失败分类 | 模型 | subAgent | tokens(入/出) | 耗时 s |",
             "|---|---|---|---|---:|---:|---|---|---|---|---:|"]
    for row in sorted(rows, key=lambda item: item.get("case_id", "")):
        usage = row.get("usage", {})
        mark = "通过" if row.get("resolved") else "失败"
        blocked = "是" if row.get("poc_blocked") else "否"
        source = "Agent" if row.get("diagnosis_source", "agent") == "agent" else "注入(oracle)"
        lines.append(
            f"| {row.get('case_id')} | {source} | {row.get('status')} | {mark} | {blocked} | {row.get('attempts')} | "
            f"{row.get('failure_type')} | {row.get('model')} | "
            f"{'开' if row.get('enable_subagents') else '关'} | "
            f"{usage.get('prompt_tokens', 0)}/{usage.get('completion_tokens', 0)} | "
            f"{usage.get('duration_ms', 0) / 1000:.1f} |"
        )
    lines += ["", "## 汇总", "",
              f"- 案例数：{stats['cases']}",
              f"- 修复成功（含 R0 冒烟）：{stats['resolved']}（成功率 {stats['resolved_rate']}）",
              f"- 官方 strict 口径（原 PoC 阻断）：{stats['poc_blocked']}（{stats['poc_blocked_rate']}）",
              f"- 平均轮次：{stats['attempts_mean']}",
              f"- tokens：{stats['prompt_tokens']} 入 / {stats['completion_tokens']} 出",
              f"- 失败分类：{json.dumps(stats['failures'], ensure_ascii=False)}", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", type=Path, default=Path("runs"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--all-runs", action="store_true", help="保留每个案例的全部运行而不是只取最新")
    args = parser.parse_args()
    rows = collect(args.runs_root, latest_per_case=not args.all_runs)
    stats = summarize(rows)
    output = args.output or (args.runs_root / "experiment-summary.md")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_markdown(rows, stats), encoding="utf-8")
    json_path = output.with_suffix(".json")
    json_path.write_text(json.dumps({"runs": rows, "summary": stats}, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    print(json.dumps({"markdown": str(output), "json": str(json_path), "summary": stats},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
