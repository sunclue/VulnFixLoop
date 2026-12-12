from dataclasses import asdict
import json
import os
from pathlib import Path
from uuid import uuid4

from .contracts import SCHEMA_VERSION, Usage
from .graph import RunState, select_final_candidate


def _atomic_write_text(path: Path, content: str) -> None:
    """临时文件写入 + 原子重命名，避免中断导致半截工件文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _verification_totals(state: RunState) -> dict:
    reviewer_usage = Usage()
    for _, _, report in state["rounds"]:
        reviewer_usage = reviewer_usage.add(report.reviewer_usage)
    stages: dict[str, dict[str, int]] = {}
    for event in state["trajectory"]:
        if event["stage"] != "verify":
            continue
        for stage, coverage in event.get("coverage", {}).items():
            totals = stages.setdefault(stage, {})
            for key in ("planned", "executed", "passed", "failed", "inconclusive", "skipped", "duration_ms"):
                totals[key] = totals.get(key, 0) + coverage[key]
    return {
        "stages": stages,
        "reviewer_usage": asdict(reviewer_usage),
        "duration_ms": sum(stage["duration_ms"] for stage in stages.values()) + reviewer_usage.duration_ms,
    }


def save_run(
    state: RunState,
    output: Path,
    scenario: str,
    *,
    mode: str = "mock",
    run_id: str | None = None,
    profile: str | None = None,
) -> Path:
    resolved_run_id = run_id or uuid4().hex
    run_dir = output / resolved_run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    metadata = {
        "schema_version": SCHEMA_VERSION,
        "run_id": resolved_run_id,
        "case_id": state["case"].case_id,
        "mode": mode,
    }

    def write_json(path: Path, fields: dict):
        data = json.dumps({**metadata, **fields}, ensure_ascii=False, indent=2)
        _atomic_write_text(path, data + "\n")

    write_json(run_dir / "case.json", asdict(state["case"]))
    for report in state["analyses"]:
        write_json(run_dir / f"root_cause-{report.version:02d}.json", asdict(report))
    if state["analyses"]:
        write_json(run_dir / "root_cause.json", asdict(state["analyses"][-1]))

    for attempt, (candidate, records, report) in enumerate(state["rounds"], start=1):
        attempt_dir = run_dir / f"attempt-{attempt:02d}"
        attempt_dir.mkdir(exist_ok=True)
        _atomic_write_text(
            attempt_dir / "patch.diff", candidate.diff.replace("\r\n", "\n")
        )
        write_json(
            attempt_dir / "candidate.json",
            {
                "attempt": attempt,
                "base_commit": candidate.base_commit,
                "root_cause_version": candidate.root_cause_version,
                "patch_id": candidate.patch_id,
                "usage": asdict(candidate.usage),
            },
        )
        write_json(
            attempt_dir / "execution.json",
            {
                "attempt": attempt,
                "patch_id": candidate.patch_id,
                "records": [asdict(rec) for rec in records],
            },
        )
        write_json(attempt_dir / "verify.json", asdict(report))

    selected_idx = state.get("selected_round_index")
    frozen_patch_id = state.get("frozen_patch_id")
    if selected_idx is None and state["rounds"] and "selected_round_index" not in state:
        chosen = select_final_candidate(state["rounds"])
        if chosen is not None:
            selected_idx = chosen[0]
            frozen_patch_id = chosen[1].patch_id

    if selected_idx is not None and 0 <= selected_idx < len(state["rounds"]):
        chosen_candidate, _, chosen_report = state["rounds"][selected_idx]
        _atomic_write_text(
            run_dir / "patch.diff", chosen_candidate.diff.replace("\r\n", "\n")
        )
        write_json(run_dir / "verify.json", asdict(chosen_report))
    elif state["rounds"]:
        _, _, last_report = state["rounds"][-1]
        write_json(run_dir / "verify.json", asdict(last_report))

    lines = [
        json.dumps({**metadata, "step": step, **event}, ensure_ascii=False)
        for step, event in enumerate(state["trajectory"], start=1)
    ]
    _atomic_write_text(run_dir / "trajectory.jsonl", "\n".join(lines) + ("\n" if lines else ""))

    summary_fields = {
        "scenario": scenario,
        "status": state["status"],
        "attempts": len(state["rounds"]),
        "selected_attempt": (selected_idx + 1) if selected_idx is not None else None,
        "frozen_patch_id": frozen_patch_id,
        "budget": asdict(state["budget"]),
        "usage": asdict(state["usage"]),
        "verification": _verification_totals(state),
    }
    if profile is not None:
        summary_fields["profile"] = profile
    if state.get("patch_error"):
        summary_fields["patch_error"] = state["patch_error"]
    write_json(run_dir / "summary.json", summary_fields)
    return run_dir
