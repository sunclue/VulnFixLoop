import json
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from .contracts import SCHEMA_VERSION
from .graph import RunState


def save_run(state: RunState, output: Path, scenario: str, *, mode: str = "mock") -> Path:
    run_id = uuid4().hex
    run_dir = output / run_id
    run_dir.mkdir(parents=True)
    metadata = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "case_id": state["case"].case_id,
        "mode": mode,
    }

    def write_json(path: Path, fields: dict):
        data = json.dumps({**metadata, **fields}, ensure_ascii=False, indent=2)
        path.write_text(data + "\n", encoding="utf-8")

    write_json(run_dir / "case.json", asdict(state["case"]))
    for report in state["analyses"]:
        write_json(run_dir / f"root_cause-{report.version:02d}.json", asdict(report))
    if state["analyses"]:
        write_json(run_dir / "root_cause.json", asdict(state["analyses"][-1]))

    for attempt, (candidate, records, report) in enumerate(state["rounds"], start=1):
        attempt_dir = run_dir / f"attempt-{attempt:02d}"
        attempt_dir.mkdir()
        (attempt_dir / "patch.diff").write_text(candidate.diff, encoding="utf-8", newline="\n")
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

    if state["rounds"]:
        candidate, _, report = state["rounds"][-1]
        (run_dir / "patch.diff").write_text(candidate.diff, encoding="utf-8", newline="\n")
        write_json(run_dir / "verify.json", asdict(report))

    with (run_dir / "trajectory.jsonl").open("w", encoding="utf-8") as log:
        for step, event in enumerate(state["trajectory"], start=1):
            log.write(json.dumps({**metadata, "step": step, **event}, ensure_ascii=False) + "\n")

    write_json(
        run_dir / "summary.json",
        {
            "scenario": scenario,
            "mode": mode,
            "status": state["status"],
            "attempts": len(state["rounds"]),
            "budget": asdict(state["budget"]),
            "usage": asdict(state["usage"]),
        },
    )
    return run_dir
