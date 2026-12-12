"""Deterministic stratified candidate manifest. Selection is not a G0 pass."""
import argparse
import hashlib
import json
import random
from pathlib import Path

PROJECTS = ("njs", "mruby", "faad2", "libredwg", "gpac")


def sample(rows: list[dict], *, seed: int = 20261212) -> dict:
    rng = random.Random(seed)
    pools = {}
    for project in PROJECTS:
        pool = sorted((r for r in rows if r["project_name"] == project), key=lambda r: r["instance_id"])
        rng.shuffle(pool)
        if len(pool) < 10:
            raise ValueError(f"Not enough candidates for {project}")
        pools[project] = pool[:10]
    entries = []
    # Interleave strata so the first pilot covers different projects.
    for rank in range(10):
        for project in PROJECTS:
            row = pools[project][rank]
            entries.append({"case_id": f"case-{len(entries)+1:03d}", "project": project,
                            "instance_id": row["instance_id"], "base_commit": row["base_commit"],
                            "metadata_sha256": hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest(),
                            "planned_split": ("dev" if rank < 2 else "test") if rank < 6 else "reserve",
                            "g0_status": "not_run"})
    return {"schema_version": 1, "seed": seed, "projects": PROJECTS,
            "candidate_count": len(entries), "planned_evaluation_count": 30,
            "evaluation_frozen": False, "entries": entries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = [json.loads(line) for path in args.dataset_dir.glob("eval-*.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    manifest = sample(rows)
    manifest["dataset_manifest"] = json.loads((args.dataset_dir / "manifest.json").read_text(encoding="utf-8"))
    if args.output.exists():
        raise FileExistsError("Refusing to overwrite a selection manifest")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"manifest": str(args.output), "candidates": len(manifest["entries"]), "frozen": False}))


if __name__ == "__main__":
    main()
