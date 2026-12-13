"""Hash-pinned evaluation subset manifests for reproducible experiments."""
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def tree_hash(root: Path) -> str:
    """Stable SHA-256 over sorted relative paths and file contents."""
    digest = hashlib.sha256()
    for path in sorted(Path(root).rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f"{rel}\0{file_hash}\n".encode("utf-8"))
    return digest.hexdigest()


def image_id(tag: str) -> str | None:
    if not tag:
        return None
    result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None


def acceptance_status(acceptance_logs: Path, case_id: str) -> dict:
    reports = sorted(Path(acceptance_logs).glob(f"acceptance-{case_id}-*/report.json"),
                     key=lambda path: path.stat().st_mtime_ns)
    if not reports:
        return {"acceptance_report": None, "acceptance_passed": None, "g0_passed": None}
    report = json.loads(reports[-1].read_text(encoding="utf-8"))
    return {"acceptance_report": str(reports[-1]),
            "acceptance_passed": report.get("acceptance_passed"),
            "g0_passed": report.get("g0_passed")}


def build_manifest(data_root: Path, cases: list[str], *, scope: str = "dev-pilot",
                   dataset_manifest: Path | None = None) -> dict:
    data_root = Path(data_root).resolve()
    acceptance_logs = data_root / "private" / "acceptance-logs"
    entries = []
    for case_id in cases:
        public = data_root / "public" / case_id
        private = data_root / "private" / case_id
        if not public.is_dir() or not private.is_dir():
            raise ValueError(f"missing case data for {case_id}")
        case = json.loads((public / "case.json").read_text(encoding="utf-8"))
        meta = json.loads((private / "meta.json").read_text(encoding="utf-8"))
        entries.append({
            "case_id": case_id,
            "instance_id": meta.get("instance_id"),
            "base_commit": case["base_commit"],
            "work_dir": meta.get("work_dir"),
            "image_tag": meta.get("image_tag"),
            "image_id": image_id(meta.get("image_tag", "")),
            "public_tree_sha256": tree_hash(public),
            "private_tree_sha256": tree_hash(private),
            "gold_sha256": hashlib.sha256((private / "gold.diff").read_bytes()).hexdigest(),
            "poc_path_in_image": meta.get("poc_path_in_image"),
            **acceptance_status(acceptance_logs, case_id),
        })
    dataset = None
    if dataset_manifest and Path(dataset_manifest).exists():
        dataset = json.loads(Path(dataset_manifest).read_text(encoding="utf-8"))
    return {
        "schema_version": 1,
        "scope": scope,
        "frozen": True,
        "frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data_root": str(data_root),
        "dataset_manifest": dataset,
        "cases": entries,
        "note": "本清单冻结的是本次报告实际评测的 dev 试跑子集；"
                "SEC-Bench 30 条正式评测集仍未冻结（evaluation_frozen=false）。",
    }


def write_manifest(manifest: dict, output: Path) -> Path:
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(f"refusing to overwrite frozen manifest: {output}")
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    return output
