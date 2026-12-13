"""Rebuild SEC-Bench case data on a local disk from official images.

Use when the original data disk that held ``data/public`` / ``data/private`` is
unavailable. The public source snapshot and the baseline sanitizer observation
are regenerated from the pinned official image; the reference (gold) patch is
taken from a local patch file or reconstructed from the image's git history
(``git diff base fix``). Everything is written through the same
``prepare_case`` function used by the normal offline pipeline.

Private inputs (CVE ids, gold diffs) stay under the private data root and are
never printed into the public case directory.
"""
import argparse
import json
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

from vulnfixloop.prepare_case import prepare_case

SANITIZER = re.compile(
    r"(?:ERROR|SUMMARY):\s*(?:AddressSanitizer|MemorySanitizer|UndefinedBehaviorSanitizer)"
    r"|AddressSanitizer:DEADLYSIGNAL|WARNING:\s*MemorySanitizer|runtime error:", re.I
)


def docker(*args, timeout=120, capture=True):
    return subprocess.run(["docker", *args], timeout=timeout, check=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


def exec_sh(container, command, *, timeout=120, workdir=None):
    argv = ["exec"]
    if workdir:
        argv += ["-w", workdir]
    argv += [container, "/bin/sh", "-lc", command]
    result = subprocess.run(["docker", *argv], timeout=timeout, check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return result.returncode, result.stdout.decode("utf-8", errors="replace")


def materialize_symlinks(snapshot: Path):
    root = snapshot.resolve()
    for path in snapshot.rglob("*"):
        if not path.is_symlink():
            continue
        target = path.resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise ValueError(f"snapshot link requires manual inspection: {path}")
        content = target.read_bytes()
        path.unlink()
        path.write_bytes(content)


def baseline_sanitizer(container, spec, logs_dir: Path) -> str:
    build_rc, build_out = exec_sh(container, "secb build", timeout=1800, workdir=spec["work_dir"])
    (logs_dir / "baseline-build.log").write_text(build_out, encoding="utf-8")
    if build_rc != 0:
        raise RuntimeError(f"baseline build failed for {spec['case_id']} (rc={build_rc})")
    repro_rc, repro_out = exec_sh(
        container,
        f"timeout {spec.get('repro_timeout_s', 10)} secb repro",
        timeout=spec.get("repro_timeout_s", 10) + 30,
        workdir=spec["work_dir"],
    )
    (logs_dir / "baseline-repro.log").write_text(repro_out, encoding="utf-8")
    if not SANITIZER.search(repro_out):
        raise RuntimeError(f"baseline PoC did not trigger a sanitizer for {spec['case_id']}")
    return repro_out


def gold_patch(container, spec, specs_dir: Path) -> str:
    if spec.get("gold_file"):
        return (specs_dir / spec["gold_file"]).read_text(encoding="utf-8")
    derive = spec.get("gold_derive") or {}
    fix = derive.get("fix_commit")
    if not fix:
        raise ValueError(f"no gold source for {spec['case_id']}")
    rc, diff = exec_sh(container, f"git diff {spec['base_commit']} {fix}",
                       timeout=120, workdir=spec["work_dir"])
    if rc != 0 or "diff --git " not in diff:
        raise RuntimeError(f"cannot derive gold patch for {spec['case_id']}")
    return diff


def rebuild_case(spec_path: Path, data_root: Path, work_root: Path, specs_dir: Path) -> dict:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    case_id = spec["case_id"]
    staging = work_root / case_id
    logs_dir = work_root / case_id / "logs"
    shutil.rmtree(staging, ignore_errors=True)
    logs_dir.mkdir(parents=True)
    snapshot = staging / "repo"
    snapshot.mkdir(parents=True)

    image = spec["image"]
    docker("image", "inspect", image, timeout=60)
    name = f"vfl-rebuild-{case_id}"
    subprocess.run(["docker", "rm", "-f", name], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        docker("create", "--name", name, "--network", "none", "--cap-drop", "ALL",
               "--entrypoint", "/bin/sh", image, "-c", "while :; do sleep 3600; done", timeout=120)
        docker("start", name, timeout=120)
        head_rc, head = exec_sh(name, "git rev-parse HEAD", timeout=60, workdir=spec["work_dir"])
        if head_rc != 0 or head.strip() != spec["base_commit"]:
            raise RuntimeError(f"image HEAD mismatch for {case_id}: {head.strip()!r}")
        archive = staging / "source.tar"
        with archive.open("wb") as output:
            subprocess.run(["docker", "exec", "-w", spec["work_dir"], name, "git", "archive",
                            "--format=tar", spec["base_commit"]],
                           stdout=output, stderr=subprocess.PIPE, timeout=600, check=True)
        with tarfile.open(archive) as source:
            source.extractall(snapshot, filter="data")
        materialize_symlinks(snapshot)
        sanitizer_report = baseline_sanitizer(name, spec, logs_dir)
        patch = gold_patch(name, spec, specs_dir)
    finally:
        subprocess.run(["docker", "rm", "-f", name], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    metadata = {
        "instance_id": spec["instance_id"],
        "repo": spec.get("repo", ""),
        "project_name": spec.get("project", ""),
        "lang": spec.get("lang", "c"),
        "sanitizer": spec.get("sanitizer", "address"),
        "bug_description": spec["description"],
        "base_commit": spec["base_commit"],
        "work_dir": spec["work_dir"],
        "sanitizer_report": sanitizer_report,
        "patch": patch,
    }
    public = prepare_case(
        metadata, case_id, snapshot, data_root,
        poc_path_in_image=spec["poc_path_in_image"],
        baseline_reproduced=True,
        functional_checks={"smoke-help": spec["functional_check"]},
        functional_exit_ok={"smoke-help": spec.get("functional_exit_ok", [0])},
    )
    return {"case_id": case_id, "public": str(public),
            "snapshot_files": sum(1 for _ in snapshot.rglob("*")),
            "sanitizer_reproduced": True, "gold_bytes": len(patch)}


def write_pilot_dataset(data_root: Path, entries: list[dict]) -> Path:
    target = data_root.parent / "recovery-dataset"
    target.mkdir(parents=True, exist_ok=True)
    path = target / "eval-recovered.jsonl"
    path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in entries) + "\n",
                    encoding="utf-8")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--specs", type=Path,
                        default=Path("/mnt/d/VulnFixLoopData/recovery-specs"))
    parser.add_argument("--data-root", type=Path,
                        default=Path("/mnt/d/VulnFixLoopData/recovered-data"))
    parser.add_argument("--work-root", type=Path,
                        default=Path("/mnt/d/VulnFixLoopData/recovery-work"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    args.data_root.mkdir(parents=True, exist_ok=True)
    args.work_root.mkdir(parents=True, exist_ok=True)
    specs = sorted(args.specs.glob("case-*.json"))
    if not specs:
        raise SystemExit(f"no specs under {args.specs}")
    results, pilot_rows = [], []
    for spec_path in specs:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        case_id = spec["case_id"]
        existing = [args.data_root / "public" / case_id, args.data_root / "private" / case_id]
        if any(path.exists() for path in existing):
            if not args.force:
                print(json.dumps({"case_id": case_id, "skipped": "already exists"}))
                continue
            for path in existing:
                shutil.rmtree(path, ignore_errors=True)
        print(json.dumps({"case_id": case_id, "stage": "rebuild start"}), flush=True)
        result = rebuild_case(spec_path, args.data_root, args.work_root, args.specs)
        results.append(result)
        pilot_rows.append({"instance_id": spec["instance_id"],
                           "base_commit": spec["base_commit"],
                           "work_dir": spec["work_dir"],
                           "project_name": spec.get("project", "")})
        print(json.dumps(result), flush=True)
    if pilot_rows:
        dataset = write_pilot_dataset(args.data_root, pilot_rows)
        print(json.dumps({"pilot_dataset": str(dataset)}))
    print(json.dumps({"rebuilt": len(results)}))
    raise SystemExit(0 if results or not args.force else 1)


if __name__ == "__main__":
    main()
