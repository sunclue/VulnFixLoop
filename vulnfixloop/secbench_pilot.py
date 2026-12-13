"""Offline real-image preparation and Harness acceptance. No model calls."""
import argparse
import difflib
import hashlib
import json
import re
import shlex
import subprocess
import sys
import tarfile
import time
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from .contracts import ExecutionRecord, PatchCandidate
from .harness import DockerHarness, run_command, _identifier
from .prepare_case import prepare_case
from .verification import verify_candidate


def execute(argv, log, timeout=60):
    result = run_command(argv, log, timeout)
    if result.returncode != 0 or result.timed_out:
        raise RuntimeError(f"Command failed ({result.returncode}): {log}")


def prepare_image(row, case_id, data_root, logs):
    image = f"hwiwonlee/secb.eval.x86_64.{row['instance_id']}:patch"
    started = time.monotonic()
    # 离线验收机通常已通过受控渠道备好镜像；本地存在时不再访问 Docker Hub，
    # 避免在无外网/镜像不可达的环境里让整条验收链卡死。
    inspect_existing = run_command(["docker", "image", "inspect", image],
                                   logs / "image.json", 60)
    if inspect_existing.returncode != 0 or inspect_existing.timed_out:
        (logs / "pull.log").write_text("image missing locally; pulling from registry\n",
                                       encoding="utf-8")
        execute(["docker", "pull", image], logs / "pull.log", 3600)
    else:
        (logs / "pull.log").write_text("image present locally; pull skipped\n", encoding="utf-8")
    pull_ms = int((time.monotonic() - started) * 1000)
    execute(["docker", "image", "inspect", image], logs / "image.json")
    name = f"vfl-inspect-{uuid4().hex}"
    container_created = False
    staging = data_root / "private" / "staging" / case_id
    staging.mkdir(parents=True, exist_ok=True)
    try:
        execute(["docker", "create", "--name", name, "--network", "none", "--cap-drop", "ALL",
                 "--entrypoint", "/bin/sh", image, "-c", "while :; do sleep 3600; done"], logs / "create.log")
        container_created = True
        execute(["docker", "start", name], logs / "start.log")
        execute(["docker", "exec", "-w", row["work_dir"], name, "git", "rev-parse", "HEAD"], logs / "head.log")
        actual_commit = (logs / "head.log").read_text(encoding="utf-8").strip()
        if actual_commit != row["base_commit"]:
            raise ValueError(f"Image HEAD differs from dataset base_commit: {actual_commit}")
        execute(["docker", "exec", name, "ls", "-la", "/testcase"], logs / "testcase.log")
        execute(["docker", "exec", name, "/bin/sh", "-lc", "command -v secb"], logs / "helper-path.log")
        helper_path = (logs / "helper-path.log").read_text(encoding="utf-8").strip()
        if not helper_path.startswith("/") or "\n" in helper_path:
            raise ValueError("Cannot locate the image's secb executable")
        execute(["docker", "exec", name, "cat", helper_path], logs / "helper.sh")
        helper = (logs / "helper.sh").read_text(encoding="utf-8")
        repro_match = re.search(r"(?ms)^repro\(\)\s*\{(.*?)^\}", helper)
        if repro_match is None:
            raise ValueError("Inspect the actual secb repro function manually")
        repro_body = repro_match.group(1)
        poc_paths = set(re.findall(r"/testcase/[A-Za-z0-9_./-]+", repro_body))
        # 有些 helper 的 repro 分支同时出现真实 PoC 与占位符（如 /testcase/poc_file），
        # 以镜像内实际存在的文件为准。
        existing = set()
        for index, candidate in enumerate(sorted(poc_paths), start=1):
            probe = run_command(["docker", "exec", name, "test", "-f", candidate],
                                logs / f"poc-probe-{index}.log", 30)
            if probe.returncode == 0 and not probe.timed_out:
                existing.add(candidate)
        if len(existing) != 1:
            raise ValueError(f"Inspect PoC selection manually: found={sorted(poc_paths)} "
                             f"existing={sorted(existing)}")
        poc = existing.pop()
        execute(["docker", "exec", name, "test", "-f", poc], logs / "poc-exists.log")
        execute(["docker", "cp", f"{name}:{poc}", str(staging / "original-poc")], logs / "copy-poc.log")
        repro_lines = [line.strip() for line in repro_body.splitlines()
                       if poc in line and not line.lstrip().startswith("#")]
        binary = shlex.split(repro_lines[0])[0] if repro_lines else ""
        if not binary.startswith("/"):
            raise ValueError("Inspect executable/smoke command manually")
        execute(["docker", "exec", name, "/bin/sh", "-c",
                 f"if test -x {shlex.quote(binary)}; then echo yes; else echo no; fi"], logs / "prebuilt.log")
        prebuilt = (logs / "prebuilt.log").read_text(encoding="utf-8").strip() == "yes"
        archive = staging / "source.tar"
        with archive.open("wb") as stdout, (logs / "archive.log").open("wb") as stderr:
            result = subprocess.run(["docker", "exec", "-w", row["work_dir"], name,
                                     "git", "archive", "--format=tar", row["base_commit"]],
                                    stdout=stdout, stderr=stderr, timeout=180, check=False)
        if result.returncode:
            raise RuntimeError(f"Source export failed: {logs / 'archive.log'}")
        snapshot = staging / "repo"
        if snapshot.exists():
            raise FileExistsError(f"Do not overwrite an existing source export: {snapshot}")
        snapshot.mkdir()
        with tarfile.open(archive) as source:
            source.extractall(snapshot, filter="data")
        # Materialize only internal regular-file links from the pinned Git tree.
        for path in snapshot.rglob("*"):
            if path.is_symlink():
                target = path.resolve()
                if not target.is_relative_to(snapshot.resolve()) or not target.is_file():
                    raise ValueError(f"Snapshot link requires inspection: {path}")
                content = target.read_bytes()
                path.unlink()
                path.write_bytes(content)
        public = prepare_case(row, case_id, snapshot, data_root, poc_path_in_image=poc,
                              functional_checks={"smoke-help": f"{shlex.quote(binary)} -h"},
                              functional_exit_ok={"smoke-help": [0, 1]})
        inventory = {"image": image, "base_commit_verified": actual_commit,
                     "poc_path": poc, "poc_sha256": hashlib.sha256((staging / "original-poc").read_bytes()).hexdigest(),
                     "binary": binary, "helper_path": helper_path,
                     "prebuilt_executable": prebuilt, "pull_duration_ms": pull_ms,
                     "source_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
        (logs / "inventory.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")
        return public
    finally:
        if container_created:
            execute(["docker", "rm", "-f", name], logs / "cleanup.log")


def negative_checks(harness):
    case = harness.load_case()
    gold = (harness.private_dir / "gold.diff").read_text(encoding="utf-8")
    filename = next(line[6:] for line in gold.splitlines()
                    if line.startswith("+++ b/") and line.endswith((".c", ".h", ".cc", ".cpp")))
    original = (Path(case.snapshot_ref) / filename).read_text(encoding="utf-8")
    broken = "#error VULNFIXLOOP_EXPECTED_BUILD_FAILURE\n" + original
    diff = "".join(difflib.unified_diff(original.splitlines(True), broken.splitlines(True),
                                      fromfile=f"a/{filename}", tofile=f"b/{filename}"))
    outcomes = {}
    for attempt, (name, patch) in enumerate((("bad-apply", "invalid patch\n"), ("bad-build", diff)), 10):
        candidate = PatchCandidate(case.case_id, case.base_commit, 1, patch)
        records = harness.check_candidate(case, candidate, attempt)
        report = verify_candidate(candidate, records)
        outcomes[name] = {"records": [asdict(r) for r in records], "verification": asdict(report)}
    saved_image = harness.meta["image_tag"]
    try:
        harness.meta["image_tag"] = f"vulnfixloop/not-present:{uuid4().hex}"
        candidate = PatchCandidate(case.case_id, case.base_commit, 1, gold)
        records = harness.check_candidate(case, candidate, 12)
        outcomes["missing-image"] = {"records": [asdict(r) for r in records],
                                     "verification": asdict(verify_candidate(candidate, records))}
    finally:
        harness.meta["image_tag"] = saved_image
    outcomes["passed"] = (
        outcomes["bad-apply"]["records"][-1]["reason_code"] == "apply_failed"
        and outcomes["bad-build"]["records"][-1]["reason_code"] == "build_failed"
        and outcomes["missing-image"]["records"][0]["reason_code"] == "infra_error"
        and all(outcomes[name]["verification"]["failure_type"] == "candidate_failed"
                for name in ("bad-apply", "bad-build"))
        and outcomes["missing-image"]["verification"]["failure_type"] == "infra_error")
    return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--logs-root", type=Path, required=True)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--negative-checks", action="store_true")
    args = parser.parse_args()
    _identifier(args.case_id)
    rows = [json.loads(line) for path in args.dataset_dir.glob("eval-*.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    row = next(row for row in rows if row["instance_id"] == args.instance)
    logs = args.logs_root / f"acceptance-{args.case_id}-{uuid4().hex[:8]}"
    logs.mkdir(parents=True)
    public = args.data_root / "public" / args.case_id / "case.json"
    if not public.exists():
        public = prepare_image(row, args.case_id, args.data_root, logs)
    private = args.data_root / "private" / args.case_id / "meta.json"
    metadata = json.loads(private.read_text(encoding="utf-8"))
    if (metadata.get("instance_id"), metadata.get("base_commit")) != (row["instance_id"], row["base_commit"]):
        raise ValueError("Existing case does not match the requested frozen dataset row")
    run_id = f"g0-{args.case_id}-{uuid4().hex[:8]}"
    gold_image = f"vulnfixloop/{args.case_id}:gold"
    command = [sys.executable, "-m", "vulnfixloop.harness_g0", "--public-case", str(public),
               "--private-meta", str(private), "--logs-root", str(args.logs_root),
               "--run-id", run_id, "--gold-image", gold_image, "--collect-resources"]
    result = run_command(command, logs / "g0-cli.log", 3000)
    g0_path = args.logs_root / run_id / "g0.json"
    report = {"case_id": args.case_id, "g0_path": str(g0_path),
              "g0_passed": result.returncode == 0, "gold_image": gold_image}
    if g0_path.exists():
        g0 = json.loads(g0_path.read_text(encoding="utf-8"))
        report["g0_passed"] = result.returncode == 0 and g0["g0_passed"]
        reproduced = any(r["stage"] == "repro" and r["reason_code"] == "sanitizer_triggered"
                         for r in g0["records"]["empty"])
        raw = json.loads(public.read_text(encoding="utf-8"))
        raw["baseline_reproduced"] = reproduced if any(r["stage"] == "repro" for r in g0["records"]["empty"]) else None
        public.write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
    harness = DockerHarness(public, private, args.logs_root, run_id=f"checks-{uuid4().hex[:8]}", collect_resources=True)
    harness.load_case()  # Re-run public isolation validation against the real export.
    if report["g0_passed"]:
        harness.meta["image_tag"] = gold_image
        case = harness.load_case()
        candidate = PatchCandidate(case.case_id, case.base_commit, 1, (private.parent / "gold.diff").read_text(encoding="utf-8"))
        env = harness.setup(case.case_id, patch_id=candidate.patch_id, attempt=1, scope="final")
        try:
            smoke = harness.run_input(env, "functional", None, "smoke-help")
            report["r0"] = asdict(smoke)
            gold_records = tuple(ExecutionRecord(**r) for r in g0["records"]["gold"]) + (smoke,)
            empty_candidate = PatchCandidate(case.case_id, case.base_commit, 1, "")
            empty_records = tuple(ExecutionRecord(**r) for r in g0["records"]["empty"])
            report["g0_verification"] = {
                "gold": asdict(verify_candidate(candidate, gold_records)),
                "empty": asdict(verify_candidate(empty_candidate, empty_records)),
            }
            # Exercise the final-only input replacement API on the already-built
            # gold image. Reusing the original PoC is NOT a held-out evaluation.
            original_poc = args.data_root / "private" / "staging" / args.case_id / "original-poc"
            report["final_api_smoke"] = {
                "uses_original_poc": True, "held_out_evidence": False,
                "records": [asdict(harness.run_input(env, stage, str(original_poc), check))
                            for stage, check in (("variant", "variant-api-original-poc"),
                                                 ("functional", "r1-api-original-poc"))],
            }
        finally:
            execute(["docker", "rm", "-f", env.container], env.log_dir / "container-cleanup.log")
        if args.negative_checks:
            harness.meta["image_tag"] = f"hwiwonlee/secb.eval.x86_64.{row['instance_id']}:patch"
            report["negative_checks"] = negative_checks(harness)
    execute(["docker", "ps", "-a", "--filter", "name=vfl-", "--format", "{{.Names}}"], logs / "remaining-containers.log")
    report["no_remaining_containers"] = not (logs / "remaining-containers.log").read_text(encoding="utf-8").strip()
    report["acceptance_passed"] = (report["g0_passed"] and report.get("r0", {}).get("status") == "ok"
                                    and report["no_remaining_containers"]
                                    and all(r["status"] == "ok" for r in report.get("final_api_smoke", {}).get("records", []))
                                    and (not args.negative_checks or report.get("negative_checks", {}).get("passed", False)))
    (logs / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"report": str(logs / "report.json"), "passed": report["acceptance_passed"]}), flush=True)
    raise SystemExit(0 if report["acceptance_passed"] else 1)


if __name__ == "__main__":
    main()
