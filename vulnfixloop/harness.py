import json
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from .contracts import CaseInput, EvidenceRef, ExecutionRecord, PatchCandidate


_SANITIZER = re.compile(
    r"(?:ERROR|SUMMARY):\s*(?:AddressSanitizer|MemorySanitizer|UndefinedBehaviorSanitizer)"
    r"|AddressSanitizer:DEADLYSIGNAL|WARNING:\s*MemorySanitizer|runtime error:", re.I
)


def _identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", value) or value in {".", ".."}:
        raise ValueError("非法工件标识")
    return value


def _detail(text: str, scope: str = "development") -> str:
    if scope == "development":
        text = re.sub(r"CVE-\d{4}-\d+", "[case]", text, flags=re.I)
    return text.encode("utf-8")[:2048].decode("utf-8", errors="ignore")


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    timed_out: bool = False


class _SetupError(OSError):
    def __init__(self, message: str, log: Path):
        super().__init__(message)
        self.log = log


def run_command(argv: list[str], log_path: Path, timeout_s: int) -> CommandResult:
    """Stream complete output to disk, never buffer a compiler log in memory."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as log:
        try:
            result = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=timeout_s, check=False)
            return CommandResult(result.returncode)
        except subprocess.TimeoutExpired:
            log.write(b"\nHarness host deadline exceeded.\n")
            return CommandResult(124, True)
        except OSError as exc:
            log.write(str(exc).encode("utf-8", errors="replace"))
            return CommandResult(None)


@dataclass(frozen=True)
class EnvResult:
    container: str
    patch_id: str
    work_dir: str
    log_dir: Path
    scope: str = "development"


class DockerHarness:
    """Deterministic SEC-Bench adapter. Private metadata stays on the host.

    The callable runner is injectable for offline tests; it is not an LLM tool.
    Use this adapter from Linux/WSL where the Docker CLI can read local paths.
    """

    def __init__(self, public_case: Path, private_meta: Path, logs_root: Path,
                 *, run_id: str, build_timeout_s: int = 1200,
                 commit_timeout_s: int = 900,
                 docker_command: tuple[str, ...] = ("docker",), runner=run_command,
                 collect_resources: bool = False):
        if build_timeout_s < 1 or commit_timeout_s < 1 or not docker_command:
            raise ValueError("构建/保存超时与 Docker 命令必须有效")
        self.public_case = Path(public_case).resolve()
        self.private_dir = Path(private_meta).resolve().parent
        self.meta = json.loads(Path(private_meta).read_text(encoding="utf-8"))
        self.logs_root = Path(logs_root).resolve()
        self.run_id = _identifier(run_id)
        self.build_timeout_s = build_timeout_s
        self.commit_timeout_s = commit_timeout_s
        self.docker_command = docker_command
        self.runner = runner
        self.collect_resources = collect_resources

    def load_case(self) -> CaseInput:
        raw = json.loads(self.public_case.read_text(encoding="utf-8"))
        allowed = {"schema_version", "case_id", "base_commit", "description", "snapshot_ref",
                   "lang", "sanitizer", "work_dir", "observation_refs", "baseline_reproduced"}
        if set(raw) - allowed:
            raise ValueError("公开案例包含未允许字段（可能泄露私有评测数据）")
        _identifier(raw["case_id"])
        serialized = json.dumps(raw)
        if re.search(r"CVE-\d{4}-\d+|/commit/[0-9a-f]{7,40}", serialized, re.I):
            raise ValueError("公开案例仍含 CVE 或修复提交链接")
        snapshot = Path(raw["snapshot_ref"])
        if not snapshot.is_absolute():
            snapshot = self.public_case.parent / snapshot
        snapshot = snapshot.resolve()
        public_dir = self.public_case.parent.resolve()
        if not snapshot.is_dir() or not snapshot.is_relative_to(public_dir):
            raise ValueError("源码快照必须位于公开案例目录内")
        for path in snapshot.rglob("*"):
            if path.is_symlink() or path.name in {".git", "gold.diff", "oracles"}:
                raise ValueError("公开快照含历史、私有资产或符号链接")
        for item in raw.get("observation_refs", []):
            observation = (public_dir / item["artifact_ref"]).resolve()
            if not observation.is_relative_to(public_dir) or not observation.is_file():
                raise ValueError("基线观测必须位于公开目录内")
        return CaseInput(
            case_id=raw["case_id"], base_commit=raw["base_commit"],
            description=raw["description"], snapshot_ref=str(snapshot),
            lang=raw.get("lang", "c"), sanitizer=raw.get("sanitizer", "address"),
            work_dir=raw["work_dir"],
            observation_refs=tuple(EvidenceRef(**item) for item in raw.get("observation_refs", [])),
            baseline_reproduced=raw.get("baseline_reproduced"), source="",
        )

    def _control(self, args: list[str], log: Path, timeout: int = 30) -> CommandResult:
        return self.runner([*self.docker_command, *args], log, timeout)

    def setup(self, case_ref: str, *, patch_id: str, attempt: int,
              scope: str = "development") -> EnvResult:
        if scope not in {"development", "final"} or attempt < 1:
            raise ValueError("非法执行范围或候选编号")
        case = self.load_case()
        if case_ref != case.case_id:
            raise ValueError("案例不匹配")
        if (case.base_commit, case.work_dir) != (self.meta.get("base_commit"), self.meta.get("work_dir")):
            raise ValueError("公开案例与私有执行元数据不匹配")
        _identifier(patch_id)
        if not case.work_dir.startswith("/") or ".." in case.work_dir.split("/"):
            raise ValueError("容器 work_dir 必须是绝对路径")
        log_dir = self.logs_root / self.run_id / case.case_id / f"attempt-{attempt:02d}-{uuid4().hex[:8]}"
        log_dir.mkdir(parents=True)
        env = EnvResult(f"vfl-{uuid4().hex}", patch_id, case.work_dir, log_dir, scope)
        try:
            image = self.meta["image_tag"]
            if not isinstance(image, str) or not image or image.startswith("-"):
                raise ValueError("非法镜像标识")
            create = self._control([
                "create", "--name", env.container, "--network", "none", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "256",
                "--entrypoint", "/bin/sh", image, "-c", "while :; do sleep 3600; done",
            ], log_dir / "container-create.log")
            if create.returncode != 0 or create.timed_out:
                raise _SetupError("Docker container create failed", log_dir / "container-create.log")
            start = self._control(["start", env.container], log_dir / "container-start.log")
            if start.returncode != 0 or start.timed_out:
                raise _SetupError("Docker container start failed", log_dir / "container-start.log")
        except (OSError, KeyError, ValueError):
            self.cleanup(env)
            raise
        return env

    def cleanup(self, env: EnvResult) -> CommandResult:
        return self._control(["rm", "-f", env.container], env.log_dir / "container-cleanup.log")

    def _record(self, env, stage, check_id, result, log, duration_ms):
        # Scan the complete log; sanitizers can occur long before its tail.
        tail: list[str] = []
        sanitizer_lines: list[str] = []
        sanitizer = missing = infra = False
        with log.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                tail = (tail + [line[:2048]])[-20:]
                missing |= "VULNFIXLOOP_MISSING_POC" in line
                infra |= bool(re.match(r"(?:Error response from daemon:|Cannot connect to the Docker daemon|error during connect)", line, re.I))
                if _SANITIZER.search(line):
                    sanitizer = True
                if sanitizer and len(sanitizer_lines) < 15:
                    sanitizer_lines.append(line[:2048])
        code = result.returncode
        if code is None or code in {125, 126, 127} or infra:
            status, reason, code = "error", "infra_error", None
        elif result.timed_out or code in {124, 137}:
            status, reason = "timeout", "timeout"
        elif missing:
            status, reason, code = "error", "missing_observation", None
        elif sanitizer and stage in {"repro", "functional", "variant"}:
            status, reason = "error", "sanitizer_triggered"
        elif code != 0:
            status, reason = "error", {"apply": "apply_failed", "build": "build_failed"}.get(stage, "test_failed")
        else:
            status, reason = "ok", "none"
        detail = _detail("".join(sanitizer_lines or tail), env.scope)
        return ExecutionRecord(env.patch_id, stage, status, reason, check_id, code,
                               duration_ms, log.relative_to(self.logs_root).as_posix(), detail)

    def _execute(self, env, stage, check_id, command, timeout_s):
        _identifier(check_id)
        log = env.log_dir / f"{stage}-{check_id}.log"
        started = time.monotonic()
        result = self._control(["exec", "-w", env.work_dir, env.container,
                                "/bin/sh", "-lc", command], log, timeout_s)
        if result.timed_out:
            # Killing the Docker client alone would leave exec/build running.
            self._control(["kill", env.container], env.log_dir / f"{stage}-deadline-kill.log")
        duration_ms = int((time.monotonic() - started) * 1000)
        if self.collect_resources:
            # Kernel high-water mark is cumulative for this fresh candidate container.
            # Metrics never change the process result or the public data contract.
            self._control(["exec", env.container, "/bin/sh", "-c",
                           "cat /sys/fs/cgroup/memory.peak 2>/dev/null; "
                           "cat /sys/fs/cgroup/memory.events 2>/dev/null"],
                          env.log_dir / f"resource-{stage}-{check_id}-memory.log")
            self._control(["inspect", "--size", env.container],
                          env.log_dir / f"resource-{stage}-{check_id}-inspect.json")
        return self._record(env, stage, check_id, result, log, duration_ms)

    def _copy(self, env, source, destination, stage, check_id):
        log = env.log_dir / f"{stage}-{_identifier(check_id)}-copy.log"
        started = time.monotonic()
        result = self._control(["cp", str(source), f"{env.container}:{destination}"], log)
        if result.returncode == 0 and not result.timed_out:
            return None
        detail = _detail(log.read_bytes()[-2048:].decode("utf-8", errors="replace"), env.scope)
        return ExecutionRecord(env.patch_id, stage, "error", "infra_error", check_id,
                               None, int((time.monotonic()-started)*1000),
                               log.relative_to(self.logs_root).as_posix(), detail)

    def apply_patch(self, env: EnvResult, patch_diff: str) -> ExecutionRecord:
        started = time.monotonic()
        patch = env.log_dir / "model_patch.diff"
        patch.write_bytes(patch_diff.replace("\r\n", "\n").encode("utf-8"))
        failure = self._copy(env, patch, "/testcase/model_patch.diff", "apply", "git-apply")
        if failure:
            return failure
        # Empty diffs are allowed for the offline G0 negative control.
        record = self._execute(env, "apply", "git-apply",
                               "secb patch" if patch_diff.strip() else ":", 30)
        return replace(record, duration_ms=int((time.monotonic()-started)*1000))

    def build_project(self, env: EnvResult) -> ExecutionRecord:
        return self._execute(env, "build", "secb-build", "secb build", self.build_timeout_s)

    def run_input(self, env: EnvResult, stage: str, input_path: str | None,
                  check_id: str, timeout_s: int = 10) -> ExecutionRecord:
        if stage not in {"repro", "functional", "variant"} or timeout_s < 1:
            raise ValueError("非法执行阶段或超时")
        if env.scope == "development" and (stage == "variant" or input_path is not None):
            raise ValueError("开发期禁止留出变体和 R1 输入")
        if stage == "functional" and input_path is None:
            commands = self.meta.get("functional_checks", {})
            exit_ok = self.meta.get("functional_exit_ok", {})
            if check_id not in commands:
                command = "echo VULNFIXLOOP_MISSING_POC; exit 66"
            else:
                command = f"timeout {timeout_s} /bin/sh -lc {shlex.quote(commands[check_id])}"
                # 部分 CLI 的 -h/usage 以退出码 1 结束（如 faad2）；评测配置可声明
                # 该检查允许的退出码集合，sanitizer/崩溃仍会照常被日志扫描捕获。
                allowed = sorted({int(code) for code in exit_ok.get(check_id, [0])})
                if allowed and allowed != [0]:
                    pattern = "|".join(str(code) for code in allowed)
                    command = (
                        f"{command}; rc=$?; case $rc in {pattern}) exit 0;; *) exit $rc;; esac"
                    )
        else:
            poc = self.meta.get("poc_path_in_image", "")
            if not poc.startswith("/testcase/") or ".." in poc.split("/"):
                command = "echo VULNFIXLOOP_MISSING_POC; exit 66"
            else:
                if input_path is not None:
                    if not Path(input_path).is_file():
                        raise ValueError("评测输入文件不存在")
                    failure = self._copy(env, input_path, poc, stage, check_id)
                    if failure:
                        return failure
                command = (f"test -f {shlex.quote(poc)} || "
                           "{ echo VULNFIXLOOP_MISSING_POC; exit 66; }; "
                           f"timeout {timeout_s} secb repro")
        return self._execute(env, stage, check_id, command, timeout_s + 5)

    def check_candidate(self, case: CaseInput, candidate: PatchCandidate,
                        attempt: int) -> tuple[ExecutionRecord, ...]:
        if (candidate.case_id, candidate.base_commit) != (case.case_id, case.base_commit):
            raise ValueError("候选补丁与案例基线不匹配")
        if case != self.load_case():
            raise ValueError("案例不属于本 Harness 的公开视图")
        setup_started = time.monotonic()
        try:
            env = self.setup(case.case_id, patch_id=candidate.patch_id, attempt=attempt)
        except OSError as exc:
            # setup writes control logs even when Docker is unavailable.
            if isinstance(exc, _SetupError):
                failure_log = exc.log
                detail = failure_log.read_bytes()[-2048:].decode("utf-8", errors="ignore")
            else:
                failure_log = self.logs_root / self.run_id / case.case_id / f"setup-error-{uuid4().hex}.log"
                failure_log.parent.mkdir(parents=True, exist_ok=True)
                failure_log.write_text(str(exc), encoding="utf-8")
                detail = str(exc).encode("utf-8")[:2048].decode("utf-8", errors="ignore")
            return (ExecutionRecord(candidate.patch_id, "apply", "error", "infra_error",
                                    "container-setup", None, int((time.monotonic()-setup_started)*1000),
                                    failure_log.relative_to(self.logs_root).as_posix(), _detail(detail)),)
        records = []
        setup_duration_ms = int((time.monotonic()-setup_started)*1000)
        try:
            for execute in (lambda: self.apply_patch(env, candidate.diff),
                            lambda: self.build_project(env),
                            lambda: self.run_input(env, "repro", None, "orig-poc")):
                record = execute()
                if record.stage == "apply":
                    record = replace(record, duration_ms=record.duration_ms + setup_duration_ms)
                records.append(record)
                if record.status != "ok":
                    break
            else:
                checks = self.meta.get("functional_checks", {})
                for check_id in checks or {"r0-unconfigured": ""}:
                    records.append(self.run_input(env, "functional", None, check_id))
                    if records[-1].status == "timeout":
                        break
        finally:
            cleanup = self.cleanup(env)
            if cleanup.returncode != 0 or cleanup.timed_out:
                records.append(ExecutionRecord(
                    candidate.patch_id, "functional", "error", "infra_error", "container-cleanup",
                    None, 0, (env.log_dir / "container-cleanup.log").relative_to(self.logs_root).as_posix(),
                    "容器清理失败，需人工核对残留容器",
                ))
        return tuple(records)

    def build_gold_image(self, image_tag: str) -> tuple[ExecutionRecord, ...]:
        """Offline-only preparation: compile/verify gold once, then commit it."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:-]*:gold", image_tag):
            raise ValueError("黄金镜像必须使用明确的 :gold 标签")
        case = self.load_case()
        diff = (self.private_dir / "gold.diff").read_text(encoding="utf-8")
        if not diff.strip():
            raise ValueError("参考补丁为空")
        candidate = PatchCandidate(case.case_id, case.base_commit, 1, diff)
        env = self.setup(case.case_id, patch_id=candidate.patch_id, attempt=1, scope="final")
        records = []
        try:
            for execute in (lambda: self.apply_patch(env, diff),
                            lambda: self.build_project(env),
                            lambda: self.run_input(env, "repro", None, "orig-poc")):
                records.append(execute())
                if records[-1].status != "ok":
                    break
            else:
                log = env.log_dir / "build-gold-image-commit.log"
                started = time.monotonic()
                # Committing the whole build diff is storage-bound: the first
                # real run needed more than 120 s on the NTFS-backed ext4 store.
                result = self._control(["commit", env.container, image_tag], log,
                                       self.commit_timeout_s)
                records.append(self._record(env, "build", "gold-image-commit", result, log,
                                            int((time.monotonic()-started)*1000)))
        finally:
            cleanup = self.cleanup(env)
            if cleanup.returncode != 0 or cleanup.timed_out:
                raise OSError(f"黄金准备容器清理失败: {env.container}")
        return tuple(records)


@dataclass(frozen=True)
class MockHarness:
    fixture: dict
    scenario: str

    @classmethod
    def from_file(cls, path: Path, scenario: str) -> "MockHarness":
        fixture = json.loads(path.read_text(encoding="utf-8"))
        if scenario not in fixture["scenarios"]:
            raise ValueError("未知模拟场景")
        scenario_data = fixture["scenarios"][scenario]
        if scenario_data.get("baseline_reproduced", True) and not scenario_data.get("rounds"):
            raise ValueError("模拟场景缺少执行记录")
        return cls(fixture, scenario)

    def load_case(self) -> CaseInput:
        case = self.fixture["case"]
        scenario = self.fixture["scenarios"][self.scenario]
        raw_observations = scenario.get("observation_refs", case.get("observation_refs", []))
        observations = tuple(EvidenceRef(**item) for item in raw_observations)
        return CaseInput(
            case_id=case["case_id"],
            base_commit=case["base_commit"],
            description=case["description"],
            snapshot_ref=case["snapshot_ref"],
            lang=case.get("lang", "python"),
            sanitizer=case.get("sanitizer", "none"),
            work_dir=case.get("work_dir", ""),
            observation_refs=observations,
            baseline_reproduced=scenario.get(
                "baseline_reproduced", case.get("baseline_reproduced", True)
            ),
            source=case.get("source", ""),
        )

    def check_candidate(
        self, case: CaseInput, candidate: PatchCandidate, attempt: int
    ) -> tuple[ExecutionRecord, ...]:
        if (candidate.case_id, candidate.base_commit) != (case.case_id, case.base_commit):
            raise ValueError("候选补丁与案例基线不匹配")
        rounds = self.fixture["scenarios"][self.scenario]["rounds"]
        round_index = min(attempt - 1, len(rounds) - 1)
        raw_records = rounds[round_index]
        records = []
        for idx, item in enumerate(raw_records):
            records.append(
                ExecutionRecord(
                    patch_id=candidate.patch_id,
                    stage=item["stage"],
                    status=item["status"],
                    reason_code=item["reason_code"],
                    check_id=item["check_id"],
                    returncode=item["returncode"],
                    duration_ms=item["duration_ms"],
                    log_ref=(
                        f"config-theme.json#/scenarios/{self.scenario}"
                        f"/rounds/{round_index}/{idx}"
                    ),
                    detail=item["detail"],
                )
            )
        return tuple(records)
