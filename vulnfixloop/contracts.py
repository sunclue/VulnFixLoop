from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

SCHEMA_VERSION = 1

ExecutionStage = Literal["apply", "build", "repro", "functional", "variant"]
ExecutionStatus = Literal["ok", "error", "timeout"]
ReasonCode = Literal[
    "none",
    "apply_failed",
    "build_failed",
    "sanitizer_triggered",
    "test_failed",
    "root_cause_mismatch",
    "infra_error",
    "missing_observation",
    "timeout",
]
EvidenceKind = Literal["source", "observation", "spec", "history", "execution"]
SecurityVerdict = Literal["repro", "blocked", "inconclusive"]
RegressionStatus = Literal["pass", "fail", "inconclusive"]
VerifyScope = Literal["development", "final"]
CheckStatus = Literal["pass", "fail", "inconclusive"]
FailureType = Literal["none", "candidate_failed", "root_cause_conflict", "infra_error"]
RunStatus = Literal[
    "passed",
    "needs_evidence",
    "not_reproducible",
    "inconclusive",
    "budget_exhausted",
]


@dataclass(frozen=True)
class EvidenceRef:
    evidence_id: str
    kind: EvidenceKind
    artifact_ref: str
    locator: str
    summary: str


@dataclass(frozen=True)
class Budget:
    max_attempts: int = 3
    max_tool_calls: int = 15
    max_duration_ms: int = 600_000


@dataclass(frozen=True)
class Usage:
    tool_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    duration_ms: int = 0

    def add(self, other: "Usage") -> "Usage":
        return Usage(
            tool_calls=self.tool_calls + other.tool_calls,
            prompt_tokens=self.prompt_tokens + other.prompt_tokens,
            completion_tokens=self.completion_tokens + other.completion_tokens,
            duration_ms=self.duration_ms + other.duration_ms,
        )


class CandidateGenerationError(RuntimeError):
    """补丁生成在本地重试/预算内无法产出可用候选。

    异常携带已经消耗的 Usage，编排器据此记账并结束本轮运行，
    而不是让整个轨迹因未捕获异常丢失。
    """

    def __init__(self, message: str, *, errors: tuple[str, ...] = (), usage: Usage = Usage()):
        super().__init__(message)
        self.errors = errors
        self.usage = usage


@dataclass(frozen=True)
class CaseInput:
    case_id: str
    base_commit: str
    description: str
    snapshot_ref: str
    lang: str = "c"
    sanitizer: str = "address"
    work_dir: str = ""
    observation_refs: tuple[EvidenceRef, ...] = ()
    baseline_reproduced: bool | None = True
    source: str = ""


@dataclass(frozen=True)
class RootCauseReport:
    case_id: str
    base_commit: str
    version: int
    status: Literal["ready", "needs_evidence"]
    claim: str
    evidence_refs: tuple[EvidenceRef, ...]
    repair_targets: tuple[str, ...]
    preserve: tuple[str, ...]
    alternatives: tuple[str, ...] = ()
    open_questions: tuple[str, ...] = ()
    usage: Usage = Usage()


@dataclass(frozen=True)
class PatchCandidate:
    case_id: str
    base_commit: str
    root_cause_version: int
    diff: str
    usage: Usage = Usage()

    @property
    def patch_id(self) -> str:
        normalized_diff = self.diff.replace("\r\n", "\n")
        payload = f"{self.case_id}\0{self.base_commit}\0{normalized_diff}"
        return sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ExecutionRecord:
    patch_id: str
    stage: ExecutionStage
    status: ExecutionStatus
    reason_code: ReasonCode
    check_id: str
    returncode: int | None
    duration_ms: int
    log_ref: str
    detail: str


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    stage: ExecutionStage
    result: CheckStatus
    evidence_refs: tuple[EvidenceRef, ...]
    detail: str


@dataclass(frozen=True)
class VerifyReport:
    case_id: str
    patch_id: str
    scope: VerifyScope
    security_verdict: SecurityVerdict
    regression_status: RegressionStatus
    failure_type: FailureType
    checks: tuple[CheckResult, ...]
    detail: str
