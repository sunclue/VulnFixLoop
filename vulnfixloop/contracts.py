from dataclasses import asdict, dataclass
from hashlib import sha256
import json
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
    max_loops: int = 30

    def __init__(
        self,
        max_loops: int | None = None,
        *,
        max_attempts: int | None = None,
    ) -> None:
        if max_loops is not None and max_attempts is not None and max_loops != max_attempts:
            raise ValueError("max_loops 与 max_attempts 不能同时指定不同值")
        resolved = 30 if (max_loops is None and max_attempts is None) else (
            max_loops if max_loops is not None else max_attempts
        )
        object.__setattr__(self, "max_loops", resolved)

    @property
    def max_attempts(self) -> int:
        return self.max_loops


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
class PublicRule:
    rule_id: str
    behavior: str
    paths: tuple[str, ...]
    source: Literal["existing", "spec", "baseline"]
    ref: str
    check_id: str = ""
    adapter: str = ""
    input_value: str = ""
    expected: str | None = None
    allow_padding: bool = False
    unavailable: str = ""


@dataclass(frozen=True)
class BehaviorRequirement:
    requirement_id: str
    description: str
    source: Literal["preserve", "public", "diff"]


@dataclass(frozen=True)
class RegressionTestCase:
    test_id: str
    requirement_ids: tuple[str, ...]
    evidence_refs: tuple[EvidenceRef, ...]
    adapter_id: str = ""
    input_value: str = ""
    expected_stdout: str | None = None


@dataclass(frozen=True)
class RegressionTestSuite:
    case_id: str
    base_commit: str
    suite_version: int
    root_cause_version: int
    static_ids: tuple[str, ...]
    requirements: tuple[BehaviorRequirement, ...]
    tests: tuple[RegressionTestCase, ...]
    parent_suite_id: str | None = None

    @property
    def suite_id(self) -> str:
        content = (
            self.case_id, self.base_commit, self.static_ids,
            [asdict(item) for item in self.requirements],
            [asdict(item) for item in self.tests],
        )
        return sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()

    @property
    def uncovered_requirements(self) -> tuple[str, ...]:
        covered = {key for test in self.tests for key in test.requirement_ids}
        return tuple(item.requirement_id for item in self.requirements if item.requirement_id not in covered)

    @property
    def planned_ids(self) -> tuple[str, ...]:
        return self.static_ids + tuple(test.test_id for test in self.tests if test.adapter_id)


@dataclass(frozen=True)
class RegressionPlanReport:
    phase: Literal["base", "incremental"]
    patch_id: str | None
    suite: RegressionTestSuite
    added: tuple[str, ...]
    reused: tuple[str, ...]
    rejected: tuple[str, ...]
    requests: int
    usage: Usage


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
    stdout_sha256: str | None = None


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    stage: ExecutionStage
    result: CheckStatus
    evidence_refs: tuple[EvidenceRef, ...]
    detail: str


@dataclass(frozen=True)
class RegressionCoverage:
    suite_id: str
    suite_version: int
    planned: tuple[str, ...]
    missing: tuple[str, ...]
    duplicates: tuple[str, ...]
    unexpected: tuple[str, ...]
    uncovered: tuple[str, ...]
    requirement_coverage: float | None
    execution_coverage: float | None
    pass_rate: float | None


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
    reviewer_status: Literal["skipped", "completed", "degraded"] = "skipped"
    reviewer_usage: Usage = Usage()
    regression_coverage: RegressionCoverage | None = None
