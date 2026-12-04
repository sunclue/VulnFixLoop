from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

SCHEMA_VERSION = 1

FailureType = Literal["none", "candidate_failed", "root_cause_conflict", "infra_error"]
RunStatus = Literal["passed", "needs_evidence", "inconclusive", "budget_exhausted"]


@dataclass(frozen=True)
class CaseInput:
    case_id: str
    base_commit: str
    description: str
    source: str
    observations: tuple[str, ...]


@dataclass(frozen=True)
class RootCauseReport:
    case_id: str
    base_commit: str
    version: int
    status: Literal["ready", "needs_evidence"]
    claim: str
    evidence_refs: tuple[str, ...]
    repair_targets: tuple[str, ...]
    preserve: tuple[str, ...]


@dataclass(frozen=True)
class PatchCandidate:
    case_id: str
    base_commit: str
    root_cause_version: int
    diff: str

    @property
    def patch_id(self) -> str:
        payload = f"{self.case_id}\0{self.base_commit}\0{self.diff}"
        return sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ExecutionRecord:
    patch_id: str
    status: Literal["passed", "regression", "conflict", "error"]
    check_id: str
    evidence_ref: str
    detail: str


@dataclass(frozen=True)
class VerifyReport:
    case_id: str
    patch_id: str
    failure_type: FailureType
    check_id: str
    evidence_refs: tuple[str, ...]
    detail: str
