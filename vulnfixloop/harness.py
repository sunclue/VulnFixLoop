import json
from dataclasses import dataclass
from pathlib import Path

from .contracts import CaseInput, ExecutionRecord, PatchCandidate


@dataclass(frozen=True)
class MockHarness:
    fixture: dict
    scenario: str

    @classmethod
    def from_file(cls, path: Path, scenario: str) -> "MockHarness":
        fixture = json.loads(path.read_text(encoding="utf-8"))
        if scenario not in fixture["scenarios"]:
            raise ValueError("未知模拟场景")
        if not fixture["scenarios"][scenario]["checks"]:
            raise ValueError("模拟场景缺少检查结果")
        return cls(fixture, scenario)

    def load_case(self) -> CaseInput:
        case = self.fixture["case"]
        scenario = self.fixture["scenarios"][self.scenario]
        return CaseInput(
            case_id=case["case_id"],
            base_commit=case["base_commit"],
            description=case["description"],
            source=case["source"],
            observations=tuple(scenario.get("observations", case["observations"])),
        )

    def check_candidate(
        self, case: CaseInput, candidate: PatchCandidate, attempt: int
    ) -> ExecutionRecord:
        if (candidate.case_id, candidate.base_commit) != (case.case_id, case.base_commit):
            raise ValueError("候选补丁与案例基线不匹配")
        checks = self.fixture["scenarios"][self.scenario]["checks"]
        index = min(attempt - 1, len(checks) - 1)
        check = checks[index]
        return ExecutionRecord(
            patch_id=candidate.patch_id,
            status=check["status"],
            check_id=check["check_id"],
            evidence_ref=f"config-theme.json#/scenarios/{self.scenario}/checks/{index}",
            detail=check["detail"],
        )
