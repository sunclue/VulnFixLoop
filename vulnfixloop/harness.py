import json
from dataclasses import dataclass
from pathlib import Path

from .contracts import CaseInput, EvidenceRef, ExecutionRecord, PatchCandidate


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
