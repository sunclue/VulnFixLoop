"""Run the paired public-snapshot diagnosis check with the configured live model.

From the repository root: python -m tests.diagnosis_pair
"""
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from vulnfixloop.contracts import Budget, CaseInput, EvidenceRef
from vulnfixloop.diagnosis import analyze
from vulnfixloop.llm import LLMConfig, OpenAICompatibleClient
from vulnfixloop.observability import MemoryTracer


def build_case(root, include_contract):
    files = {
        "command.c": '#include "api.h"\nint dispatch(int n) {\n    return display_count(n);\n}\n',
        "display.c": '#include "api.h"\nint display_count(int n) {\n    return n == 0 ? FLAG : n;\n}\n',
        "api.h": "enum { FLAG = -1 };\nint display_count(int n);\nint dispatch(int n);\n",
    }
    if include_contract:
        files["behavior.txt"] = (
            "At the command interface, a count of zero requests one item. "
            "Direct display clients use zero as a sentinel and require FLAG. "
            "Positive counts pass through both interfaces unchanged.\n"
        )
    digest = sha256()
    for name, content in sorted(files.items()):
        (root / name).write_bytes(content.encode())
        digest.update((name + "\0" + content + "\0").encode())
    observation = EvidenceRef("obs", "observation", "public-run", "line 1",
                              "dispatch(0) returned FLAG; recorded at display.c:3")
    return CaseInput("count-interface", digest.hexdigest(), "Investigate a reported disagreement "
                     "about zero counts at the command and display interfaces. Identify the "
                     "responsible layer and the expected behavior if the evidence permits.",
                     str(root), observation_refs=(observation,))


def main():
    config = LLMConfig.from_env()
    if not config.api_key or not os.environ.get("VULNFIXLOOP_MODEL"):
        raise SystemExit("Configure the evaluation API key, endpoint and explicit model ID first.")
    for include_contract in (True, False):
        with TemporaryDirectory() as tmp:
            case = build_case(Path(tmp), include_contract)
            tracer = MemoryTracer()
            report = analyze(case, None, 1, Budget(),
                             client=OpenAICompatibleClient(config, tracer=tracer))
            # Only the evaluator knows which condition is running.
            if include_contract:
                screen = report.status == "ready" and {
                    target.partition(":")[0] for target in report.repair_targets
                } == {"command.c"} and any(ref.locator.startswith("behavior.txt:") for ref in report.evidence_refs)
            else:
                screen = report.status == "needs_evidence" and bool(report.open_questions)
            metrics = next(e["output"] for e in tracer.events if e["name"] == "diagnosis.metrics")
            print(json.dumps({"model": config.model, "contract_present": include_contract,
                              "structural_checks_pass": screen, "metrics": metrics,
                              "report": asdict(report)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
