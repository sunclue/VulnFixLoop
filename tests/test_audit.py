import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.audit import audit_data_root


def make_case(root: Path, case_id: str = "case-001"):
    public = root / "public" / case_id
    (public / "repo").mkdir(parents=True)
    (public / "repo" / "parse.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    (public / "observations").mkdir()
    (public / "observations" / "baseline_san.log").write_text(
        "ERROR: AddressSanitizer: heap-buffer-overflow\n", encoding="utf-8")
    (public / "case.json").write_text(json.dumps({
        "schema_version": 1,
        "case_id": case_id,
        "base_commit": "abc123",
        "description": "Bounds check is missing.",
        "snapshot_ref": "repo",
        "lang": "c",
        "sanitizer": "address",
        "work_dir": "/src/demo",
        "observation_refs": [{
            "evidence_id": "baseline", "kind": "observation",
            "artifact_ref": "observations/baseline_san.log",
            "locator": "sanitizer", "summary": "baseline run",
        }],
        "baseline_reproduced": True,
    }), encoding="utf-8")
    return public


class AuditTest(unittest.TestCase):
    def test_clean_public_view_passes(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            make_case(root)
            report = audit_data_root(root)
            self.assertTrue(report["ok"])
            self.assertEqual(report["case_count"], 1)

    def test_gold_artifact_in_public_detected(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            public = make_case(root)
            (public / "gold.diff").write_text("diff --git a/x b/x\n", encoding="utf-8")
            report = audit_data_root(root)
            self.assertFalse(report["ok"])
            self.assertTrue(any("gold.diff" in issue
                                for issue in report["cases"][0]["issues"]))

    def test_cve_leak_and_private_observation_detected(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            public = make_case(root)
            case = json.loads((public / "case.json").read_text(encoding="utf-8"))
            case["description"] = "Fix CVE-2020-1234"
            case["observation_refs"][0]["artifact_ref"] = "../../private/case-001/meta.json"
            (public / "case.json").write_text(json.dumps(case), encoding="utf-8")
            report = audit_data_root(root)
            self.assertFalse(report["ok"])
            issues = " ".join(report["cases"][0]["issues"])
            self.assertIn("CVE-2020-1234", issues)
            self.assertIn("observation ref escapes", issues)


if __name__ == "__main__":
    unittest.main()
