import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vulnfixloop.secbench_data import fetch_dataset
from vulnfixloop.secbench_sample import PROJECTS, sample


class DatasetTest(unittest.TestCase):
    def test_download_pins_revision_and_records_hashes(self):
        revision = "a" * 40
        urls = []
        def urlopen(url, timeout):
            urls.append(url)
            if "/api/" in url:
                return io.BytesIO(json.dumps({"sha": revision}).encode())
            return io.BytesIO(json.dumps({"instance_id": url.rsplit("/", 1)[-1]}).encode())
        with TemporaryDirectory() as temp, patch("urllib.request.urlopen", urlopen):
            rows, destination = fetch_dataset(Path(temp))
            manifest = json.loads((destination / "manifest.json").read_text())
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(f"/resolve/{revision}/" in url for url in urls[1:]))
            self.assertEqual(manifest["revision"], revision)
            self.assertTrue(all(len(item["sha256"]) == 64 for item in manifest["files"]))

    def test_invalid_revision_rejected_before_download(self):
        with TemporaryDirectory() as temp, patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"sha":"../bad"}')):
            with self.assertRaises(ValueError):
                fetch_dataset(Path(temp))

    def test_sampling_is_reproducible_and_balanced_but_not_claimed_evaluable(self):
        rows = [{"project_name": p, "instance_id": f"{p}-{n}", "base_commit": "abc"}
                for p in PROJECTS for n in range(12)]
        result = sample(rows)
        self.assertEqual(result, sample(list(reversed(rows))))
        self.assertEqual(len({r["instance_id"] for r in result["entries"]}), 50)
        self.assertFalse(result["evaluation_frozen"])
        self.assertTrue(all(r["g0_status"] == "not_run" for r in result["entries"]))
        for project in PROJECTS:
            entries = [e for e in result["entries"] if e["project"] == project]
            self.assertEqual([e["planned_split"] for e in entries].count("dev"), 2)
            self.assertEqual([e["planned_split"] for e in entries].count("test"), 4)
            self.assertEqual([e["planned_split"] for e in entries].count("reserve"), 4)


if __name__ == "__main__":
    unittest.main()
