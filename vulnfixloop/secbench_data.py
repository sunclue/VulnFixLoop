"""Download and pin the official SEC-Bench JSONL; keep raw rows private."""
import argparse
import hashlib
import json
import urllib.request
from pathlib import Path


def fetch_dataset(private_root: Path) -> tuple[list[dict], Path]:
    endpoint = "https://huggingface.co"
    with urllib.request.urlopen(f"{endpoint}/api/datasets/SEC-bench/SEC-bench", timeout=60) as response:
        info = json.load(response)
    revision = info["sha"]
    if len(revision) != 40 or any(c not in "0123456789abcdef" for c in revision):
        raise ValueError("Invalid dataset revision")
    destination = private_root.resolve() / "dataset" / revision
    destination.mkdir(parents=True, exist_ok=True)
    rows, files = [], []
    for split in ("cve", "oss"):
        name = f"eval-{split}.jsonl"
        url = f"{endpoint}/datasets/SEC-bench/SEC-bench/resolve/{revision}/data/{name}"
        target = destination / name
        if not target.exists():
            with urllib.request.urlopen(url, timeout=120) as response:
                payload = response.read(32 * 1024 * 1024 + 1)
            if len(payload) > 32 * 1024 * 1024:
                raise ValueError("Unexpectedly large metadata shard")
            parsed = [json.loads(line) for line in payload.splitlines() if line.strip()]
            if not parsed or any("instance_id" not in row for row in parsed):
                raise ValueError("Invalid metadata shard")
            target.write_bytes(payload)
        payload = target.read_bytes()
        shard = [json.loads(line) for line in payload.splitlines() if line.strip()]
        rows.extend(shard)
        files.append({"file": name, "url": url, "rows": len(shard),
                      "sha256": hashlib.sha256(payload).hexdigest()})
    ids = [row["instance_id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate dataset instances")
    manifest = {"dataset": "SEC-bench/SEC-bench", "revision": revision,
                "total": len(rows), "files": files}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return rows, destination


def main():
    from collections import Counter
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-root", type=Path, required=True)
    args = parser.parse_args()
    rows, destination = fetch_dataset(args.private_root)
    print(json.dumps({"path": str(destination), "rows": len(rows),
                      "projects": dict(Counter(row["project_name"] for row in rows))}, indent=2))


if __name__ == "__main__":
    main()
