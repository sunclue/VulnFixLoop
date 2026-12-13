"""Freeze the dev-pilot evaluation subset used by the reported experiments.

Example:
    PYTHONPATH=. python scripts/freeze-evaluation-set.py \
      --data-root /mnt/d/VulnFixLoopData/data-primary \
      --cases case-001 case-002 case-003 \
      --dataset-manifest /mnt/d/VulnFixLoopData/data-primary/private/dataset/11422e77.../manifest.json \
      --output /mnt/d/VulnFixLoopData/experiment-sets/dev-pilot-3-frozen.json
"""
import argparse
import json
import sys
from pathlib import Path

from vulnfixloop.freeze_set import build_manifest, write_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--cases", nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scope", default="dev-pilot")
    parser.add_argument("--dataset-manifest", type=Path)
    args = parser.parse_args()
    try:
        manifest = build_manifest(args.data_root, args.cases, scope=args.scope,
                                  dataset_manifest=args.dataset_manifest)
        write_manifest(manifest, args.output)
    except (ValueError, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"output": str(args.output), "cases": len(manifest["cases"]),
                      "frozen": True}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
