"""Audit prepared public case views for evaluation-side information leaks.

Example:
    PYTHONPATH=. python scripts/audit-public-view.py \
      --data-root /mnt/d/VulnFixLoopData/data-primary \
      --output /mnt/d/VulnFixLoopData/audit-public-view.json
"""
import argparse
import json
import sys
from pathlib import Path

from vulnfixloop.audit import audit_data_root


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = audit_data_root(args.data_root)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(json.dumps({"ok": report["ok"], "cases": report["case_count"],
                      "issues": [issue for case in report["cases"] for issue in case["issues"]]},
                     ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
