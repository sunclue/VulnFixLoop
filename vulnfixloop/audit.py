"""Static audit of prepared public case views (eval-side isolation red line).

Checks ``data/public/<case_id>/`` before any experiment:
  * ``case.json`` only carries the whitelisted public fields,
  * no CVE id or upstream fix-commit link appears in generated public artifacts,
  * no ``.git`` / ``gold.diff`` / ``oracles`` file anywhere under the public case,
  * the snapshot and every observation reference stay inside the public case dir.

This complements the runtime checks in :class:`vulnfixloop.harness.DockerHarness`
and can be run over a whole data root as a release gate.
"""
import json
import re
from pathlib import Path

ALLOWED_CASE_KEYS = {
    "schema_version", "case_id", "base_commit", "description", "snapshot_ref",
    "lang", "sanitizer", "work_dir", "observation_refs", "baseline_reproduced",
}
LEAK_PATTERNS = (
    re.compile(r"CVE-\d{4}-\d+", re.I),
    re.compile(r"/commit/[0-9a-f]{7,40}", re.I),
)
FORBIDDEN_NAMES = {".git", "gold.diff", "oracles"}
TEXT_SUFFIXES = {".json", ".log", ".txt", ".md", ".yaml", ".yml", ""}


def _read_text(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > 2 * 1024 * 1024:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _leaks(text: str) -> list[str]:
    found = []
    for pattern in LEAK_PATTERNS:
        found.extend(match.group(0) for match in pattern.finditer(text))
    return sorted(set(found))


def audit_case(public_dir: Path) -> dict:
    issues: list[str] = []
    public_dir = Path(public_dir).resolve()
    case_path = public_dir / "case.json"
    if not case_path.is_file():
        return {"case_id": public_dir.name, "ok": False,
                "issues": ["missing case.json"], "files": 0}
    try:
        case = json.loads(case_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return {"case_id": public_dir.name, "ok": False,
                "issues": [f"invalid case.json: {exc}"], "files": 0}
    extra = set(case) - ALLOWED_CASE_KEYS
    if extra:
        issues.append(f"case.json has non-public fields: {sorted(extra)}")
    for leak in _leaks(json.dumps(case, ensure_ascii=False)):
        issues.append(f"case.json leaks {leak}")

    snapshot = Path(case.get("snapshot_ref", ""))
    if not snapshot.is_absolute():
        snapshot = public_dir / snapshot
    snapshot = snapshot.resolve()
    if not snapshot.is_relative_to(public_dir):
        issues.append(f"snapshot_ref escapes public dir: {case.get('snapshot_ref')}")
    for item in case.get("observation_refs", []):
        artifact = Path(item.get("artifact_ref", ""))
        target = (public_dir / artifact).resolve()
        if not target.is_relative_to(public_dir):
            issues.append(f"observation ref escapes public dir: {artifact}")

    files = 0
    for path in public_dir.rglob("*"):
        if not path.is_file():
            continue
        files += 1
        rel = path.relative_to(public_dir).as_posix()
        if path.name in FORBIDDEN_NAMES or any(part in FORBIDDEN_NAMES for part in path.parts):
            issues.append(f"forbidden public artifact: {rel}")
            continue
        # Only generated case artifacts are content-scanned; source snapshots may
        # legitimately mention unrelated CVEs.
        generated = rel == "case.json" or rel.startswith("observations/")
        if generated and (path.suffix.lower() in TEXT_SUFFIXES or path.suffix == ""):
            text = _read_text(path)
            if text is not None:
                for leak in _leaks(text):
                    issues.append(f"{rel} leaks {leak}")
    return {"case_id": case.get("case_id", public_dir.name), "ok": not issues,
            "issues": issues, "files": files}


def audit_data_root(data_root: Path) -> dict:
    public_root = Path(data_root) / "public"
    if not public_root.is_dir():
        raise ValueError(f"public data dir missing: {public_root}")
    cases = [audit_case(path) for path in sorted(public_root.iterdir()) if path.is_dir()]
    return {"data_root": str(Path(data_root).resolve()), "case_count": len(cases),
            "cases": cases, "ok": bool(cases) and all(case["ok"] for case in cases)}
