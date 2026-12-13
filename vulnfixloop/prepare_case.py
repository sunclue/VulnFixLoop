"""Offline conversion of a SEC-Bench metadata row and an exported source snapshot.

No model, Docker daemon, HuggingFace dependency or network access is needed here.
The caller provides a source tree exported from the pinned vulnerability image.
"""
import argparse
import json
import re
import shutil
from dataclasses import asdict
from pathlib import Path

from .contracts import CaseInput, EvidenceRef, SCHEMA_VERSION
from .harness import _identifier


def _redact(text: str, case_id: str) -> str:
    text = re.sub(r"```.*?```", "[code omitted]", text, flags=re.S)
    text = re.sub(r"https?://\S+", "[reference omitted]", text)
    text = re.sub(r"CVE-\d{4}-\d+", case_id, text, flags=re.I)
    return text


def _normalize_patch(patch: str) -> str:
    """Strip mail/commit preamble so `git apply` always receives a plain diff.

    Some SEC-Bench rows store `git format-patch` output; older Git versions in
    the case images reject the mail header with "unrecognized input".
    """
    text = patch.replace("\r\n", "\n")
    marker = text.find("diff --git ")
    if marker > 0:
        text = text[marker:]
    return text


def prepare_case(metadata: dict, case_id: str, snapshot: Path, data_root: Path,
                 *, poc_path_in_image: str, baseline_reproduced: bool | None = None,
                 functional_checks: dict[str, str] | None = None,
                 functional_exit_ok: dict[str, list[int]] | None = None) -> Path:
    _identifier(case_id)
    if re.search(r"CVE-\d{4}-\d+", case_id, re.I):
        raise ValueError("case_id 必须脱敏")
    for required in ("base_commit", "work_dir", "instance_id", "bug_description"):
        if not metadata.get(required):
            raise ValueError(f"缺少 SEC-Bench 字段: {required}")
    snapshot = Path(snapshot).resolve()
    data_root = Path(data_root).resolve()
    if not snapshot.is_dir() or data_root.is_relative_to(snapshot):
        raise ValueError("源码快照无效，数据目录不得位于快照内部")
    if snapshot.is_symlink() or any(p.is_symlink() for p in snapshot.rglob("*")):
        raise ValueError("快照不能包含符号链接")
    public = data_root / "public" / case_id
    private = data_root / "private" / case_id
    if public.exists() or private.exists():
        raise FileExistsError("案例已存在，拒绝覆盖")
    report = _redact(metadata.get("sanitizer_report", ""), case_id)
    description = _redact(metadata["bug_description"], case_id)
    gold = _normalize_patch(metadata.get("patch", ""))
    if gold.strip() and gold.strip() in description + report:
        raise ValueError("公开文本含参考补丁")
    public.mkdir(parents=True)
    private.mkdir(parents=True)
    # Exported tree has no .git at any depth; no future history is published.
    shutil.copytree(snapshot, public / "repo", ignore=shutil.ignore_patterns(".git", "oracles", "gold.diff"))
    (public / "observations").mkdir()
    (public / "observations" / "baseline_san.log").write_text(report, encoding="utf-8")
    case = CaseInput(case_id, metadata["base_commit"], description, "repo",
                     lang=metadata.get("lang", "c"), sanitizer=metadata.get("sanitizer", "address"),
                     work_dir=metadata["work_dir"], baseline_reproduced=baseline_reproduced,
                     observation_refs=(EvidenceRef("baseline", "observation", "observations/baseline_san.log",
                                                   "sanitizer", "基线运行观测"),))
    payload = asdict(case)
    payload.pop("source")
    payload["schema_version"] = SCHEMA_VERSION
    (public / "case.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    meta = {key: value for key, value in metadata.items() if key != "patch"}
    meta.update(image_tag=f"hwiwonlee/secb.eval.x86_64.{metadata['instance_id']}:patch",
                poc_path_in_image=poc_path_in_image, functional_checks=functional_checks or {},
                functional_exit_ok=functional_exit_ok or {})
    (private / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    (private / "gold.diff").write_text(gold, encoding="utf-8")
    return public / "case.json"


def main():
    parser = argparse.ArgumentParser(description="从 SEC-Bench 元数据与已导出的源码准备双视图")
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--poc-path", required=True)
    args = parser.parse_args()
    print(prepare_case(json.loads(args.metadata.read_text(encoding="utf-8")), args.case_id,
                       args.snapshot, args.data_root, poc_path_in_image=args.poc_path))


if __name__ == "__main__":
    main()
