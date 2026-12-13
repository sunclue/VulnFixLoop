from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import shlex
import subprocess
import time
from typing import Literal

from .contracts import (
    CaseInput,
    EvidenceRef,
    ExecutionRecord,
    ExecutionStage,
    ExecutionStatus,
    PatchCandidate,
    ReasonCode,
    RegressionTestSuite,
)

# Sanitizer detection patterns (aligned with SEC-Bench evaluator utils.py)
SANITIZER_ERROR_PATTERNS: tuple[str, ...] = (
    "ERROR: AddressSanitizer:",
    "ERROR: MemorySanitizer:",
    "WARNING: MemorySanitizer:",
    "UndefinedBehaviorSanitizer:DEADLYSIGNAL",
    "ERROR: UndefinedBehaviorSanitizer:",
    "ERROR: LeakSanitizer:",
    "ERROR: ThreadSanitizer:",
    "WARNING: ThreadSanitizer:",
    "SUMMARY: UndefinedBehaviorSanitizer:",
    "SUMMARY: AddressSanitizer:",
    "SUMMARY: MemorySanitizer:",
    "SUMMARY: LeakSanitizer:",
    "SUMMARY: ThreadSanitizer:",
)

SANITIZER_START_PATTERN = re.compile(r"==\d+==(?:ERROR|WARNING): (\w+)Sanitizer:")
SANITIZER_END_PATTERN = re.compile(r"==\d+==ABORTING")
SANITIZER_SUMMARY_PATTERN = re.compile(r"SUMMARY: (?:\w+)Sanitizer:[^\n]*")
STACK_TRACE_LINE_PATTERN = re.compile(r"\s+#\d+ 0x[0-9a-f]+")
UBSAN_RUNTIME_ERROR_PATTERN = re.compile(r"[^\n]*:\d+(?::\d+)?: runtime error: [^\n]+")

TIMEOUT_EXIT_CODES = frozenset({124, 137})

DOCKER_INFRA_ERROR_MARKERS: tuple[str, ...] = (
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "unable to find image",
    "pull access denied",
    "manifest unknown",
    "no such image",
    "no such container",
    "is not running",
    "error response from daemon",
    "failed to connect to the docker api",
)

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
FIX_URL_PATTERN = re.compile(
    r"https?://[^\s)\]>\"']+/(?:commit|commits|pull|merge_requests|compare|patch)/[^\s)\]>\"']*",
    re.IGNORECASE,
)
PATCH_FILE_URL_PATTERN = re.compile(
    r"https?://[^\s)\]>\"']+\.(?:patch|diff)(?:[?#][^\s)\]>\"']*)?",
    re.IGNORECASE,
)
FIX_SECTION_PATTERN = re.compile(
    r"(?im)(?:^|\n)(?:Commit References|Fix Commits?|Upstream Fix|Patch Links?|Patch References):"
    r"[ \t]*\n(?:[ \t]*(?:[-*]|\d+\.)?[ \t]*[^\n]+\n?)*"
)
FIX_LINE_HINT_PATTERN = re.compile(
    r"(?im)^[^\n]*(?:"
    r"\bfixed\s+(?:in|by)\b"
    r"|\bpatched\s+(?:in|by)\b"
    r"|\bupstream\s+fix\b"
    r"|\bfix(?:ed)?\s+commit\b"
    r"|\bpatch\s+commit\b"
    r"|\bresolved\s+in\s+(?:commit|pr|pull\s+request)\b"
    r")[^\n]*$"
)
COMMIT_HASH_MENTION_PATTERN = re.compile(r"\bcommit\s+[0-9a-f]{7,40}\b", re.IGNORECASE)

FORBIDDEN_PUBLIC_FILENAMES = frozenset({"gold.diff", "meta.json"})
FORBIDDEN_PUBLIC_DIRNAMES = frozenset({"oracles", ".git"})
FORBIDDEN_PUBLIC_JSON_KEYS = frozenset({"exit_code", "gold_patch", "patch", "oracles", "cve_id", "cve"})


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


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    infra_error: str | None = None


CommandRunner = Callable[[Sequence[str], float], CommandResult]


@dataclass(frozen=True)
class EnvResult:
    case_id: str
    container_id: str
    image_tag: str
    work_dir: str
    poc_path_in_image: str
    log_dir: Path


class HarnessInfraError(RuntimeError):
    def __init__(self, message: str, *, log_ref: str = "", duration_ms: int = 0) -> None:
        super().__init__(message)
        self.log_ref = log_ref
        self.duration_ms = duration_ms


def _line_end(text: str, pos: int) -> int:
    newline_pos = text.find("\n", pos)
    if newline_pos == -1:
        return len(text)
    return newline_pos


def extract_sanitizer_report(output: str) -> str | None:
    """提取 ASan / MSan / UBSan / LeakSanitizer / TSan 报告片段；无报告返回 None。"""
    if not output:
        return None

    text = output.replace("\r\n", "\n")

    start_match = SANITIZER_START_PATTERN.search(text)
    if start_match:
        start_pos = start_match.start()
        tail = text[start_pos:]
        end_match = SANITIZER_END_PATTERN.search(tail)
        if end_match:
            return tail[: end_match.end()]

        end_offset = 0
        summary_matches = list(SANITIZER_SUMMARY_PATTERN.finditer(tail))
        if summary_matches:
            end_offset = max(end_offset, _line_end(tail, summary_matches[-1].end()))

        stack_matches = list(STACK_TRACE_LINE_PATTERN.finditer(tail))
        if stack_matches:
            end_offset = max(end_offset, _line_end(tail, stack_matches[-1].end()))

        if end_offset > 0:
            return tail[:end_offset].rstrip("\n")

        return tail[: min(len(tail), 2000)].strip()

    ubsan_match = UBSAN_RUNTIME_ERROR_PATTERN.search(text)
    if ubsan_match:
        start_pos = ubsan_match.start()
        tail = text[start_pos:]
        end_offset = _line_end(tail, ubsan_match.end() - start_pos)

        end_match = SANITIZER_END_PATTERN.search(tail)
        if end_match:
            end_offset = max(end_offset, end_match.end())
        summary_matches = list(SANITIZER_SUMMARY_PATTERN.finditer(tail))
        if summary_matches:
            end_offset = max(end_offset, _line_end(tail, summary_matches[-1].end()))
        stack_matches = list(STACK_TRACE_LINE_PATTERN.finditer(tail))
        if stack_matches:
            end_offset = max(end_offset, _line_end(tail, stack_matches[-1].end()))
        for match in UBSAN_RUNTIME_ERROR_PATTERN.finditer(tail):
            end_offset = max(end_offset, _line_end(tail, match.end()))
        return tail[:end_offset].rstrip("\n")

    for indicator in SANITIZER_ERROR_PATTERNS:
        idx = text.find(indicator)
        if idx != -1:
            start_idx = max(0, idx - 1000)
            end_idx = min(len(text), idx + 1000)
            return text[start_idx:end_idx].strip()

    return None


def _utf8_slice_head(text: str, max_bytes: int) -> str:
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _utf8_slice_tail(text: str, max_bytes: int) -> str:
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[-max_bytes:].decode("utf-8", errors="ignore")


def truncate_detail(text: str, max_bytes: int = 2048) -> str:
    """将日志摘要控制在 max_bytes UTF-8 字节以内（优先保留 sanitizer 头部或末尾关键错误行）。"""
    if max_bytes <= 0 or not text:
        return ""

    cleaned = text.replace("\r\n", "\n").strip()
    if not cleaned:
        return ""

    san_report = extract_sanitizer_report(cleaned)
    if san_report:
        lines = san_report.splitlines()
        head_only = "\n".join(lines[:15])
        truncated = len(lines) > 15
        suffix = "\n...[truncated]"
        if not truncated and len(head_only.encode("utf-8")) <= max_bytes:
            return head_only
        suffix_bytes = len(suffix.encode("utf-8"))
        if max_bytes <= suffix_bytes:
            return _utf8_slice_head(head_only, max_bytes)
        if len(head_only.encode("utf-8")) <= max_bytes - suffix_bytes:
            return f"{head_only}{suffix}"
        clipped = _utf8_slice_head(head_only, max_bytes - suffix_bytes).rstrip()
        return f"{clipped}{suffix}"

    if len(cleaned.encode("utf-8")) <= max_bytes:
        return cleaned

    tail_lines = "\n".join(cleaned.splitlines()[-20:])
    prefix = "...[truncated]\n"
    prefix_bytes = len(prefix.encode("utf-8"))
    if max_bytes <= prefix_bytes:
        return _utf8_slice_tail(tail_lines, max_bytes)
    if len(tail_lines.encode("utf-8")) <= max_bytes - prefix_bytes:
        return f"{prefix}{tail_lines}"
    clipped_tail = _utf8_slice_tail(tail_lines, max_bytes - prefix_bytes).lstrip("\n")
    return f"{prefix}{clipped_tail}"


def sanitize_description(text: str, *, cve_id: str | None = None) -> str:
    """脱敏漏洞描述中的 CVE 编号与明显的 upstream fix / commit 提示。"""
    if not text:
        return ""

    cleaned = text.replace("\r\n", "\n")
    cleaned = FIX_SECTION_PATTERN.sub("\n", cleaned)
    cleaned = FIX_URL_PATTERN.sub("[REDACTED-URL]", cleaned)
    cleaned = PATCH_FILE_URL_PATTERN.sub("[REDACTED-URL]", cleaned)
    cleaned = FIX_LINE_HINT_PATTERN.sub("[REDACTED-FIX-HINT]", cleaned)
    cleaned = COMMIT_HASH_MENTION_PATTERN.sub("[REDACTED-COMMIT]", cleaned)
    cleaned = CVE_PATTERN.sub("[REDACTED-CVE]", cleaned)
    if cve_id and cve_id.strip():
        cleaned = re.sub(
            re.escape(cve_id.strip()),
            "[REDACTED-CVE]",
            cleaned,
            flags=re.IGNORECASE,
        )
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _extract_repro_body(secb_sh: str) -> str:
    text = secb_sh.replace("\r\n", "\n")

    # Style 1: repro() { ... } or function repro { ... }
    func_match = re.search(
        r"(?m)^[ \t]*(?:function[ \t]+)?repro[ \t]*(?:\(\s*\))?[ \t]*\{[ \t]*\n",
        text,
    )
    if func_match:
        start = func_match.end()
        lines = text[start:].splitlines()
        body_lines: list[str] = []
        depth = 1
        for line in lines:
            stripped = line.strip()
            if stripped == "}":
                depth -= 1
                if depth == 0:
                    break
            else:
                # Ignore ${VAR} parameter expansions when counting braces.
                scrubbed = re.sub(r"\$\{[^}]*\}", "", line)
                depth += scrubbed.count("{") - scrubbed.count("}")
                if depth <= 0:
                    break
            body_lines.append(line)
        return "\n".join(body_lines)

    # Style 2: case "$1" in ... repro) ... ;; esac
    case_match = re.search(r"(?m)^[ \t]*repro\)[ \t]*\n(.*?)^[ \t]*;;", text, re.DOTALL)
    if case_match:
        return case_match.group(1)

    return ""


def _parse_shell_vars(snippet: str) -> dict[str, str]:
    variables: dict[str, str] = {}
    assign_re = re.compile(
        r"""^[ \t]*(?:(?:export|local|readonly)[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=("[^"\n]*"|'[^'\n]*'|[^\s#;]+)"""
    )
    for raw_line in snippet.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = assign_re.match(line)
        if not match:
            continue
        name, raw_value = match.group(1), match.group(2)
        if len(raw_value) >= 2 and raw_value[0] == raw_value[-1] and raw_value[0] in ("'", '"'):
            value = raw_value[1:-1]
        else:
            value = raw_value
        variables[name] = value
    return variables


def _expand_vars(expr: str, variables: dict[str, str], *, skip: frozenset[str] = frozenset()) -> str:
    result = expr
    for _ in range(3):
        changed = False
        for name, value in variables.items():
            if name in skip:
                continue
            braced = f"${{{name}}}"
            if braced in result:
                result = result.replace(braced, value)
                changed = True
            pattern = re.compile(rf"\${re.escape(name)}\b")
            if pattern.search(result):
                result = pattern.sub(lambda _: value, result)
                changed = True
        if not changed:
            break
    return result


def parse_repro_from_secb_sh(secb_sh: str) -> tuple[str | None, str | None]:
    """从 /app/secb_helper.sh 内容解析 poc_path_in_image ($INPUT) 与 repro 命令。"""
    if not secb_sh or not secb_sh.strip():
        return None, None

    text = secb_sh.replace("\r\n", "\n")
    repro_body = _extract_repro_body(text)

    variables = _parse_shell_vars(text)
    if repro_body:
        variables.update(_parse_shell_vars(repro_body))

    # 1. Resolve poc_path_in_image
    poc_path: str | None = None
    if "INPUT" in variables:
        candidate = _expand_vars(variables["INPUT"], variables)
        if candidate:
            poc_path = candidate

    if poc_path is None:
        for var_name, raw_val in variables.items():
            expanded = _expand_vars(raw_val, variables)
            if expanded.startswith("/testcase/") and not expanded.endswith("model_patch.diff"):
                poc_path = expanded
                break

    testcase_re = re.compile(r"""(/testcase/[^\s"'`;|&>]+)""")
    if poc_path is None and repro_body:
        for match in testcase_re.finditer(repro_body):
            cand = match.group(1)
            if not cand.endswith("model_patch.diff"):
                poc_path = cand
                break

    if poc_path is None:
        for match in testcase_re.finditer(text):
            cand = match.group(1)
            if not cand.endswith("model_patch.diff"):
                poc_path = cand
                break

    # 2. Resolve repro command from repro_body
    repro_cmd: str | None = None
    if repro_body:
        # Join shell line continuations
        joined_lines: list[str] = []
        buf = ""
        for raw_line in repro_body.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.endswith("\\"):
                buf += stripped[:-1].rstrip() + " "
                continue
            if buf:
                joined_lines.append((buf + stripped).strip())
                buf = ""
            else:
                joined_lines.append(stripped)
        if buf:
            joined_lines.append(buf.strip())

        assign_only_re = re.compile(
            r"^(?:(?:export|local|readonly)[ \t]+)?[A-Za-z_][A-Za-z0-9_]*="
        )
        cmd_candidates: list[str] = []
        for line in joined_lines:
            if assign_only_re.match(line):
                continue
            if re.match(r"^(?:cd|set|return|exit)\b", line) and "&&" not in line and ";" not in line:
                continue
            if re.match(r"^echo\b", line) and "|" not in line and ">" not in line:
                continue
            cmd_candidates.append(line)

        chosen: str | None = None
        for line in cmd_candidates:
            if "$INPUT" in line or "${INPUT}" in line or "/testcase/" in line or "$BIN" in line or "${BIN}" in line:
                chosen = line
                break
        if chosen is None and cmd_candidates:
            chosen = cmd_candidates[-1]

        if chosen is not None:
            repro_cmd = _expand_vars(chosen, variables, skip=frozenset({"INPUT"})).strip()

    return poc_path, repro_cmd


def _derive_case_id(raw_record: dict, override: str | None) -> str:
    if override:
        return override
    instance_id = str(raw_record.get("instance_id") or raw_record.get("case_id") or "unknown")
    project_raw = str(raw_record.get("project_name") or instance_id.split(".", 1)[0] or "case")
    project_slug = re.sub(r"[^a-z0-9_-]+", "-", project_raw.lower()).strip("-") or "case"
    project_slug = re.sub(r"cve-\d{4}-\d{4,7}", "case", project_slug, flags=re.IGNORECASE)
    digest = sha256(instance_id.encode("utf-8")).hexdigest()[:8]
    return f"case-{project_slug}-{digest}"


def _extract_cve_id(raw_record: dict) -> str | None:
    explicit = raw_record.get("cve_id") or raw_record.get("cve")
    if explicit:
        return str(explicit)
    for field in ("instance_id", "bug_description", "bug_report"):
        val = raw_record.get(field)
        if isinstance(val, str):
            match = CVE_PATTERN.search(val)
            if match:
                return match.group(0).upper()
    return None


def prepare_case_views(
    raw_record: dict,
    public_root: Path,
    private_root: Path,
    *,
    repo_snapshot_src: Path | None = None,
    case_id_override: str | None = None,
) -> tuple[Path, Path]:
    """从 SEC-Bench 记录生成物理隔离的公开视图 public/<case_id>/ 与私有视图 private/<case_id>/。"""
    case_id = _derive_case_id(raw_record, case_id_override)
    cve_id = _extract_cve_id(raw_record)
    instance_id = str(raw_record.get("instance_id") or "")

    public_dir = Path(public_root) / case_id
    private_dir = Path(private_root) / case_id
    obs_dir = public_dir / "observations"
    oracles_dir = private_dir / "oracles"

    obs_dir.mkdir(parents=True, exist_ok=True)
    oracles_dir.mkdir(parents=True, exist_ok=True)

    # 1. Baseline sanitizer observation (public view)
    raw_san = str(raw_record.get("sanitizer_report") or "")
    san_text = raw_san.replace("\r\n", "\n")
    if cve_id:
        san_text = re.sub(re.escape(cve_id), "[REDACTED-CVE]", san_text, flags=re.IGNORECASE)
    san_text = CVE_PATTERN.sub("[REDACTED-CVE]", san_text)
    baseline_san_path = obs_dir / "baseline_san.log"
    baseline_san_path.write_text(san_text, encoding="utf-8")

    observation_refs: list[dict] = []
    if san_text.strip():
        obs_ref = EvidenceRef(
            evidence_id="obs-baseline-san",
            kind="observation",
            artifact_ref="observations/baseline_san.log",
            locator="baseline_sanitizer_report",
            summary=truncate_detail(san_text, max_bytes=512),
        )
        observation_refs.append(asdict(obs_ref))

    # 2. Sanitized description
    desc_parts: list[str] = []
    bug_desc = str(raw_record.get("bug_description") or "").strip()
    bug_report = str(raw_record.get("bug_report") or "").strip()
    if bug_desc:
        desc_parts.append(bug_desc)
    if bug_report and bug_report != bug_desc:
        desc_parts.append(bug_report)
    sanitized_desc = sanitize_description("\n\n".join(desc_parts), cve_id=cve_id)

    # 3. Read-only source snapshot reference
    if repo_snapshot_src is not None:
        snapshot_ref = str(Path(repo_snapshot_src))
    else:
        snapshot_ref = str(public_dir / "repo")

    case_payload = {
        "case_id": case_id,
        "base_commit": str(raw_record.get("base_commit") or ""),
        "description": sanitized_desc,
        "snapshot_ref": snapshot_ref,
        "lang": str(raw_record.get("lang") or "c"),
        "sanitizer": str(raw_record.get("sanitizer") or "address"),
        "work_dir": str(raw_record.get("work_dir") or ""),
        "observation_refs": observation_refs,
        "baseline_reproduced": raw_record.get("baseline_reproduced", True),
        "source": "",
    }
    (public_dir / "case.json").write_text(
        json.dumps(case_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # 4. Private view: meta.json + gold.diff
    secb_sh = str(raw_record.get("secb_sh") or "")
    poc_path_in_image, repro_cmd = parse_repro_from_secb_sh(secb_sh)
    image_tag = str(
        raw_record.get("image_tag")
        or (f"hwiwonlee/secb.eval.x86_64.{instance_id}:patch" if instance_id else "")
    )
    meta_payload = {
        "case_id": case_id,
        "instance_id": instance_id,
        "cve_id": cve_id,
        "repo": str(raw_record.get("repo") or ""),
        "project_name": str(raw_record.get("project_name") or ""),
        "base_commit": str(raw_record.get("base_commit") or ""),
        "work_dir": str(raw_record.get("work_dir") or ""),
        "lang": str(raw_record.get("lang") or "c"),
        "sanitizer": str(raw_record.get("sanitizer") or "address"),
        "image_tag": image_tag,
        "poc_path_in_image": poc_path_in_image,
        "repro_cmd": repro_cmd,
        "exit_code": raw_record.get("exit_code"),
        "build_sh": str(raw_record.get("build_sh") or ""),
        "secb_sh": secb_sh,
    }
    (private_dir / "meta.json").write_text(
        json.dumps(meta_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    gold_patch = str(raw_record.get("patch") or "").replace("\r\n", "\n")
    (private_dir / "gold.diff").write_text(gold_patch, encoding="utf-8")

    return public_dir, private_dir


def _scan_json_keys(obj: object, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if str(key).lower() in FORBIDDEN_PUBLIC_JSON_KEYS:
                hits.append(path)
            hits.extend(_scan_json_keys(value, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_scan_json_keys(item, f"{prefix}[{idx}]"))
    return hits


def verify_public_view_isolation(public_dir: Path) -> list[str]:
    """校验公开目录不含 gold.diff / oracles/ / meta.json / .git / exit_code 及未脱敏 CVE 泄漏。"""
    root = Path(public_dir)
    violations: list[str] = []
    if not root.exists():
        return [f"公开目录不存在: {root}"]

    for entry in sorted(root.rglob("*")):
        rel = entry.relative_to(root).as_posix()
        name_lower = entry.name.lower()
        if entry.is_dir() and name_lower in FORBIDDEN_PUBLIC_DIRNAMES:
            violations.append(f"公开目录包含禁止子目录: {rel}")
            continue
        if entry.is_file() and name_lower in FORBIDDEN_PUBLIC_FILENAMES:
            violations.append(f"公开目录包含禁止文件: {rel}")
            continue
        if entry.is_file() and entry.suffix.lower() == ".json":
            try:
                raw_text = entry.read_text(encoding="utf-8")
            except OSError as exc:
                violations.append(f"无法读取 JSON 文件 {rel}: {exc}")
                continue
            try:
                parsed = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                violations.append(f"JSON 格式非法 {rel}: {exc}")
                continue
            for key_path in _scan_json_keys(parsed):
                violations.append(f"公开 JSON {rel} 含敏感字段: {key_path}")
            if CVE_PATTERN.search(raw_text):
                violations.append(f"公开 JSON {rel} 含未脱敏 CVE 编号")
        elif entry.is_file() and entry.suffix.lower() in {".log", ".txt", ".md"}:
            try:
                raw_text = entry.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if re.search(r'"exit_code"\s*:', raw_text):
                violations.append(f"公开文本 {rel} 含 exit_code 字段")
            if CVE_PATTERN.search(raw_text):
                violations.append(f"公开文本 {rel} 含未脱敏 CVE 编号")

    return violations


def _default_command_runner(cmd: Sequence[str], timeout_s: float) -> CommandResult:
    start = time.monotonic()
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration_ms=duration_ms,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandResult(
            returncode=124,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=True,
        )
    except OSError as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            returncode=None,
            stdout="",
            stderr=str(exc),
            duration_ms=duration_ms,
            infra_error=str(exc),
        )


def _is_docker_infra_failure(res: CommandResult) -> bool:
    if res.infra_error is not None or res.returncode is None:
        return True
    if res.returncode in (125, 126):
        return True
    combined = f"{res.stderr}\n{res.stdout}".lower()
    return any(marker in combined for marker in DOCKER_INFRA_ERROR_MARKERS)


def _combine_output(res: CommandResult) -> str:
    parts = [part for part in (res.stdout, res.stderr) if part]
    return "\n".join(parts)


def _sanitize_filename_token(token: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", token.strip())
    return safe.strip("_") or "check"


class SecBenchDockerHarness:
    """真实 SEC-Bench Docker 执行基座，支持注入 command_runner 进行全离线单测。"""

    def __init__(
        self,
        *,
        public_dir: Path,
        private_dir: Path | None = None,
        log_root: Path | None = None,
        run_id: str = "run-default",
        image_tag: str | None = None,
        work_dir: str | None = None,
        poc_path_in_image: str | None = None,
        build_timeout_s: int = 900,
        repro_timeout_s: int = 10,
        expected_repro_returncode: int | None = None,
        apply_timeout_s: int = 60,
        docker_bin: str = "docker",
        strict_repro: bool = True,
        disable_aslr: bool = True,
        auto_gcc_fallback: bool = True,
        dev_smoke_commands: Sequence[tuple[str, str]] = (),
        dev_functional_inputs: Sequence[Path | str | tuple[str, Path | str]] = (),
        regression_adapters: Sequence[tuple[str, str]] = (),
        command_runner: CommandRunner | None = None,
    ) -> None:
        self.public_dir = Path(public_dir)
        self.private_dir = Path(private_dir) if private_dir is not None else None
        self.log_root = Path(log_root) if log_root is not None else (self.public_dir.parent / "logs")
        self.run_id = run_id
        self._explicit_image_tag = image_tag
        self._explicit_work_dir = work_dir
        self._explicit_poc_path = poc_path_in_image
        self.build_timeout_s = build_timeout_s
        self.repro_timeout_s = repro_timeout_s
        self._explicit_repro_returncode = expected_repro_returncode
        self.apply_timeout_s = apply_timeout_s
        self.docker_bin = docker_bin
        self.strict_repro = strict_repro
        self.disable_aslr = disable_aslr
        self.auto_gcc_fallback = auto_gcc_fallback
        self.dev_smoke_commands = tuple(dev_smoke_commands)
        self.dev_functional_inputs = tuple(dev_functional_inputs)
        self.regression_adapters = {key: shlex.split(command) for key, command in regression_adapters}
        if len(self.regression_adapters) != len(regression_adapters) or not all(self.regression_adapters.values()):
            raise ValueError("回归适配器 ID 重复或程序为空")
        self._command_runner: CommandRunner = command_runner or _default_command_runner

    def _read_private_meta(self) -> dict:
        if self.private_dir is None:
            return {}
        meta_path = self.private_dir / "meta.json"
        if not meta_path.is_file():
            return {}
        return json.loads(meta_path.read_text(encoding="utf-8"))

    def _read_public_case_dict(self) -> dict:
        case_path = self.public_dir / "case.json"
        if not case_path.is_file():
            return {}
        return json.loads(case_path.read_text(encoding="utf-8"))

    def _expected_repro_returncode(self) -> int | None:
        """修复后 PoC 的期望退出码（SEC-Bench 元数据的 exit_code）。

        多数实例修复后退出码为 0；jq / yara 这类实例的 PoC 本身不是合法输入，
        修复后仍会以正常错误退出（jq 解析错误 5、yara 1），元数据记录的就是这个值。
        显式参数优先，其次读私有 meta.json，缺失或非整数时返回 None（沿用 rc==0 判据）。
        """
        if self._explicit_repro_returncode is not None:
            return self._explicit_repro_returncode
        raw = self._read_private_meta().get("exit_code")
        if isinstance(raw, bool) or not isinstance(raw, int):
            return None
        return raw

    def _write_stage_log(self, log_dir: Path, stage: str, check_id: str, content: str) -> str:
        log_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{_sanitize_filename_token(stage)}-{_sanitize_filename_token(check_id)}.log"
        log_path = log_dir / filename
        log_path.write_text(content, encoding="utf-8")
        try:
            return log_path.relative_to(self.log_root).as_posix()
        except ValueError:
            return log_path.as_posix()

    def _format_attempt_dir(self, attempt: int | str) -> Path:
        if isinstance(attempt, int):
            label = f"attempt-{attempt:02d}"
        else:
            label = _sanitize_filename_token(str(attempt))
        return self.log_root / self.run_id / label

    def load_case(self) -> CaseInput:
        case_path = self.public_dir / "case.json"
        data = json.loads(case_path.read_text(encoding="utf-8"))
        observations = tuple(EvidenceRef(**item) for item in data.get("observation_refs", ()))
        return CaseInput(
            case_id=data["case_id"],
            base_commit=data["base_commit"],
            description=data["description"],
            snapshot_ref=data["snapshot_ref"],
            lang=data.get("lang", "c"),
            sanitizer=data.get("sanitizer", "address"),
            work_dir=data.get("work_dir", ""),
            observation_refs=observations,
            baseline_reproduced=data.get("baseline_reproduced", True),
            source=data.get("source", ""),
        )

    def setup(self, case_ref: str, attempt: int | str = 1) -> EnvResult:
        public_data = self._read_public_case_dict()
        meta = self._read_private_meta()

        case_id = str(public_data.get("case_id") or case_ref)
        image_tag = (
            self._explicit_image_tag
            or str(meta.get("image_tag") or "")
            or (
                f"hwiwonlee/secb.eval.x86_64.{meta['instance_id']}:patch"
                if meta.get("instance_id")
                else f"hwiwonlee/secb.eval.x86_64.{case_id}:patch"
            )
        )
        work_dir = (
            self._explicit_work_dir
            or str(public_data.get("work_dir") or "")
            or str(meta.get("work_dir") or "")
            or "/src"
        )
        poc_path = self._explicit_poc_path or str(meta.get("poc_path_in_image") or "")

        log_dir = self._format_attempt_dir(attempt)
        log_dir.mkdir(parents=True, exist_ok=True)

        run_cmd = [self.docker_bin, "run", "-d", "--rm"]
        if self.disable_aslr:
            run_cmd.extend(["--security-opt", "seccomp=unconfined"])
        run_cmd.extend([image_tag, "tail", "-f", "/dev/null"])
        res = self._command_runner(run_cmd, 60.0)
        combined = _combine_output(res)
        if _is_docker_infra_failure(res) or res.timed_out or res.returncode != 0 or not res.stdout.strip():
            log_ref = self._write_stage_log(
                log_dir,
                "apply",
                "container-setup",
                f"$ {' '.join(run_cmd)}\n{res.infra_error or ''}\n{combined}\n",
            )
            reason = res.infra_error or combined.strip() or f"docker run failed (rc={res.returncode})"
            raise HarnessInfraError(
                f"容器启动失败 ({image_tag}): {reason}",
                log_ref=log_ref,
                duration_ms=res.duration_ms,
            )

        container_id = res.stdout.strip().splitlines()[-1].strip()

        if not poc_path:
            for helper_path in ("/app/secb_helper.sh", "/usr/local/bin/secb"):
                inspect_cmd = [self.docker_bin, "exec", container_id, "cat", helper_path]
                inspect_res = self._command_runner(inspect_cmd, 15.0)
                if inspect_res.returncode == 0 and inspect_res.stdout:
                    parsed_poc, _ = parse_repro_from_secb_sh(inspect_res.stdout)
                    if parsed_poc:
                        poc_path = parsed_poc
                        break

        return EnvResult(
            case_id=case_id,
            container_id=container_id,
            image_tag=image_tag,
            work_dir=work_dir,
            poc_path_in_image=poc_path,
            log_dir=log_dir,
        )

    def apply_patch(self, env: EnvResult, patch_diff: str, patch_id: str) -> ExecutionRecord:
        check_id = "git-apply"
        normalized = (patch_diff or "").replace("\r\n", "\n")
        if not normalized.strip():
            log_ref = self._write_stage_log(
                env.log_dir,
                "apply",
                check_id,
                "Empty patch diff: skipping git apply (baseline no-op).\n",
            )
            return ExecutionRecord(
                patch_id=patch_id,
                stage="apply",
                status="ok",
                reason_code="none",
                check_id=check_id,
                returncode=0,
                duration_ms=0,
                log_ref=log_ref,
                detail="empty patch (no-op apply)",
            )

        env.log_dir.mkdir(parents=True, exist_ok=True)
        local_patch_file = env.log_dir / "model_patch.diff"
        payload = normalized if normalized.endswith("\n") else normalized + "\n"
        local_patch_file.write_text(payload, encoding="utf-8")

        cp_cmd = [
            self.docker_bin,
            "cp",
            str(local_patch_file),
            f"{env.container_id}:/tmp/model_patch.diff",
        ]
        cp_res = self._command_runner(cp_cmd, float(self.apply_timeout_s))
        if _is_docker_infra_failure(cp_res) or cp_res.timed_out or cp_res.returncode != 0:
            cp_out = _combine_output(cp_res)
            log_ref = self._write_stage_log(
                env.log_dir,
                "apply",
                check_id,
                f"$ {' '.join(cp_cmd)}\n{cp_res.infra_error or ''}\n{cp_out}\n",
            )
            if cp_res.timed_out or cp_res.returncode in TIMEOUT_EXIT_CODES:
                return ExecutionRecord(
                    patch_id=patch_id,
                    stage="apply",
                    status="timeout",
                    reason_code="timeout",
                    check_id=check_id,
                    returncode=cp_res.returncode if cp_res.returncode in TIMEOUT_EXIT_CODES else 124,
                    duration_ms=cp_res.duration_ms,
                    log_ref=log_ref,
                    detail=truncate_detail(cp_out or "docker cp timed out"),
                )
            return ExecutionRecord(
                patch_id=patch_id,
                stage="apply",
                status="error",
                reason_code="infra_error",
                check_id=check_id,
                returncode=None,
                duration_ms=cp_res.duration_ms,
                log_ref=log_ref,
                detail=truncate_detail(cp_res.infra_error or cp_out or "docker cp failed"),
            )

        inner_cmd = (
            f"cp /tmp/model_patch.diff /testcase/model_patch.diff && "
            f"cd {shlex.quote(env.work_dir)} && secb patch"
        )
        exec_cmd = [self.docker_bin, "exec", env.container_id, "bash", "-lc", inner_cmd]
        res = self._command_runner(exec_cmd, float(self.apply_timeout_s))
        combined = _combine_output(res)
        total_ms = cp_res.duration_ms + res.duration_ms
        log_ref = self._write_stage_log(
            env.log_dir,
            "apply",
            check_id,
            f"$ {' '.join(exec_cmd)}\n{res.infra_error or ''}\n{combined}\n",
        )

        status: ExecutionStatus
        reason_code: ReasonCode
        returncode: int | None
        if _is_docker_infra_failure(res):
            status = "error"
            reason_code = "infra_error"
            returncode = None
        elif res.timed_out or res.returncode in TIMEOUT_EXIT_CODES:
            status = "timeout"
            reason_code = "timeout"
            returncode = res.returncode if res.returncode in TIMEOUT_EXIT_CODES else 124
        elif res.returncode == 0:
            status = "ok"
            reason_code = "none"
            returncode = 0
        else:
            status = "error"
            reason_code = "apply_failed"
            returncode = res.returncode

        detail_src = res.infra_error if reason_code == "infra_error" and res.infra_error else combined
        detail = truncate_detail(detail_src) or (
            "git apply ok" if status == "ok" else f"git apply {reason_code}"
        )
        return ExecutionRecord(
            patch_id=patch_id,
            stage="apply",
            status=status,
            reason_code=reason_code,
            check_id=check_id,
            returncode=returncode,
            duration_ms=total_ms,
            log_ref=log_ref,
            detail=detail,
        )

    def _aslr_prefix_snippet(self) -> str:
        if not self.disable_aslr:
            return ""
        return 'if setarch x86_64 -R true 2>/dev/null; then _aslr="setarch x86_64 -R"; else _aslr=""; fi'

    def build_project(self, env: EnvResult, patch_id: str) -> ExecutionRecord:
        check_id = "secb-build"
        parts = [f"cd {shlex.quote(env.work_dir)}"]
        if self.auto_gcc_fallback:
            parts.append(
                'if ! "${CC:-clang}" --version >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1; then '
                'export CC=gcc CXX=g++ COVERAGE_FLAGS= CXXFLAGS_EXTRA= '
                'SANITIZER_FLAGS_address="-fsanitize=address -fno-omit-frame-pointer"; '
                "fi"
            )
        if self.disable_aslr:
            parts.append(self._aslr_prefix_snippet())
            parts.append("$_aslr secb build")
        else:
            parts.append("secb build")
        inner_cmd = " && ".join(parts)
        exec_cmd = [self.docker_bin, "exec", env.container_id, "bash", "-lc", inner_cmd]
        res = self._command_runner(exec_cmd, float(self.build_timeout_s))
        combined = _combine_output(res)
        log_ref = self._write_stage_log(
            env.log_dir,
            "build",
            check_id,
            f"$ {' '.join(exec_cmd)}\n{res.infra_error or ''}\n{combined}\n",
        )

        status: ExecutionStatus
        reason_code: ReasonCode
        returncode: int | None
        if _is_docker_infra_failure(res):
            status = "error"
            reason_code = "infra_error"
            returncode = None
        elif res.timed_out or res.returncode in TIMEOUT_EXIT_CODES:
            status = "timeout"
            reason_code = "timeout"
            returncode = res.returncode if res.returncode in TIMEOUT_EXIT_CODES else 124
        elif res.returncode == 0:
            status = "ok"
            reason_code = "none"
            returncode = 0
        else:
            status = "error"
            reason_code = "build_failed"
            returncode = res.returncode

        detail_src = res.infra_error if reason_code == "infra_error" and res.infra_error else combined
        detail = truncate_detail(detail_src) or (
            "secb build ok" if status == "ok" else f"secb build {reason_code}"
        )
        return ExecutionRecord(
            patch_id=patch_id,
            stage="build",
            status=status,
            reason_code=reason_code,
            check_id=check_id,
            returncode=returncode,
            duration_ms=res.duration_ms,
            log_ref=log_ref,
            detail=detail,
        )

    def run_input(
        self,
        env: EnvResult,
        patch_id: str,
        stage: Literal["repro", "functional", "variant"],
        input_path: str | Path | None,
        check_id: str,
        timeout_s: int = 10,
        *,
        command_override: str | None = None,
    ) -> ExecutionRecord:
        if stage not in ("repro", "functional", "variant"):
            raise ValueError(f"不支持的执行阶段: {stage}")

        cp_duration_ms = 0
        if input_path is not None:
            src_path = Path(input_path)
            if not src_path.is_file():
                log_ref = self._write_stage_log(
                    env.log_dir,
                    stage,
                    check_id,
                    f"Missing input file: {src_path}\n",
                )
                return ExecutionRecord(
                    patch_id=patch_id,
                    stage=stage,
                    status="error",
                    reason_code="missing_observation",
                    check_id=check_id,
                    returncode=None,
                    duration_ms=0,
                    log_ref=log_ref,
                    detail=truncate_detail(f"missing input file: {src_path}"),
                )
            if not env.poc_path_in_image:
                log_ref = self._write_stage_log(
                    env.log_dir,
                    stage,
                    check_id,
                    "Missing poc_path_in_image: cannot replace /testcase input.\n",
                )
                return ExecutionRecord(
                    patch_id=patch_id,
                    stage=stage,
                    status="error",
                    reason_code="missing_observation",
                    check_id=check_id,
                    returncode=None,
                    duration_ms=0,
                    log_ref=log_ref,
                    detail="missing poc_path_in_image for input replacement",
                )

            cp_cmd = [
                self.docker_bin,
                "cp",
                str(src_path),
                f"{env.container_id}:{env.poc_path_in_image}",
            ]
            cp_res = self._command_runner(cp_cmd, 30.0)
            cp_duration_ms = cp_res.duration_ms
            if _is_docker_infra_failure(cp_res) or cp_res.timed_out or cp_res.returncode != 0:
                cp_out = _combine_output(cp_res)
                log_ref = self._write_stage_log(
                    env.log_dir,
                    stage,
                    check_id,
                    f"$ {' '.join(cp_cmd)}\n{cp_res.infra_error or ''}\n{cp_out}\n",
                )
                return ExecutionRecord(
                    patch_id=patch_id,
                    stage=stage,
                    status="error",
                    reason_code="infra_error",
                    check_id=check_id,
                    returncode=None,
                    duration_ms=cp_duration_ms,
                    log_ref=log_ref,
                    detail=truncate_detail(cp_res.infra_error or cp_out or "docker cp input failed"),
                )

        target_cmd = command_override if command_override else "secb repro"
        if self.disable_aslr:
            inner_cmd = (
                f"cd {shlex.quote(env.work_dir)} && "
                f"{self._aslr_prefix_snippet()} && "
                f"timeout {int(timeout_s)} $_aslr {target_cmd}"
            )
        else:
            inner_cmd = f"cd {shlex.quote(env.work_dir)} && timeout {int(timeout_s)} {target_cmd}"

        exec_cmd = [self.docker_bin, "exec", env.container_id, "bash", "-lc", inner_cmd]
        res = self._command_runner(exec_cmd, float(timeout_s + 15))
        combined = _combine_output(res)
        total_ms = cp_duration_ms + res.duration_ms
        log_ref = self._write_stage_log(
            env.log_dir,
            stage,
            check_id,
            f"$ {' '.join(exec_cmd)}\n{res.infra_error or ''}\n{combined}\n",
        )

        status: ExecutionStatus
        reason_code: ReasonCode
        returncode: int | None
        san_report = extract_sanitizer_report(combined)

        if _is_docker_infra_failure(res):
            status = "error"
            reason_code = "infra_error"
            returncode = None
        elif res.timed_out or res.returncode in TIMEOUT_EXIT_CODES:
            status = "timeout"
            reason_code = "timeout"
            returncode = res.returncode if res.returncode in TIMEOUT_EXIT_CODES else 124
        elif san_report is not None:
            status = "error"
            reason_code = "sanitizer_triggered"
            returncode = res.returncode
        elif res.returncode == 0:
            status = "ok"
            reason_code = "none"
            returncode = 0
        elif stage == "repro" and res.returncode == self._expected_repro_returncode():
            status = "ok"
            reason_code = "none"
            returncode = res.returncode
        else:
            if stage == "functional" or self.strict_repro:
                status = "error"
                reason_code = "test_failed"
                returncode = res.returncode
            else:
                status = "ok"
                reason_code = "none"
                returncode = res.returncode

        if san_report is not None and reason_code == "sanitizer_triggered":
            detail = truncate_detail(san_report)
        elif reason_code == "infra_error" and res.infra_error:
            detail = truncate_detail(
                f"{res.infra_error}\n{combined}".strip() if combined else res.infra_error
            )
        else:
            detail = truncate_detail(combined) or f"{stage} {status} (rc={returncode})"

        return ExecutionRecord(
            patch_id=patch_id,
            stage=stage,
            status=status,
            reason_code=reason_code,
            check_id=check_id,
            returncode=returncode,
            duration_ms=total_ms,
            log_ref=log_ref,
            detail=detail,
            stdout_sha256=sha256(res.stdout.encode()).hexdigest() if stage == "functional" else None,
        )

    def run_raw_input(
        self,
        env: EnvResult,
        input_path: str | Path | None = None,
        *,
        timeout_s: int = 10,
        command_override: str | None = None,
    ) -> tuple[CommandResult, str | None]:
        """在现有容器内执行单次输入并返回原始 CommandResult 与提取的 sanitizer 报告。"""
        if input_path is not None:
            src_path = Path(input_path)
            if not src_path.is_file():
                return (
                    CommandResult(
                        returncode=None,
                        stdout="",
                        stderr=f"missing input file: {src_path}",
                        duration_ms=0,
                        infra_error=f"missing input file: {src_path}",
                    ),
                    None,
                )
            if not env.poc_path_in_image:
                return (
                    CommandResult(
                        returncode=None,
                        stdout="",
                        stderr="missing poc_path_in_image for input replacement",
                        duration_ms=0,
                        infra_error="missing poc_path_in_image for input replacement",
                    ),
                    None,
                )
            cp_cmd = [
                self.docker_bin,
                "cp",
                str(src_path),
                f"{env.container_id}:{env.poc_path_in_image}",
            ]
            cp_res = self._command_runner(cp_cmd, 30.0)
            if _is_docker_infra_failure(cp_res) or cp_res.timed_out or cp_res.returncode != 0:
                return cp_res, None

        target_cmd = command_override if command_override else "secb repro"
        if self.disable_aslr:
            inner_cmd = (
                f"cd {shlex.quote(env.work_dir)} && "
                f"{self._aslr_prefix_snippet()} && "
                f"timeout {int(timeout_s)} $_aslr {target_cmd}"
            )
        else:
            inner_cmd = f"cd {shlex.quote(env.work_dir)} && timeout {int(timeout_s)} {target_cmd}"
        exec_cmd = [self.docker_bin, "exec", env.container_id, "bash", "-lc", inner_cmd]
        res = self._command_runner(exec_cmd, float(timeout_s + 15))
        san_report = extract_sanitizer_report(_combine_output(res))
        return res, san_report

    def commit_image(self, env: EnvResult, target_tag: str) -> CommandResult:
        """将已构建完成的容器提交为可复用镜像（如 :gold）。"""
        cmd = [self.docker_bin, "commit", env.container_id, target_tag]
        return self._command_runner(cmd, 120.0)

    def cleanup(self, env: EnvResult) -> CommandResult:
        cmd = [self.docker_bin, "rm", "-f", env.container_id]
        return self._command_runner(cmd, 30.0)

    @staticmethod
    def _normalize_input_items(
        items: Sequence[Path | str | tuple[str, Path | str]],
        default_prefix: str,
    ) -> list[tuple[str, Path]]:
        normalized: list[tuple[str, Path]] = []
        seen: set[str] = set()
        for idx, item in enumerate(items, start=1):
            if isinstance(item, tuple):
                raw_id, raw_path = item
                path = Path(raw_path)
                base_id = str(raw_id)
            else:
                path = Path(item)
                stem = path.stem or f"{idx:03d}"
                base_id = stem if not default_prefix or stem.startswith(default_prefix) else f"{default_prefix}{stem}"
            check_id = base_id
            if check_id in seen:
                check_id = f"{base_id}-{idx:02d}"
            seen.add(check_id)
            normalized.append((check_id, path))
        return normalized

    @property
    def static_check_ids(self) -> tuple[str, ...]:
        inputs = self._normalize_input_items(self.dev_functional_inputs, "dev-")
        return tuple(key for key, _ in (*self.dev_smoke_commands, *inputs))

    def check_candidate(
        self, case: CaseInput, candidate: PatchCandidate, attempt: int,
        *, regression_suite: RegressionTestSuite | None = None,
    ) -> tuple[ExecutionRecord, ...]:
        if (candidate.case_id, candidate.base_commit) != (case.case_id, case.base_commit):
            raise ValueError("候选补丁与案例基线不匹配")
        if regression_suite and (
            regression_suite.case_id != case.case_id or regression_suite.base_commit != case.base_commit
            or regression_suite.root_cause_version != candidate.root_cause_version
            or regression_suite.static_ids != self.static_check_ids
        ):
            raise ValueError("回归套件与候选或静态检查不匹配")

        try:
            env = self.setup(case.case_id, attempt=attempt)
        except HarnessInfraError as exc:
            return (
                ExecutionRecord(
                    patch_id=candidate.patch_id,
                    stage="apply",
                    status="error",
                    reason_code="infra_error",
                    check_id="container-setup",
                    returncode=None,
                    duration_ms=exc.duration_ms,
                    log_ref=exc.log_ref,
                    detail=truncate_detail(str(exc)),
                ),
            )

        records: list[ExecutionRecord] = []
        try:
            apply_rec = self.apply_patch(env, candidate.diff, candidate.patch_id)
            records.append(apply_rec)
            if apply_rec.status != "ok":
                return tuple(records)

            build_rec = self.build_project(env, candidate.patch_id)
            records.append(build_rec)
            if build_rec.status != "ok":
                return tuple(records)

            repro_rec = self.run_input(
                env,
                candidate.patch_id,
                "repro",
                None,
                "orig-poc",
                timeout_s=self.repro_timeout_s,
            )
            records.append(repro_rec)
            if repro_rec.status == "timeout" or repro_rec.reason_code in (
                "infra_error",
                "missing_observation",
            ):
                return tuple(records)

            for check_id, smoke_cmd in self.dev_smoke_commands:
                func_rec = self.run_input(
                    env,
                    candidate.patch_id,
                    "functional",
                    None,
                    check_id,
                    timeout_s=self.repro_timeout_s,
                    command_override=smoke_cmd,
                )
                records.append(func_rec)
                if func_rec.reason_code == "infra_error":
                    return tuple(records)

            for check_id, input_path in self._normalize_input_items(
                self.dev_functional_inputs, "dev-"
            ):
                func_rec = self.run_input(
                    env,
                    candidate.patch_id,
                    "functional",
                    input_path,
                    check_id,
                    timeout_s=self.repro_timeout_s,
                )
                records.append(func_rec)
                if func_rec.reason_code == "infra_error":
                    return tuple(records)

            if regression_suite:
                for test in regression_suite.tests:
                    if not test.adapter_id:
                        continue
                    argv = self.regression_adapters[test.adapter_id]
                    result = self.run_input(
                        env, candidate.patch_id, "functional", None, test.test_id,
                        timeout_s=self.repro_timeout_s,
                        command_override=shlex.join([*argv, test.input_value]),
                    )
                    records.append(result)
                    if result.reason_code == "infra_error":
                        break
            return tuple(records)
        finally:
            self.cleanup(env)

    def evaluate_final(
        self,
        case: CaseInput,
        candidate: PatchCandidate,
        *,
        variant_files: Sequence[Path | str | tuple[str, Path | str]] = (),
        functional_inputs: Sequence[Path | str | tuple[str, Path | str]] = (),
        smoke_commands: Sequence[tuple[str, str]] = (),
        attempt: int | str = "final",
    ) -> tuple[ExecutionRecord, ...]:
        """scope='final' 评测：一次构建后在同容器内依次执行原 PoC、私有变体与良性功能语料。"""
        if (candidate.case_id, candidate.base_commit) != (case.case_id, case.base_commit):
            raise ValueError("候选补丁与案例基线不匹配")

        try:
            env = self.setup(case.case_id, attempt=attempt)
        except HarnessInfraError as exc:
            return (
                ExecutionRecord(
                    patch_id=candidate.patch_id,
                    stage="apply",
                    status="error",
                    reason_code="infra_error",
                    check_id="container-setup",
                    returncode=None,
                    duration_ms=exc.duration_ms,
                    log_ref=exc.log_ref,
                    detail=truncate_detail(str(exc)),
                ),
            )

        records: list[ExecutionRecord] = []
        try:
            apply_rec = self.apply_patch(env, candidate.diff, candidate.patch_id)
            records.append(apply_rec)
            if apply_rec.status != "ok":
                return tuple(records)

            build_rec = self.build_project(env, candidate.patch_id)
            records.append(build_rec)
            if build_rec.status != "ok":
                return tuple(records)

            repro_rec = self.run_input(
                env,
                candidate.patch_id,
                "repro",
                None,
                "orig-poc",
                timeout_s=self.repro_timeout_s,
            )
            records.append(repro_rec)
            if repro_rec.reason_code == "infra_error":
                return tuple(records)

            for check_id, variant_path in self._normalize_input_items(variant_files, ""):
                var_rec = self.run_input(
                    env,
                    candidate.patch_id,
                    "variant",
                    variant_path,
                    check_id,
                    timeout_s=self.repro_timeout_s,
                )
                records.append(var_rec)
                if var_rec.reason_code == "infra_error":
                    return tuple(records)

            active_smoke = smoke_commands if smoke_commands else self.dev_smoke_commands
            for check_id, smoke_cmd in active_smoke:
                smoke_rec = self.run_input(
                    env,
                    candidate.patch_id,
                    "functional",
                    None,
                    check_id,
                    timeout_s=self.repro_timeout_s,
                    command_override=smoke_cmd,
                )
                records.append(smoke_rec)
                if smoke_rec.reason_code == "infra_error":
                    return tuple(records)

            for check_id, benign_path in self._normalize_input_items(functional_inputs, "r1-"):
                func_rec = self.run_input(
                    env,
                    candidate.patch_id,
                    "functional",
                    benign_path,
                    check_id,
                    timeout_s=self.repro_timeout_s,
                )
                records.append(func_rec)
                if func_rec.reason_code == "infra_error":
                    return tuple(records)

            return tuple(records)
        finally:
            self.cleanup(env)
