"""共享本地仓库只读工具与补丁预检工具（供 Diagnosis 与 Patcher 复用）。"""

from collections.abc import Sequence
from dataclasses import dataclass
from difflib import unified_diff
import fnmatch
from pathlib import Path
import re
import subprocess
from time import monotonic

from .observability import NoopTracer, Tracer

IGNORED_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", ".mypy_cache"}
)
PROTECTED_DIR_PREFIXES = ("tests/", "test/", "oracles/")
PROTECTED_FILENAMES = frozenset({"meta.json", "Dockerfile", "secb_helper.sh"})
BUILD_FILENAMES = frozenset({"Makefile", "GNUmakefile", "CMakeLists.txt", "configure.ac"})
MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class FileListResult:
    files: tuple[str, ...]
    truncated: bool


@dataclass(frozen=True)
class SearchHit:
    path: str
    line_no: int
    text: str


@dataclass(frozen=True)
class SearchResult:
    hits: tuple[SearchHit, ...]
    truncated: bool


@dataclass(frozen=True)
class FileSlice:
    path: str
    start_line: int
    end_line: int
    total_lines: int
    content: str
    truncated: bool


@dataclass(frozen=True)
class EditBlock:
    file: str
    old_block: str
    new_block: str


@dataclass(frozen=True)
class PatchCheckResult:
    ok: bool
    files: tuple[str, ...]
    errors: tuple[str, ...]


def _resolve_repo_path(repo_root: Path, rel_path: str) -> tuple[Path, str]:
    normalized = rel_path.replace("\\", "/").strip()
    if not normalized:
        raise ValueError("路径不能为空")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise ValueError(f"禁止使用绝对路径: {rel_path}")
    root = repo_root.resolve()
    target = (root / normalized).resolve()
    try:
        rel = target.relative_to(root).as_posix()
    except ValueError as exc:
        raise ValueError(f"路径越界（不允许跳出仓库根目录）: {rel_path}") from exc
    if any(part.lower() in IGNORED_DIRS for part in Path(rel).parts):
        raise ValueError(f"Excluded repository path: {rel_path}")
    return target, rel


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def is_protected_path(rel_path: str, *, allow_build_files: bool = False) -> str | None:
    """检查目标路径是否命中保护规则；命中则返回拒绝原因，否则返回 None。"""
    normalized = rel_path.replace("\\", "/").lstrip("./")
    if not normalized or normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return f"非法路径: {rel_path}"
    parts = normalized.split("/")
    if ".." in parts:
        return f"禁止路径穿越: {rel_path}"
    lower = normalized.lower()
    for prefix in PROTECTED_DIR_PREFIXES:
        if lower.startswith(prefix) or f"/{prefix}" in lower:
            return f"禁止修改测试或评测目录: {rel_path}"
    filename = parts[-1]
    if filename in PROTECTED_FILENAMES:
        return f"禁止修改评测保护文件: {rel_path}"
    if not allow_build_files and filename in BUILD_FILENAMES:
        return f"默认禁止修改构建脚本: {rel_path}"
    return None


def list_files(
    repo_root: Path,
    subdir: str = "",
    max_entries: int = 200,
    *,
    tracer: Tracer | None = None,
) -> FileListResult:
    if max_entries < 1:
        raise ValueError("max_entries 必须大于零")
    active_tracer = tracer or NoopTracer()
    with active_tracer.span(
        "tool.list_files", {"subdir": subdir, "max_entries": max_entries}
    ) as span:
        root = repo_root.resolve()
        start_dir = root if not subdir else _resolve_repo_path(root, subdir)[0]
        if not start_dir.is_dir():
            raise ValueError(f"目录不存在: {subdir or '.'}")

        collected: list[str] = []
        truncated = False
        stack = [start_dir]
        while stack:
            current = stack.pop()
            entries = sorted(current.iterdir(), key=lambda p: p.name)
            subdirs = []
            for entry in entries:
                if entry.name in IGNORED_DIRS or entry.is_symlink() or entry.is_junction():
                    continue
                if entry.is_dir():
                    subdirs.append(entry)
                elif entry.is_file():
                    if len(collected) >= max_entries:
                        truncated = True
                        break
                    collected.append(entry.relative_to(root).as_posix())
            if truncated:
                break
            stack.extend(reversed(subdirs))

        result = FileListResult(files=tuple(collected), truncated=truncated)
        span.set_output({"count": len(result.files), "truncated": truncated})
        return result


def search_code(
    repo_root: Path,
    pattern: str,
    path_glob: str = "",
    max_hits: int = 50,
    *,
    tracer: Tracer | None = None,
) -> SearchResult:
    if not pattern:
        raise ValueError("检索 pattern 不能为空")
    if max_hits < 1:
        raise ValueError("max_hits 必须大于零")
    regex = re.compile(pattern)
    active_tracer = tracer or NoopTracer()
    with active_tracer.span(
        "tool.search_code",
        {"pattern": pattern, "path_glob": path_glob, "max_hits": max_hits},
    ) as span:
        root = repo_root.resolve()
        all_files = list_files(root, max_entries=10_000).files
        hits: list[SearchHit] = []
        truncated = False
        deadline = monotonic() + 5
        for rel in all_files:
            if monotonic() >= deadline:
                truncated = True
                break
            if path_glob and not fnmatch.fnmatch(rel, path_glob):
                continue
            file_path = root / rel
            if file_path.stat().st_size > MAX_SEARCH_FILE_BYTES:
                continue
            raw = file_path.read_bytes()
            if _is_binary_bytes(raw[:4096]):
                continue
            text = raw.decode("utf-8", errors="replace")
            for line_no, line in enumerate(text.splitlines(), start=1):
                if monotonic() >= deadline:
                    truncated = True
                    break
                if regex.search(line):
                    if len(hits) >= max_hits:
                        truncated = True
                        break
                    hits.append(SearchHit(path=rel, line_no=line_no, text=line[:300]))
            if truncated:
                break
        result = SearchResult(hits=tuple(hits), truncated=truncated)
        span.set_output({"hits": len(result.hits), "truncated": truncated})
        return result


def read_file(
    repo_root: Path,
    rel_path: str,
    start_line: int = 1,
    end_line: int | None = None,
    max_lines: int = 200,
    *,
    tracer: Tracer | None = None,
) -> FileSlice:
    if start_line < 1 or max_lines < 1:
        raise ValueError("start_line 与 max_lines 必须大于零")
    active_tracer = tracer or NoopTracer()
    with active_tracer.span(
        "tool.read_file",
        {"path": rel_path, "start_line": start_line, "end_line": end_line},
    ) as span:
        target, rel = _resolve_repo_path(repo_root, rel_path)
        if not target.is_file():
            raise ValueError(f"文件不存在: {rel}")
        raw = target.read_bytes()
        if _is_binary_bytes(raw[:4096]):
            raise ValueError(f"禁止读取二进制文件: {rel}")
        lines = raw.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        requested_end = total if end_line is None else min(end_line, total)
        capped_end = min(requested_end, start_line + max_lines - 1)
        truncated = capped_end < requested_end or (end_line is None and capped_end < total)
        selected = lines[start_line - 1 : capped_end]
        numbered = "\n".join(
            f"{idx}: {line}" for idx, line in enumerate(selected, start=start_line)
        )
        result = FileSlice(
            path=rel,
            start_line=start_line,
            end_line=max(start_line - 1, capped_end),
            total_lines=total,
            content=numbered,
            truncated=truncated,
        )
        span.set_output(
            {"path": rel, "lines": len(selected), "total_lines": total, "truncated": truncated}
        )
        return result


def apply_edit_blocks_to_diff(
    repo_root: Path,
    edits: Sequence[EditBlock],
    *,
    allow_build_files: bool = False,
) -> str:
    """按结构化 {file, old_block, new_block} 在内存中精确替换并生成标准 unified diff。"""
    if not edits:
        raise ValueError("编辑块列表不能为空")

    root = repo_root.resolve()
    originals: dict[str, str] = {}
    revised: dict[str, str] = {}
    order: list[str] = []

    for edit in edits:
        if not edit.old_block:
            raise ValueError(f"old_block 不能为空: {edit.file}")
        target, rel = _resolve_repo_path(root, edit.file)
        reason = is_protected_path(rel, allow_build_files=allow_build_files)
        if reason is not None:
            raise ValueError(reason)
        if not target.is_file():
            raise ValueError(f"目标文件不存在: {rel}")
        if rel not in originals:
            content = target.read_text(encoding="utf-8").replace("\r\n", "\n")
            originals[rel] = content
            revised[rel] = content
            order.append(rel)

        old_norm = edit.old_block.replace("\r\n", "\n")
        new_norm = edit.new_block.replace("\r\n", "\n")
        current = revised[rel]
        matches = current.count(old_norm)
        if matches == 0:
            raise ValueError(f"文件 {rel} 中未找到匹配的 old_block")
        if matches > 1:
            raise ValueError(f"文件 {rel} 中 old_block 匹配到 {matches} 处，请补充上下文保证唯一")
        revised[rel] = current.replace(old_norm, new_norm, 1)

    chunks: list[str] = []
    for rel in order:
        if originals[rel] == revised[rel]:
            continue
        file_diff = "".join(
            unified_diff(
                originals[rel].splitlines(keepends=True),
                revised[rel].splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        if file_diff:
            chunks.append(f"diff --git a/{rel} b/{rel}\n{file_diff}")

    combined = "".join(chunks)
    if not combined:
        raise ValueError("编辑块未产生任何有效代码改动")
    if not combined.endswith("\n"):
        combined += "\n"
    return combined


def extract_diff_files(diff: str) -> tuple[str, ...]:
    """从 unified diff 中提取被修改的目标文件列表。"""
    files: list[str] = []
    for line in diff.replace("\r\n", "\n").splitlines():
        if line.startswith("+++ "):
            path_part = line[4:].split("\t", 1)[0].strip()
            if path_part == "/dev/null":
                continue
            if path_part.startswith("b/"):
                path_part = path_part[2:]
            if path_part not in files:
                files.append(path_part)
    return tuple(files)


def check_patch(
    repo_root: Path,
    diff: str,
    *,
    allow_build_files: bool = False,
    run_git_check: bool = True,
    tracer: Tracer | None = None,
) -> PatchCheckResult:
    """对候选 unified diff 执行格式、路径安全、保护目录拦截与 git apply --check 预检。"""
    active_tracer = tracer or NoopTracer()
    normalized = diff.replace("\r\n", "\n")
    with active_tracer.span("tool.check_patch", {"bytes": len(normalized)}) as span:
        errors: list[str] = []
        if not normalized.strip():
            result = PatchCheckResult(ok=False, files=(), errors=("补丁内容为空",))
            span.set_output({"ok": False, "errors": result.errors})
            return result

        if "@@ " not in normalized or "--- " not in normalized or "+++ " not in normalized:
            errors.append("不是合法的 unified diff 格式")

        files = extract_diff_files(normalized)
        if not files:
            errors.append("未能从 diff 中解析出目标文件路径")

        for rel in files:
            reason = is_protected_path(rel, allow_build_files=allow_build_files)
            if reason is not None:
                errors.append(reason)

        if not errors and run_git_check and (repo_root / ".git").exists():
            try:
                proc = subprocess.run(
                    ["git", "apply", "--check", "-"],
                    cwd=repo_root,
                    input=normalized.encode("utf-8"),
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode != 0:
                    stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                    errors.append(f"git apply --check 失败: {stderr or proc.returncode}")
            except subprocess.TimeoutExpired:
                errors.append("git apply --check 超时")
            except OSError as exc:
                errors.append(f"无法执行 git apply --check: {exc}")

        result = PatchCheckResult(ok=not errors, files=files, errors=tuple(errors))
        span.set_output({"ok": result.ok, "files": result.files, "errors": result.errors})
        return result
