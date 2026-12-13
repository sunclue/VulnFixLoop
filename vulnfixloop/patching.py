"""补丁生成模块：保留 mock 入口，提供面向真实 Git 仓库的独立会话 LLMPatcher。"""

from dataclasses import dataclass
from difflib import unified_diff
import json
from pathlib import Path
import re
from typing import Any

from .contracts import Budget, CaseInput, PatchCandidate, RootCauseReport, Usage, VerifyReport
from .llm import OpenAICompatibleClient
from .observability import NoopTracer, Tracer
from .tools import (
    EditBlock,
    apply_edit_blocks_to_diff,
    check_patch,
    parse_tool_timeout,
    read_file,
    search_code,
)

LINE_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)

PATCHER_SYSTEM_PROMPT = """你是一个安全漏洞补丁生成器（Patcher）。你会收到结构化的根因报告、目标源码片段以及历史验证失败反馈。

你必须严格遵守以下规则：
1. 最小修改原则：只做恢复安全不变量所必需的最小改动，不要无关重构或格式化。
2. 禁止修改测试文件、构建脚本与评测配置（如 tests/、test/、oracles/、Makefile、CMakeLists.txt、Dockerfile、secb_helper.sh、meta.json）。
3. 禁止引入新的第三方依赖。
4. 禁止针对特定 PoC 字面量做硬编码特判，必须按根因修复漏洞机制并遵守 preserve 列表中的兼容性要求。
5. 如果历史反馈中列出了已证实的修复要求，新补丁必须同时满足这些要求，且不能重复提交已失败的完全相同补丁。

你必须只输出严格 JSON（不要输出其他解释文本），格式为以下二选一：
方案 A（提交补丁编辑块，可选 check_timeout 调节本地 git apply 校验超时，单位秒，默认 120）：
{
  "rationale": "简述为何该改动恢复了安全不变量并保持合法行为",
  "check_timeout": 120,
  "edits": [
    {
      "file": "相对仓库根目录的文件路径",
      "old_block": "文件中精确存在的原始代码片段（包含足够上下文确保唯一匹配）",
      "new_block": "替换后的代码片段"
    }
  ]
}

方案 B（仅当缺少必要头文件或调用方定义时，请求只读补读文件，可选 timeout 单位秒，默认 120）：
{
  "need_files": [
    {"path": "相对路径", "start_line": 1, "end_line": 120, "timeout": 120}
  ]
}
"""


class PatchGenerationError(RuntimeError):
    """Patcher 在局部重试或预算限制内无法生成合法且不重复的候选补丁。"""

    def __init__(self, message: str, *, errors: tuple[str, ...], usage: Usage):
        super().__init__(message)
        self.errors = errors
        self.usage = usage


@dataclass(frozen=True)
class PatcherConfig:
    max_local_retries: int = 10
    max_extra_reads: int = 50
    context_padding_lines: int = 40
    max_read_lines: int = 200
    allow_build_files: bool = False


def propose_patch(
    case: CaseInput,
    root_cause: RootCauseReport,
    feedback: tuple[VerifyReport, ...],
    budget: Budget,
) -> PatchCandidate:
    """Mock 联调入口，供 MockHarness 场景与基础图流转单测使用。"""
    del budget
    original = "    return value or 'system'\n"
    if original not in case.source:
        raise ValueError("模拟案例的源文件基线不匹配")

    replacement = "    return (value or 'system').strip()\n"
    if feedback:
        replacement = "    return (value or '').strip() or 'system'\n"
    revised = case.source.replace(original, replacement, 1)
    diff = "".join(
        unified_diff(
            case.source.splitlines(keepends=True),
            revised.splitlines(keepends=True),
            fromfile="a/settings.py",
            tofile="b/settings.py",
        )
    )
    return PatchCandidate(
        case_id=case.case_id,
        base_commit=case.base_commit,
        root_cause_version=root_cause.version,
        diff=diff,
        usage=Usage(tool_calls=1, duration_ms=20),
    )


def _parse_repair_target(target: str) -> tuple[str, tuple[int, int] | None, str | None]:
    cleaned = target.strip().replace("\\", "/")
    if ":" not in cleaned:
        return cleaned, None, None
    path_part, spec = cleaned.split(":", 1)
    path_part = path_part.strip()
    spec = spec.strip()
    if not spec:
        return path_part, None, None
    match = LINE_RANGE_RE.match(spec)
    if match:
        start = max(1, int(match.group(1)))
        end = int(match.group(2)) if match.group(2) else start
        return path_part, (start, max(start, end)), None
    return path_part, None, spec


def _collect_repair_requirements(feedback: tuple[VerifyReport, ...]) -> list[dict[str, str]]:
    """按 check_id 聚合历史开发期已证实失败要求，供下一候选全量复验。"""
    by_check: dict[str, dict[str, str]] = {}
    order: list[str] = []
    for round_idx, report in enumerate(feedback, start=1):
        failed_checks = [check for check in report.checks if check.result == "fail"]
        if failed_checks:
            for check in failed_checks:
                key = f"{check.stage}:{check.check_id}"
                if key not in by_check:
                    order.append(key)
                by_check[key] = {
                    "round": str(round_idx),
                    "stage": check.stage,
                    "check_id": check.check_id,
                    "detail": check.detail,
                }
        elif report.failure_type != "none":
            key = f"round-{round_idx}:{report.failure_type}"
            if key not in by_check:
                order.append(key)
            by_check[key] = {
                "round": str(round_idx),
                "stage": report.failure_type,
                "check_id": key,
                "detail": report.detail,
            }
    return [by_check[key] for key in order]


def _parse_model_payload(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if not text:
        raise ValueError("模型输出为空")
    candidates = [text]
    fenced = FENCED_JSON_RE.search(text)
    if fenced:
        candidates.append(fenced.group(1).strip())
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(text[first_brace : last_brace + 1])

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("无法从模型响应中解析合法 JSON 对象")


def _extract_edit_blocks(payload: dict[str, Any]) -> list[EditBlock]:
    raw_edits = payload.get("edits")
    if not isinstance(raw_edits, list) or not raw_edits:
        raise ValueError("JSON 中缺少非空的 edits 列表")
    blocks: list[EditBlock] = []
    for idx, item in enumerate(raw_edits, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"edits[{idx}] 必须是对象")
        file_path = item.get("file")
        old_block = item.get("old_block")
        new_block = item.get("new_block")
        if (
            not isinstance(file_path, str)
            or not isinstance(old_block, str)
            or not isinstance(new_block, str)
        ):
            raise ValueError(f"edits[{idx}] 必须包含字符串字段 file、old_block、new_block")
        blocks.append(EditBlock(file=file_path, old_block=old_block, new_block=new_block))
    return blocks


class LLMPatcher:
    """面向真实本地仓库的独立会话 Patcher，可直接注入 build_graph()。"""

    def __init__(
        self,
        client: OpenAICompatibleClient,
        *,
        config: PatcherConfig | None = None,
        tracer: Tracer | None = None,
    ):
        self.client = client
        self.config = config or PatcherConfig()
        self.tracer = tracer or NoopTracer()

    def _load_target_snippets(
        self,
        repo_root: Path,
        root_cause: RootCauseReport,
        budget: Budget,
        usage: Usage,
    ) -> tuple[list[str], Usage]:
        snippets: list[str] = []
        loaded_windows: set[tuple[str, int, int | None]] = set()

        for target in root_cause.repair_targets:
            rel_path, line_range, symbol = _parse_repair_target(target)
            if not rel_path:
                continue

            start_line = 1
            end_line: int | None = self.config.max_read_lines
            if line_range is not None:
                start_line = max(1, line_range[0] - self.config.context_padding_lines)
                end_line = line_range[1] + self.config.context_padding_lines
            elif symbol is not None:
                try:
                    usage = usage.add(Usage(tool_calls=1))
                    found = search_code(
                        repo_root,
                        re.escape(symbol),
                        path_glob=rel_path,
                        max_hits=5,
                        tracer=self.tracer,
                    )
                    if found.hits:
                        hit_line = found.hits[0].line_no
                        start_line = max(1, hit_line - self.config.context_padding_lines)
                        end_line = hit_line + self.config.context_padding_lines
                except (ValueError, TimeoutError):
                    pass

            window_key = (rel_path, start_line, end_line)
            if window_key in loaded_windows:
                continue
            loaded_windows.add(window_key)
            try:
                usage = usage.add(Usage(tool_calls=1))
                sliced = read_file(
                    repo_root,
                    rel_path,
                    start_line=start_line,
                    end_line=end_line,
                    max_lines=self.config.max_read_lines,
                    tracer=self.tracer,
                )
                header = (
                    f"### 文件 `{sliced.path}`（第 {sliced.start_line}-{sliced.end_line} 行，"
                    f"共 {sliced.total_lines} 行）"
                )
                snippets.append(f"{header}\n```\n{sliced.content}\n```")
            except (ValueError, TimeoutError) as exc:
                snippets.append(f"### 目标 `{target}` 读取失败：{exc}")

        return snippets, usage

    def _build_initial_prompt(
        self,
        case: CaseInput,
        root_cause: RootCauseReport,
        snippets: list[str],
        requirements: list[dict[str, str]],
        seen_patch_ids: set[str],
    ) -> str:
        sections: list[str] = [
            f"## 案例信息\n- case_id: `{case.case_id}`\n- base_commit: `{case.base_commit}`\n"
            f"- lang: `{case.lang}` / sanitizer: `{case.sanitizer}`\n- 漏洞描述: {case.description}",
            "## 当前根因报告\n"
            f"- version: {root_cause.version}\n"
            f"- claim: {root_cause.claim}\n"
            f"- repair_targets: {', '.join(root_cause.repair_targets)}\n"
            + "- preserve（必须维持的合法行为）:\n"
            + "\n".join(f"  - {item}" for item in root_cause.preserve),
        ]
        if root_cause.evidence_refs:
            ev_lines = [
                f"  - [{ev.evidence_id}] ({ev.kind}) {ev.artifact_ref}@{ev.locator}: {ev.summary}"
                for ev in root_cause.evidence_refs
            ]
            sections.append("## 证据引用\n" + "\n".join(ev_lines))

        if snippets:
            sections.append("## 目标源码片段\n" + "\n\n".join(snippets))

        if requirements:
            req_lines = [
                f"  - [第{r['round']}轮 {r['stage']}/{r['check_id']}] {r['detail']}"
                for r in requirements
            ]
            sections.append(
                "## 历史已证实的修复要求（本次补丁必须全部满足）\n" + "\n".join(req_lines)
            )
        if seen_patch_ids:
            sections.append(
                f"## 去重提示\n已有 {len(seen_patch_ids)} 个历史候选失败，请提出实质不同的修复方案。"
            )
        return "\n\n".join(sections)

    def _handle_need_files(
        self,
        repo_root: Path,
        raw_requests: Any,
        budget: Budget,
        usage: Usage,
    ) -> tuple[str, Usage]:
        del budget
        if not isinstance(raw_requests, list) or not raw_requests:
            raise ValueError("need_files 必须是非空列表")
        blocks: list[str] = []
        for item in raw_requests:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                blocks.append(f"- 非法补读项: {item}")
                continue
            path = item["path"]
            start_line = int(item.get("start_line", 1) or 1)
            end_line = item.get("end_line")
            end_line_int = int(end_line) if end_line is not None else None
            try:
                timeout_s = parse_tool_timeout(item.get("timeout"))
                usage = usage.add(Usage(tool_calls=1))
                sliced = read_file(
                    repo_root,
                    path,
                    start_line=start_line,
                    end_line=end_line_int,
                    max_lines=self.config.max_read_lines,
                    timeout=timeout_s,
                    tracer=self.tracer,
                )
                blocks.append(
                    f"### 补读 `{sliced.path}`（第 {sliced.start_line}-{sliced.end_line} 行，"
                    f"共 {sliced.total_lines} 行）\n```\n{sliced.content}\n```"
                )
            except (ValueError, TypeError, TimeoutError) as exc:
                blocks.append(f"### 补读 `{path}` 失败：{exc}")
        return "\n\n".join(blocks) + "\n\n请基于以上信息直接输出包含 `edits` 的严格 JSON。", usage

    def __call__(
        self,
        case: CaseInput,
        root_cause: RootCauseReport,
        feedback: tuple[VerifyReport, ...],
        budget: Budget,
    ) -> PatchCandidate:
        if root_cause.status != "ready":
            raise ValueError("根因报告尚未就绪（status != 'ready'），不能生成补丁")
        repo_root = Path(case.snapshot_ref)
        if not repo_root.is_dir():
            raise ValueError(f"仓库快照目录不存在: {case.snapshot_ref}")

        usage = Usage()
        if budget.max_loops < 1:
            raise PatchGenerationError(
                "剩余修复循环预算不足，无法生成新候选补丁",
                errors=("budget_exhausted",),
                usage=usage,
            )

        with self.tracer.span(
            "patcher.propose",
            {
                "case_id": case.case_id,
                "root_cause_version": root_cause.version,
                "feedback_rounds": len(feedback),
            },
            as_type="agent",
        ) as span:
            snippets, usage = self._load_target_snippets(repo_root, root_cause, budget, usage)
            requirements = _collect_repair_requirements(feedback)
            seen_patch_ids = {report.patch_id for report in feedback}

            # 独立会话：每次候选生成从全新 messages 开始，不继承历史对话
            messages: list[dict[str, str]] = [
                {"role": "system", "content": PATCHER_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": self._build_initial_prompt(
                        case, root_cause, snippets, requirements, seen_patch_ids
                    ),
                },
            ]

            extra_reads_used = 0
            retries_used = 0
            last_errors: list[str] = []

            while True:
                response = self.client.chat(
                    messages,
                    name="patcher.generate",
                    metadata={
                        "case_id": case.case_id,
                        "root_cause_version": root_cause.version,
                        "retry": retries_used,
                        "extra_reads": extra_reads_used,
                    },
                )
                usage = usage.add(response.usage)
                messages.append({"role": "assistant", "content": response.content})

                try:
                    payload = _parse_model_payload(response.content)
                except ValueError as exc:
                    err = str(exc)
                    last_errors.append(err)
                    if retries_used < self.config.max_local_retries:
                        retries_used += 1
                        messages.append(
                            {
                                "role": "user",
                                "content": f"响应格式错误：{err}。请仅输出合法 JSON。",
                            }
                        )
                        continue
                    span.set_output({"ok": False, "error_count": len(last_errors)})
                    raise PatchGenerationError(
                        "补丁生成失败：模型响应格式持续无效",
                        errors=tuple(last_errors),
                        usage=usage,
                    ) from exc

                if "need_files" in payload and "edits" not in payload:
                    if extra_reads_used < self.config.max_extra_reads:
                        extra_reads_used += 1
                        try:
                            supplement, usage = self._handle_need_files(
                                repo_root, payload["need_files"], budget, usage
                            )
                            messages.append({"role": "user", "content": supplement})
                            continue
                        except ValueError as exc:
                            err = str(exc)
                    else:
                        err = "补读次数已达上限，请直接输出包含 edits 的 JSON"

                    last_errors.append(err)
                    if retries_used < self.config.max_local_retries:
                        retries_used += 1
                        messages.append({"role": "user", "content": err})
                        continue
                    fail_out: dict[str, Any] = {"ok": False, "error_count": len(last_errors)}
                    if self.tracer.capture_content:
                        fail_out["errors"] = list(last_errors)
                    span.set_output(fail_out)
                    raise PatchGenerationError(
                        "补丁生成失败：补读受限且未输出有效 edits",
                        errors=tuple(last_errors),
                        usage=usage,
                    )

                try:
                    raw_check_timeout = payload.get("check_timeout", payload.get("timeout"))
                    check_timeout = parse_tool_timeout(raw_check_timeout)
                    edit_blocks = _extract_edit_blocks(payload)
                    diff = apply_edit_blocks_to_diff(
                        repo_root,
                        edit_blocks,
                        allow_build_files=self.config.allow_build_files,
                    )
                except ValueError as exc:
                    err = str(exc)
                    last_errors.append(err)
                    if retries_used < self.config.max_local_retries:
                        retries_used += 1
                        messages.append(
                            {
                                "role": "user",
                                "content": f"编辑块应用失败：{err}。请检查目标路径与 old_block 唯一性后重新输出 JSON。",
                            }
                        )
                        continue
                    fail_out = {"ok": False, "error_count": len(last_errors)}
                    if self.tracer.capture_content:
                        fail_out["errors"] = list(last_errors)
                    span.set_output(fail_out)
                    raise PatchGenerationError(
                        "补丁生成失败：编辑块无法转换为有效 diff",
                        errors=tuple(last_errors),
                        usage=usage,
                    ) from exc

                usage = usage.add(Usage(tool_calls=1))
                check_res = check_patch(
                    repo_root,
                    diff,
                    allow_build_files=self.config.allow_build_files,
                    run_git_check=True,
                    timeout=check_timeout,
                    tracer=self.tracer,
                )
                if not check_res.ok:
                    err = "; ".join(check_res.errors)
                    last_errors.append(err)
                    if retries_used < self.config.max_local_retries:
                        retries_used += 1
                        messages.append(
                            {
                                "role": "user",
                                "content": f"本地候选检查未通过：{err}。请修正后重新输出 JSON。",
                            }
                        )
                        continue
                    span.set_output({"ok": False, "error_count": len(last_errors)})
                    raise PatchGenerationError(
                        "补丁生成失败：本地候选检查持续未通过",
                        errors=tuple(last_errors),
                        usage=usage,
                    )

                candidate = PatchCandidate(
                    case_id=case.case_id,
                    base_commit=case.base_commit,
                    root_cause_version=root_cause.version,
                    diff=diff,
                    usage=usage,
                )
                if candidate.patch_id in seen_patch_ids:
                    err = f"生成的补丁与历史失败候选重复（patch_id={candidate.patch_id[:12]}）"
                    last_errors.append(err)
                    if retries_used < self.config.max_local_retries:
                        retries_used += 1
                        messages.append(
                            {
                                "role": "user",
                                "content": f"{err}。请更换修复策略并输出新的 edits JSON。",
                            }
                        )
                        continue
                    span.set_output({"ok": False, "error_count": len(last_errors)})
                    raise PatchGenerationError(
                        "补丁生成失败：持续产出与历史重复的候选补丁",
                        errors=tuple(last_errors),
                        usage=usage,
                    )

                ok_out: dict[str, Any] = {
                    "ok": True,
                    "patch_id": candidate.patch_id,
                    "file_count": len(check_res.files),
                    "retries": retries_used,
                    "extra_reads": extra_reads_used,
                }
                if self.tracer.capture_content:
                    ok_out["diff"] = candidate.diff
                span.set_output(ok_out)
                return candidate
