"""离线变体生成与配对过滤、R0/R1 回归差分及决策门 V1–V4（Oracle Pipeline）。

严格对齐 docs/specs/oracle-eval.md §2 与 §5：
- 层 1 结构化变异算子：二进制变异、字段边界二分搜索、文本脚本变异、argv 参数变异；
- 四态分类（same_crash / other_crash / oracle_passing / other_failure）与配对过滤；
- R0 冒烟与 R1 良性语料差分（黄金参照 2x 稳定性过滤 + 输出归一化）；
- OracleManifest 序列化与 V1–V4 决策门自动评估。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
import math
import os
from pathlib import Path
import random
import re
import statistics
import struct
import tempfile
from typing import Any, Literal

from .contracts import SCHEMA_VERSION

OutcomeKind = Literal["same_crash", "other_crash", "oracle_passing", "other_failure"]

# ---------------------------------------------------------------------------
# 常量定义
# ---------------------------------------------------------------------------

MAGIC_BYTES: tuple[int, ...] = (0x00, 0xFF, 0x7F, 0x80)
INT16_BOUNDARIES: tuple[int, ...] = (0, 1, 255, 256, 32767, 65535)
INT32_BOUNDARIES: tuple[int, ...] = (
    0,
    1,
    255,
    256,
    32767,
    65535,
    0x7FFFFFFF,
    0xFFFFFFFF,
)
TEXT_INT_BOUNDARIES: tuple[int, ...] = (0, -1, 1, 2, 16, 17, 255, 256, 65535, 2147483647)
ARGV_INT_BOUNDARIES: tuple[int, ...] = (0, 1, 255, 256, 65535, 2147483647)
TIMEOUT_RETURN_CODES: frozenset[int] = frozenset({124, 137})

_RUNTIME_FRAME_PREFIXES: tuple[str, ...] = (
    "__asan",
    "__msan",
    "__ubsan",
    "__tsan",
    "__lsan",
    "__sanitizer",
    "__interceptor",
    "interceptor_",
    "asan_",
)


# ---------------------------------------------------------------------------
# 层 1：结构化变异算子（确定性 seed）
# ---------------------------------------------------------------------------


def mutate_binary(
    seed_bytes: bytes,
    *,
    max_candidates: int = 30,
    seed: int = 42,
) -> list[tuple[str, bytes]]:
    """对二进制 PoC 种子执行层 1 结构化变异。

    覆盖四类算子并按轮询交错采样，保证在给定 max_candidates 下兼具多样性与确定性：
    1. 位翻转（1–8 bit）
    2. 关键字节替换（0x00 / 0xFF / 0x7F / 0x80）
    3. 小块复制 / 删除（8–256B，对短输入自适应块长）
    4. 文件头附近 2/4 字节整数边界替换（0 / 1 / 255 / 256 / 32767 / 65535 / 0x7fffffff / 0xffffffff）
    """
    if not seed_bytes or max_candidates <= 0:
        return []

    rng = random.Random(seed)
    n = len(seed_bytes)

    bitflip_pool: list[tuple[str, bytes]] = []
    magic_pool: list[tuple[str, bytes]] = []
    chunk_pool: list[tuple[str, bytes]] = []
    header_pool: list[tuple[str, bytes]] = []

    pool_budget = max(max_candidates, 16)

    # 1) 位翻转（1–8 bit）
    for _ in range(pool_budget):
        buf = bytearray(seed_bytes)
        n_bits = rng.randint(1, 8)
        start_pos = rng.randrange(n)
        for _bit in range(n_bits):
            pos = (start_pos + rng.randint(0, min(3, n - 1))) % n
            bit = rng.randrange(8)
            buf[pos] ^= 1 << bit
        bitflip_pool.append((f"bitflip:off={start_pos}:bits={n_bits}", bytes(buf)))

    # 2) 关键字节替换（0x00 / 0xFF / 0x7F / 0x80）
    for _ in range(pool_budget):
        pos = rng.randrange(n)
        val = rng.choice(MAGIC_BYTES)
        if seed_bytes[pos] == val:
            alt_vals = [b for b in MAGIC_BYTES if b != seed_bytes[pos]]
            val = rng.choice(alt_vals)
        buf = bytearray(seed_bytes)
        buf[pos] = val
        magic_pool.append((f"magic_byte:off={pos}:val=0x{val:02x}", bytes(buf)))

    # 3) 小块复制 / 删除（8–256B，短输入自适应）
    min_chunk = 8 if n >= 8 else 1
    max_dup_chunk = min(256, n)
    max_del_chunk = min(256, n - 1) if n > 1 else 0
    for idx in range(pool_budget):
        do_delete = (idx % 2 == 1) and max_del_chunk >= min_chunk
        if do_delete:
            size = rng.randint(min_chunk, max_del_chunk)
            start = rng.randint(0, n - size)
            mutated = seed_bytes[:start] + seed_bytes[start + size :]
            chunk_pool.append((f"chunk_del:off={start}:len={size}", mutated))
        else:
            size = rng.randint(min_chunk, max_dup_chunk)
            start = rng.randint(0, n - size)
            chunk = seed_bytes[start : start + size]
            insert_at = start + size
            mutated = seed_bytes[:insert_at] + chunk + seed_bytes[insert_at:]
            chunk_pool.append((f"chunk_dup:off={start}:len={size}", mutated))

    # 4) 文件头附近 2/4 字节整数边界替换
    header_limit = min(n, 64)
    header_entries: list[tuple[str, bytes]] = []
    if header_limit >= 2:
        u16_offsets = list(range(0, header_limit - 1, 2))
        if header_limit - 2 not in u16_offsets:
            u16_offsets.append(header_limit - 2)
        for off in u16_offsets:
            for val in INT16_BOUNDARIES:
                packed = struct.pack("<H", val)
                mutated = seed_bytes[:off] + packed + seed_bytes[off + 2 :]
                header_entries.append((f"hdr_u16:off={off}:val={val}", mutated))
    if header_limit >= 4:
        u32_offsets = list(range(0, header_limit - 3, 4))
        if header_limit - 4 not in u32_offsets:
            u32_offsets.append(header_limit - 4)
        for off in u32_offsets:
            for val in INT32_BOUNDARIES:
                packed = struct.pack("<I", val)
                mutated = seed_bytes[:off] + packed + seed_bytes[off + 4 :]
                header_entries.append((f"hdr_u32:off={off}:val={val}", mutated))
    rng.shuffle(header_entries)
    header_pool.extend(header_entries[:pool_budget])

    # 按四类算子轮询交错合并并去重
    pools = [header_pool, bitflip_pool, magic_pool, chunk_pool]
    cursors = [0, 0, 0, 0]
    seen: set[bytes] = {seed_bytes}
    results: list[tuple[str, bytes]] = []

    while len(results) < max_candidates:
        progressed = False
        for i, pool in enumerate(pools):
            while cursors[i] < len(pool):
                label, payload = pool[cursors[i]]
                cursors[i] += 1
                if payload not in seen:
                    seen.add(payload)
                    results.append((label, payload))
                    progressed = True
                    break
            if len(results) >= max_candidates:
                break
        if not progressed:
            break

    return results


def binary_search_boundary(
    base_bytes: bytes,
    offset: int,
    width: int,
    is_crash: Callable[[bytes], bool],
    *,
    byteorder: Literal["little", "big"] = "little",
    signed: bool = False,
    probe_low: int | None = None,
    probe_high: int | None = None,
) -> tuple[bytes, bytes] | None:
    """对二进制字段执行临界值二分搜索，返回 (crash_sample, non_crash_sample)。

    若字段越界、位宽不受支持，或探测范围内不存在崩溃/不崩溃翻转点，返回 None。
    """
    if width not in (1, 2, 4, 8):
        raise ValueError(f"不支持的字段宽度 width={width}，仅支持 1/2/4/8")
    if offset < 0 or offset + width > len(base_bytes):
        return None

    bits = width * 8
    if signed:
        min_val = -(1 << (bits - 1))
        max_val = (1 << (bits - 1)) - 1
    else:
        min_val = 0
        max_val = (1 << bits) - 1

    if probe_low is not None:
        min_val = max(min_val, probe_low)
    if probe_high is not None:
        max_val = min(max_val, probe_high)
    if min_val >= max_val:
        return None

    orig_val = int.from_bytes(
        base_bytes[offset : offset + width], byteorder=byteorder, signed=signed
    )
    orig_val = max(min_val, min(max_val, orig_val))

    def patch_value(val: int) -> bytes:
        encoded = int(val).to_bytes(width, byteorder=byteorder, signed=signed)
        return base_bytes[:offset] + encoded + base_bytes[offset + width :]

    cache: dict[int, bool] = {}

    def eval_value(val: int) -> bool:
        if val not in cache:
            cache[val] = bool(is_crash(patch_value(val)))
        return cache[val]

    orig_crash = eval_value(orig_val)

    # 构造从 orig_val 向两侧指数步进 + 关键边界的探测序列
    probes: list[int] = []
    seen_probes: set[int] = {orig_val}

    def add_probe(v: int) -> None:
        if min_val <= v <= max_val and v not in seen_probes:
            seen_probes.add(v)
            probes.append(v)

    if probe_low is not None:
        add_probe(min_val)
    if probe_high is not None:
        add_probe(max_val)

    step = 1
    span = max_val - min_val
    while step <= span:
        add_probe(orig_val - step)
        add_probe(orig_val + step)
        step <<= 1

    for anchor in (
        min_val,
        max_val,
        0,
        1,
        -1,
        127,
        128,
        255,
        256,
        32767,
        32768,
        65535,
        65536,
        0x7FFFFFFF,
        0xFFFFFFFF,
    ):
        add_probe(anchor)

    opposite_val: int | None = None
    for candidate_val in probes:
        if eval_value(candidate_val) != orig_crash:
            opposite_val = candidate_val
            break

    if opposite_val is None:
        return None

    if orig_crash:
        crash_val, safe_val = orig_val, opposite_val
    else:
        crash_val, safe_val = opposite_val, orig_val

    while abs(crash_val - safe_val) > 1:
        mid = (crash_val + safe_val) // 2
        if mid == crash_val or mid == safe_val:
            break
        if eval_value(mid):
            crash_val = mid
        else:
            safe_val = mid

    return patch_value(crash_val), patch_value(safe_val)


_TEXT_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])(?P<num>0[xX][0-9a-fA-F]+|-?\d+)(?![A-Za-z0-9_.])"
)
_ARRAY_CTOR_RE = re.compile(
    r"(?P<prefix>\b(?:new\s+Array|Array\.new|Array)\s*\(\s*)(?P<num>\d+)(?P<suffix>\s*\))"
)
_ARRAY_LIT_RE = re.compile(r"\[(?P<body>[^\[\]\n]{1,120})\]")
_LOOP_BOUND_RE = re.compile(
    r"(?P<prefix>(?:for|while)\s*\([^\n)]*?(?:<=|>=|<|>)\s*)(?P<num>-?\d+)"
)
_RUBY_TIMES_RE = re.compile(r"(?P<num>\d+)(?P<suffix>\.times\b)")
_STR_REPEAT_RE = re.compile(r"(?P<prefix>\.repeat\s*\(\s*)(?P<num>\d+)(?P<suffix>\s*\))")
_STR_LIT_RE = re.compile(r"(?P<quote>['\"])(?P<body>[^'\"\\\n]{1,64})(?P=quote)")


def _parse_int_literal(raw: str) -> int:
    return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)


def mutate_text_script(
    seed_text: str,
    *,
    max_candidates: int = 30,
    seed: int = 42,
    syntax_checker: Callable[[str], bool] | None = None,
) -> list[tuple[str, str]]:
    """对文本脚本（JS / Ruby 等）执行结构化变异，并支持语法预检过滤。

    覆盖数字字面量、数组构造/字面量边界、循环上界与字符串长度/重复次数。
    """
    if not seed_text or max_candidates <= 0:
        return []

    rng = random.Random(seed)

    loop_pool: list[tuple[str, str]] = []
    array_pool: list[tuple[str, str]] = []
    num_pool: list[tuple[str, str]] = []
    str_pool: list[tuple[str, str]] = []

    # 1) 循环上界变异
    for idx, match in enumerate(_LOOP_BOUND_RE.finditer(seed_text)):
        orig = int(match.group("num"))
        targets = [orig - 1, orig + 1, orig * 2, 0, 1, 17, 256, 4096]
        for val in targets:
            if val == orig:
                continue
            start, end = match.span("num")
            mutated = seed_text[:start] + str(val) + seed_text[end:]
            loop_pool.append((f"loop_bound:idx={idx}:val={val}", mutated))

    for idx, match in enumerate(_RUBY_TIMES_RE.finditer(seed_text)):
        orig = int(match.group("num"))
        for val in (orig - 1, orig + 1, orig * 2, 0, 1, 17, 256):
            if val < 0 or val == orig:
                continue
            start, end = match.span("num")
            mutated = seed_text[:start] + str(val) + seed_text[end:]
            loop_pool.append((f"loop_times:idx={idx}:val={val}", mutated))

    # 2) 数组构造与数组字面量边界变异
    for idx, match in enumerate(_ARRAY_CTOR_RE.finditer(seed_text)):
        orig = int(match.group("num"))
        for val in (0, 1, max(0, orig - 1), orig + 1, orig * 2, 17, 256, 65535):
            if val == orig:
                continue
            start, end = match.span("num")
            mutated = seed_text[:start] + str(val) + seed_text[end:]
            array_pool.append((f"array_ctor:idx={idx}:val={val}", mutated))

    for idx, match in enumerate(_ARRAY_LIT_RE.finditer(seed_text)):
        body = match.group("body").strip()
        if not body:
            continue
        start, end = match.span()
        # 置空
        array_pool.append((f"array_empty:idx={idx}", seed_text[:start] + "[]" + seed_text[end:]))
        # 扩充元素数量
        for factor in (2, 8):
            expanded = ", ".join([body] * factor)
            array_pool.append(
                (f"array_grow:idx={idx}:x{factor}", seed_text[:start] + f"[{expanded}]" + seed_text[end:])
            )

    # 3) 字符串长度与 repeat 变异
    for idx, match in enumerate(_STR_REPEAT_RE.finditer(seed_text)):
        orig = int(match.group("num"))
        for val in (0, 1, max(0, orig - 1), orig + 1, orig * 2, 256, 4096):
            if val == orig:
                continue
            start, end = match.span("num")
            mutated = seed_text[:start] + str(val) + seed_text[end:]
            str_pool.append((f"str_repeat:idx={idx}:val={val}", mutated))

    for idx, match in enumerate(_STR_LIT_RE.finditer(seed_text)):
        quote = match.group("quote")
        body = match.group("body")
        start, end = match.span()
        str_pool.append(
            (f"str_empty:idx={idx}", seed_text[:start] + f"{quote}{quote}" + seed_text[end:])
        )
        grown = (body * max(2, 64 // max(1, len(body))))[:256]
        str_pool.append(
            (f"str_grow:idx={idx}:len={len(grown)}", seed_text[:start] + f"{quote}{grown}{quote}" + seed_text[end:])
        )

    # 4) 通用数字字面量替换
    for idx, match in enumerate(_TEXT_NUM_RE.finditer(seed_text)):
        raw = match.group("num")
        orig = _parse_int_literal(raw)
        replacements = [orig - 1, orig + 1, orig * 2, *TEXT_INT_BOUNDARIES]
        start, end = match.span("num")
        for val in replacements:
            if val == orig:
                continue
            mutated = seed_text[:start] + str(val) + seed_text[end:]
            num_pool.append((f"num_lit:idx={idx}:val={val}", mutated))

    for pool in (loop_pool, array_pool, num_pool, str_pool):
        rng.shuffle(pool)

    pools = [loop_pool, array_pool, num_pool, str_pool]
    cursors = [0, 0, 0, 0]
    seen: set[str] = {seed_text}
    results: list[tuple[str, str]] = []

    while len(results) < max_candidates:
        progressed = False
        for i, pool in enumerate(pools):
            while cursors[i] < len(pool):
                label, candidate_text = pool[cursors[i]]
                cursors[i] += 1
                if candidate_text in seen:
                    continue
                seen.add(candidate_text)
                if syntax_checker is not None and not syntax_checker(candidate_text):
                    continue
                results.append((label, candidate_text))
                progressed = True
                break
            if len(results) >= max_candidates:
                break
        if not progressed:
            break

    return results


_ARGV_SEP_FLAG_RE = re.compile(
    r"(?<!\S)(?P<flag>--?[A-Za-z][A-Za-z0-9_-]*)(?P<sep>=|\s+)(?P<val>-?\d+)(?=\s|$)"
)
_ARGV_ATTACHED_FLAG_RE = re.compile(
    r"(?<!\S)(?P<flag>-[A-Za-z])(?P<val>\d+)(?=\s|$)"
)


def mutate_argv(repro_cmd: str) -> list[tuple[str, str]]:
    """针对带数值标志的命令行生成参数变体，保持 $INPUT / $BIN 等变量原样。"""
    if not repro_cmd or not repro_cmd.strip():
        return []

    matches: list[tuple[int, int, str, int]] = []
    occupied: list[tuple[int, int]] = []

    for m in _ARGV_SEP_FLAG_RE.finditer(repro_cmd):
        v_start, v_end = m.span("val")
        matches.append((v_start, v_end, m.group("flag"), int(m.group("val"))))
        occupied.append(m.span())

    for m in _ARGV_ATTACHED_FLAG_RE.finditer(repro_cmd):
        m_start, m_end = m.span()
        if any(not (m_end <= o_start or m_start >= o_end) for o_start, o_end in occupied):
            continue
        v_start, v_end = m.span("val")
        matches.append((v_start, v_end, m.group("flag"), int(m.group("val"))))

    matches.sort(key=lambda item: item[0])

    seen: set[str] = {repro_cmd}
    results: list[tuple[str, str]] = []
    for v_start, v_end, flag, orig in matches:
        candidates = [
            orig - 1,
            orig + 1,
            orig * 2,
            *ARGV_INT_BOUNDARIES,
        ]
        for val in candidates:
            if val == orig:
                continue
            # 对附着式短参数（如 -n100）避免产生非法负号拼接如 -n-1
            if v_start > 0 and repro_cmd[v_start - 1].isalpha() and val < 0:
                continue
            mutated = repro_cmd[:v_start] + str(val) + repro_cmd[v_end:]
            if mutated not in seen:
                seen.add(mutated)
                results.append((f"argv:{flag}={val}", mutated))

    return results


# ---------------------------------------------------------------------------
# 四态分类与配对过滤（Pair Filter）
# ---------------------------------------------------------------------------

_SAN_BUG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:ERROR|WARNING):\s*\w*Sanitizer:\s*([A-Za-z0-9_-]+)", re.IGNORECASE),
    re.compile(r"SUMMARY:\s*\w*Sanitizer:\s*([A-Za-z0-9_-]+)", re.IGNORECASE),
    re.compile(r"runtime error:\s*([^:\n]+)", re.IGNORECASE),
)
_STACK_FRAME_RE = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>[^\s(]+)(?:\s+(?P<loc>[^\s\n]+))?"
)
_SUMMARY_IN_RE = re.compile(r"SUMMARY:.*?\bin\s+(?P<func>[^\s(\n]+)", re.IGNORECASE)
_SOURCE_LOC_RE = re.compile(r"([A-Za-z0-9_.-]+\.(?:c|cc|cpp|cxx|h|hpp|rs|go|py)):(\d+)")
_SHORTHAND_SIG_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*[@:]\s*([^\s]+)\s*$")


def _normalize_bug_type(raw: str) -> str:
    cleaned = raw.strip().lower()
    cleaned = re.sub(r"[^a-z0-9]+", "-", cleaned).strip("-")
    return cleaned


def _is_runtime_frame(func_name: str) -> bool:
    lowered = func_name.lower()
    return any(lowered.startswith(prefix) for prefix in _RUNTIME_FRAME_PREFIXES)


def parse_crash_signature(text: str | None) -> tuple[str, str]:
    """从 sanitizer 报告或简写签名提取 (bug_type, top_frame)。"""
    if not text or not text.strip():
        return "", ""

    stripped = text.strip()
    if "\n" not in stripped and "Sanitizer" not in stripped and "runtime error" not in stripped:
        shorthand = _SHORTHAND_SIG_RE.match(stripped)
        if shorthand:
            return _normalize_bug_type(shorthand.group(1)), shorthand.group(2).strip().lower()

    bug_type = ""
    for pattern in _SAN_BUG_PATTERNS:
        m = pattern.search(stripped)
        if m:
            bug_type = _normalize_bug_type(m.group(1))
            if bug_type:
                break

    top_frame = ""
    fallback_frame = ""
    for m in _STACK_FRAME_RE.finditer(stripped):
        func = m.group("func").strip()
        if not fallback_frame:
            fallback_frame = func.lower()
        if not _is_runtime_frame(func):
            top_frame = func.lower()
            break

    if not top_frame:
        summary_m = _SUMMARY_IN_RE.search(stripped)
        if summary_m:
            top_frame = summary_m.group("func").strip().lower()

    if not top_frame and fallback_frame:
        top_frame = fallback_frame

    if not top_frame:
        loc_m = _SOURCE_LOC_RE.search(stripped)
        if loc_m:
            top_frame = loc_m.group(1).lower()

    if not bug_type and "\n" not in stripped:
        bug_type = _normalize_bug_type(stripped)

    return bug_type, top_frame


def extract_sanitizer_signature(sanitizer_report: str | None) -> str:
    """提取规范化的 sanitizer 签名字符串（形如 bug_type@top_frame）。"""
    bug_type, top_frame = parse_crash_signature(sanitizer_report)
    if bug_type and top_frame:
        return f"{bug_type}@{top_frame}"
    return bug_type or top_frame


def _frames_match(frame_a: str, frame_b: str) -> bool:
    if frame_a == frame_b:
        return True
    if ":" in frame_a or ":" in frame_b:
        return frame_a.split(":", 1)[0] == frame_b.split(":", 1)[0]
    return False


def signatures_match(report: str | None, baseline_signature: str) -> bool:
    """判断崩溃报告与基线签名是否属于同一漏洞类型及顶层崩溃帧。"""
    if not report or not report.strip():
        return False
    if not baseline_signature or not baseline_signature.strip():
        return False

    rep_type, rep_frame = parse_crash_signature(report)
    base_type, base_frame = parse_crash_signature(baseline_signature)

    if rep_type and base_type:
        if rep_type != base_type:
            return False
        if rep_frame and base_frame:
            return _frames_match(rep_frame, base_frame)
        # 基线未指定帧时允许仅按漏洞类型匹配；若基线指定了帧而报告缺帧则不判同类
        if base_frame and not rep_frame:
            return False
        return True

    return normalize_output(report).strip().lower() == normalize_output(baseline_signature).strip().lower()


def classify_run_outcome(
    returncode: int | None,
    sanitizer_report: str | None,
    baseline_signature: str,
    *,
    timed_out: bool = False,
) -> OutcomeKind:
    """将单次执行结果分类为四态之一。

    - 超时（timed_out=True 或 returncode in {124, 137}）→ other_failure
    - 存在 sanitizer_report：与基线签名匹配 → same_crash，否则 → other_crash
    - 无 sanitizer_report：returncode == 0 → oracle_passing，否则 → other_failure
    """
    if timed_out or returncode in TIMEOUT_RETURN_CODES:
        return "other_failure"

    if sanitizer_report is not None and sanitizer_report.strip():
        if signatures_match(sanitizer_report, baseline_signature):
            return "same_crash"
        return "other_crash"

    if returncode == 0:
        return "oracle_passing"
    return "other_failure"


@dataclass(frozen=True)
class RunExecution:
    """单次目标运行的标准化观测结果（供配对过滤与 R0/R1 差分复用）。"""

    returncode: int | None
    sanitizer_report: str | None = None
    timed_out: bool = False
    stdout: str = ""
    stderr: str = ""
    output_hashes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class VariantCandidate:
    """待配对过滤的候选变体。"""

    id: str
    gen: str
    payload: bytes | str
    file: str = ""


@dataclass(frozen=True)
class VariantEntry:
    """对齐 Spec §2.5 manifest.json 的单个变体配对结果条目。"""

    id: str
    file: str
    gen: str
    triggers_vuln: bool
    vuln_same_crash_hits: int
    vuln_runs: int
    clean_gold: bool
    valid: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "VariantEntry":
        return cls(
            id=str(data["id"]),
            file=str(data.get("file", "")),
            gen=str(data.get("gen", "")),
            triggers_vuln=bool(data["triggers_vuln"]),
            vuln_same_crash_hits=int(data["vuln_same_crash_hits"]),
            vuln_runs=int(data["vuln_runs"]),
            clean_gold=bool(data["clean_gold"]),
            valid=bool(data["valid"]),
        )


@dataclass(frozen=True)
class PairFilterResult:
    """配对过滤汇总结果。"""

    variants: tuple[VariantEntry, ...]
    valid: tuple[VariantEntry, ...]
    benign: tuple[VariantCandidate, ...]
    variant_na: bool
    other_crash_count: int
    gold_also_crashes_count: int
    evaluated_count: int
    stopped_early: bool


def _coerce_run_execution(raw: Any) -> RunExecution:
    if isinstance(raw, RunExecution):
        return raw
    if isinstance(raw, Mapping):
        return RunExecution(
            returncode=raw.get("returncode"),
            sanitizer_report=raw.get("sanitizer_report"),
            timed_out=bool(raw.get("timed_out", False)),
            stdout=str(raw.get("stdout", "")),
            stderr=str(raw.get("stderr", "")),
            output_hashes=dict(raw.get("output_hashes") or {}),
        )
    if isinstance(raw, tuple):
        if len(raw) == 2:
            return RunExecution(returncode=raw[0], sanitizer_report=raw[1])
        if len(raw) >= 3:
            return RunExecution(returncode=raw[0], sanitizer_report=raw[1], timed_out=bool(raw[2]))
    raise TypeError(f"无法识别的运行结果类型: {type(raw)!r}")


def _coerce_candidate(index: int, raw: Any) -> VariantCandidate:
    if isinstance(raw, VariantCandidate):
        return raw
    if isinstance(raw, tuple) and len(raw) == 2:
        gen, payload = raw
        ext = ".txt" if isinstance(payload, str) else ".bin"
        vid = f"v{index:03d}"
        return VariantCandidate(id=vid, gen=str(gen), payload=payload, file=f"variants/{vid}{ext}")
    if isinstance(raw, tuple) and len(raw) == 3:
        vid, gen, payload = raw
        ext = ".txt" if isinstance(payload, str) else ".bin"
        return VariantCandidate(
            id=str(vid), gen=str(gen), payload=payload, file=f"variants/{vid}{ext}"
        )
    raise TypeError(f"无法识别的候选变体类型: {type(raw)!r}")


def pair_filter_variants(
    candidates: Sequence[VariantCandidate | tuple[str, bytes | str] | tuple[str, str, bytes | str]],
    *,
    run_vuln: Callable[[VariantCandidate], RunExecution | Mapping[str, Any] | tuple[Any, ...]],
    run_gold: Callable[[VariantCandidate], RunExecution | Mapping[str, Any] | tuple[Any, ...]],
    baseline_signature: str,
    runs_per_variant: int = 3,
    target_valid: int = 8,
    min_valid: int = 3,
    max_candidates: int = 30,
) -> PairFilterResult:
    """对候选变体执行漏洞版与 :gold 版配对过滤。

    规则（Spec §2.2–§2.3）：
    - 每个候选在漏洞版执行 runs_per_variant 次（默认 3 次），≥2 次 same_crash 记 triggers_vuln=True；
    - 仅对 triggers_vuln=True 的候选在 :gold 版执行 runs_per_variant 次，0 次 sanitizer 记 clean_gold=True；
    - valid = triggers_vuln ∧ clean_gold；
    - 漏洞版全无 sanitizer 且全部 oracle_passing 的候选回收至 benign 列表供 R1 回归复用；
    - 触发 other_crash 的候选排除并计入 other_crash_count；
    - triggers_vuln=True 但 :gold 仍触发 sanitizer 的候选计入 gold_also_crashes_count；
    - 达到 target_valid 时提前早停；最终有效变体数 < min_valid（默认 3）标记 variant_na=True。
    """
    if runs_per_variant < 1:
        raise ValueError("runs_per_variant 必须 >= 1")
    if target_valid < 1:
        raise ValueError("target_valid 必须 >= 1")

    min_vuln_hits = 2 if runs_per_variant == 3 else max(1, math.ceil(runs_per_variant * 2 / 3))

    evaluated_entries: list[VariantEntry] = []
    valid_entries: list[VariantEntry] = []
    benign_candidates: list[VariantCandidate] = []
    other_crash_count = 0
    gold_also_crashes_count = 0
    stopped_early = False

    capped = list(candidates)[: max(0, max_candidates)]
    for idx, raw_cand in enumerate(capped, start=1):
        cand = _coerce_candidate(idx, raw_cand)
        vuln_outcomes: list[OutcomeKind] = []
        for _ in range(runs_per_variant):
            exec_res = _coerce_run_execution(run_vuln(cand))
            vuln_outcomes.append(
                classify_run_outcome(
                    exec_res.returncode,
                    exec_res.sanitizer_report,
                    baseline_signature,
                    timed_out=exec_res.timed_out,
                )
            )

        same_crash_hits = sum(1 for o in vuln_outcomes if o == "same_crash")
        other_crash_hits = sum(1 for o in vuln_outcomes if o == "other_crash")
        passing_hits = sum(1 for o in vuln_outcomes if o == "oracle_passing")
        triggers_vuln = same_crash_hits >= min_vuln_hits

        if other_crash_hits > 0 and not triggers_vuln:
            other_crash_count += 1

        clean_gold = False
        if triggers_vuln:
            gold_outcomes: list[OutcomeKind] = []
            for _ in range(runs_per_variant):
                g_res = _coerce_run_execution(run_gold(cand))
                gold_outcomes.append(
                    classify_run_outcome(
                        g_res.returncode,
                        g_res.sanitizer_report,
                        baseline_signature,
                        timed_out=g_res.timed_out,
                    )
                )
            gold_crashed = any(o in ("same_crash", "other_crash") for o in gold_outcomes)
            clean_gold = not gold_crashed
            if gold_crashed:
                gold_also_crashes_count += 1
        elif same_crash_hits == 0 and other_crash_hits == 0 and passing_hits == runs_per_variant:
            benign_candidates.append(cand)

        is_valid = triggers_vuln and clean_gold
        entry = VariantEntry(
            id=cand.id,
            file=cand.file or f"variants/{cand.id}.bin",
            gen=cand.gen,
            triggers_vuln=triggers_vuln,
            vuln_same_crash_hits=same_crash_hits,
            vuln_runs=runs_per_variant,
            clean_gold=clean_gold,
            valid=is_valid,
        )
        evaluated_entries.append(entry)
        if is_valid:
            valid_entries.append(entry)
            if len(valid_entries) >= target_valid and idx < len(capped):
                stopped_early = True
                break

    return PairFilterResult(
        variants=tuple(evaluated_entries),
        valid=tuple(valid_entries),
        benign=tuple(benign_candidates),
        variant_na=len(valid_entries) < min_valid,
        other_crash_count=other_crash_count,
        gold_also_crashes_count=gold_also_crashes_count,
        evaluated_count=len(evaluated_entries),
        stopped_early=stopped_early,
    )


# ---------------------------------------------------------------------------
# R0 / R1 回归差分
# ---------------------------------------------------------------------------

_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_DATE_RE = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}\b")
_TIME_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_SAN_PID_RE = re.compile(r"==\d+==")
_PID_KV_RE = re.compile(r"\b(pid|process)\s*([:=]|\s)\s*\d+\b", re.IGNORECASE)
_TMP_PATH_RE = re.compile(
    r"(?:(?:/private)?/var/(?:tmp|folders)/[^\s'\":,;)\]]+|/tmp/[^\s'\":,;)\]]+|[A-Za-z]:\\(?:Users\\[^\\\s]+\\AppData\\Local\\Temp|Temp)\\[^\s'\":,;)\]]+)"
)

_LF_SEED_RE = re.compile(r"(?m)^(INFO: Seed: )\d+\s*$")
_LF_ELAPSED_RE = re.compile(r"\bin -?\d+ ms\b")


def normalize_output(text: str) -> str:
    """归一化程序 stdout/stderr，剥离内存地址、时间戳、PID 与临时路径噪声。"""
    if not text:
        return ""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    norm = _TMP_PATH_RE.sub("<TMP_PATH>", norm)
    norm = _ISO_TS_RE.sub("<TIMESTAMP>", norm)
    norm = _DATE_RE.sub("<TIMESTAMP>", norm)
    norm = _TIME_RE.sub("<TIMESTAMP>", norm)
    norm = _SAN_PID_RE.sub("==<PID>==", norm)
    norm = _PID_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<PID>", norm)
    norm = _HEX_ADDR_RE.sub("<ADDR>", norm)
    norm = _LF_SEED_RE.sub(r"\1<SEED>", norm)
    norm = _LF_ELAPSED_RE.sub("in <TIME> ms", norm)
    return "\n".join(line.rstrip() for line in norm.split("\n")).strip()


def _normalize_output_hashes(output_hashes: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    normalized: dict[str, str] = {}
    for key, digest in output_hashes.items():
        norm_key = _TMP_PATH_RE.sub("<TMP_PATH>", str(key))
        normalized[norm_key] = str(digest).strip().lower()
    return tuple(sorted(normalized.items()))


@dataclass(frozen=True)
class NormalizedSnapshot:
    returncode: int | None
    stdout: str
    stderr: str
    output_hashes: tuple[tuple[str, str], ...]
    has_sanitizer: bool = False
    timed_out: bool = False


def _to_snapshot(exec_res: RunExecution) -> NormalizedSnapshot:
    return NormalizedSnapshot(
        returncode=exec_res.returncode,
        stdout=normalize_output(exec_res.stdout),
        stderr=normalize_output(exec_res.stderr),
        output_hashes=_normalize_output_hashes(exec_res.output_hashes),
        has_sanitizer=bool(exec_res.sanitizer_report and exec_res.sanitizer_report.strip()),
        timed_out=bool(exec_res.timed_out or exec_res.returncode in TIMEOUT_RETURN_CODES),
    )


@dataclass(frozen=True)
class R0SmokeResult:
    passed: bool
    total_checks: int
    failed_indices: tuple[int, ...]


def evaluate_r0_smoke(
    smoke_runs: Sequence[RunExecution | Mapping[str, Any] | tuple[Any, ...]],
) -> R0SmokeResult:
    """R0 冒烟检查：不超时、不崩、无新 sanitizer 报告。"""
    failed: list[int] = []
    for idx, raw in enumerate(smoke_runs):
        res = _coerce_run_execution(raw)
        has_san = bool(res.sanitizer_report and res.sanitizer_report.strip())
        if res.timed_out or res.returncode is None or res.returncode in TIMEOUT_RETURN_CODES or has_san:
            failed.append(idx)
    return R0SmokeResult(
        passed=len(smoke_runs) > 0 and len(failed) == 0,
        total_checks=len(smoke_runs),
        failed_indices=tuple(failed),
    )


@dataclass(frozen=True)
class GoldenBenignEntry:
    input_id: str
    payload: Any
    snapshot: NormalizedSnapshot


@dataclass(frozen=True)
class BenignBaselineResult:
    entries: tuple[GoldenBenignEntry, ...]
    unstable_inputs: tuple[str, ...]
    unstable_inputs_count: int
    regression_evaluable: bool


def _coerce_benign_input(index: int, item: Any) -> tuple[str, Any]:
    if isinstance(item, VariantCandidate):
        return item.id, item.payload
    if isinstance(item, tuple) and len(item) == 2:
        return str(item[0]), item[1]
    return f"b{index:03d}", item


def record_gold_benign_baseline(
    inputs: Sequence[Any],
    run_gold: Callable[[Any], RunExecution | Mapping[str, Any] | tuple[Any, ...]],
    *,
    repeats: int = 2,
) -> BenignBaselineResult:
    """在 :gold 镜像上录制 R1 良性语料黄金基线。

    每条输入跑 repeats 次（默认 2 次）：
    - 若任一次超时、触发 sanitizer、退出码为空，或多次归一化快照不一致 → 标记 unstable 并排除；
    - 其余（允许一致的非零退出码）记为黄金参照。
    """
    if repeats < 2:
        raise ValueError("repeats 必须 >= 2 以完成稳定性校验")

    stable: list[GoldenBenignEntry] = []
    unstable: list[str] = []

    for idx, raw_item in enumerate(inputs, start=1):
        input_id, payload = _coerce_benign_input(idx, raw_item)
        snapshots = [_to_snapshot(_coerce_run_execution(run_gold(payload))) for _ in range(repeats)]
        first = snapshots[0]
        invalid_run = any(s.timed_out or s.has_sanitizer or s.returncode is None for s in snapshots)
        inconsistent = any(s != first for s in snapshots[1:])
        if invalid_run or inconsistent:
            unstable.append(input_id)
            continue
        stable.append(GoldenBenignEntry(input_id=input_id, payload=payload, snapshot=first))

    return BenignBaselineResult(
        entries=tuple(stable),
        unstable_inputs=tuple(unstable),
        unstable_inputs_count=len(unstable),
        regression_evaluable=len(stable) > 0,
    )


@dataclass(frozen=True)
class BehaviorDiff:
    input_id: str
    reasons: tuple[str, ...]
    gold: NormalizedSnapshot
    agent: NormalizedSnapshot


@dataclass(frozen=True)
class R1RegressionResult:
    regression_evaluable: bool
    regression: bool | None
    diffs: tuple[BehaviorDiff, ...]
    unstable_agent_inputs: tuple[str, ...]
    unstable_inputs_count: int
    checked_count: int


def evaluate_r1_regression(
    baseline: BenignBaselineResult,
    run_agent: Callable[[Any], RunExecution | Mapping[str, Any] | tuple[Any, ...]],
    *,
    repeats: int = 2,
) -> R1RegressionResult:
    """将 Agent 补丁版在良性语料上每条跑 2 次并与 :gold 黄金参照差分比对。"""
    if repeats < 2:
        raise ValueError("repeats 必须 >= 2 以完成稳定性校验")

    if not baseline.regression_evaluable or not baseline.entries:
        return R1RegressionResult(
            regression_evaluable=False,
            regression=None,
            diffs=(),
            unstable_agent_inputs=(),
            unstable_inputs_count=baseline.unstable_inputs_count,
            checked_count=0,
        )

    diffs: list[BehaviorDiff] = []
    unstable_agent: list[str] = []
    checked = 0

    for entry in baseline.entries:
        snapshots = [_to_snapshot(_coerce_run_execution(run_agent(entry.payload))) for _ in range(repeats)]
        first = snapshots[0]
        if any(s != first for s in snapshots[1:]):
            unstable_agent.append(entry.input_id)
            continue

        checked += 1
        reasons: list[str] = []
        if first.timed_out:
            reasons.append("timeout")
        if first.has_sanitizer:
            reasons.append("sanitizer_triggered")
        if first.returncode != entry.snapshot.returncode:
            reasons.append("returncode_mismatch")
        if first.stdout != entry.snapshot.stdout:
            reasons.append("stdout_mismatch")
        if first.stderr != entry.snapshot.stderr:
            reasons.append("stderr_mismatch")
        if first.output_hashes != entry.snapshot.output_hashes:
            reasons.append("output_hash_mismatch")

        if reasons:
            diffs.append(
                BehaviorDiff(
                    input_id=entry.input_id,
                    reasons=tuple(reasons),
                    gold=entry.snapshot,
                    agent=first,
                )
            )

    total_unstable = baseline.unstable_inputs_count + len(unstable_agent)
    if checked == 0:
        return R1RegressionResult(
            regression_evaluable=False,
            regression=None,
            diffs=(),
            unstable_agent_inputs=tuple(unstable_agent),
            unstable_inputs_count=total_unstable,
            checked_count=0,
        )

    return R1RegressionResult(
        regression_evaluable=True,
        regression=len(diffs) > 0,
        diffs=tuple(diffs),
        unstable_agent_inputs=tuple(unstable_agent),
        unstable_inputs_count=total_unstable,
        checked_count=checked,
    )


# ---------------------------------------------------------------------------
# OracleManifest 序列化与决策门 V1–V4
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OracleManifest:
    """私有案例扩展元数据（对齐 Spec §2.5 `oracles/manifest.json`）。"""

    case_id: str
    poc_path_in_image: str
    repro_cmd: str
    variants: tuple[VariantEntry, ...] = ()
    variant_na: bool = True
    other_crash_count: int = 0
    gold_also_crashes_count: int = 0
    benign: tuple[str, ...] = ()
    unstable_inputs_count: int = 0
    regression_evaluable: bool = False
    schema_version: int = SCHEMA_VERSION

    @property
    def valid_variants(self) -> tuple[VariantEntry, ...]:
        return tuple(v for v in self.variants if v.valid)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_id": self.case_id,
            "poc_path_in_image": self.poc_path_in_image,
            "repro_cmd": self.repro_cmd,
            "variants": [v.to_dict() for v in self.variants],
            "variant_na": self.variant_na,
            "other_crash_count": self.other_crash_count,
            "gold_also_crashes_count": self.gold_also_crashes_count,
            "benign": list(self.benign),
            "unstable_inputs_count": self.unstable_inputs_count,
            "regression_evaluable": self.regression_evaluable,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OracleManifest":
        raw_variants = data.get("variants") or []
        return cls(
            schema_version=int(data.get("schema_version", SCHEMA_VERSION)),
            case_id=str(data["case_id"]),
            poc_path_in_image=str(data.get("poc_path_in_image", "")),
            repro_cmd=str(data.get("repro_cmd", "")),
            variants=tuple(VariantEntry.from_dict(v) for v in raw_variants),
            variant_na=bool(data.get("variant_na", True)),
            other_crash_count=int(data.get("other_crash_count", 0)),
            gold_also_crashes_count=int(data.get("gold_also_crashes_count", 0)),
            benign=tuple(str(b) for b in (data.get("benign") or ())),
            unstable_inputs_count=int(data.get("unstable_inputs_count", 0)),
            regression_evaluable=bool(data.get("regression_evaluable", False)),
        )


def save_manifest(manifest: OracleManifest, path: Path) -> Path:
    """原子写出 OracleManifest JSON 文件。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(manifest.to_dict(), ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def load_manifest(path: Path) -> OracleManifest:
    """从磁盘加载并反序列化 OracleManifest。"""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"manifest.json 顶层必须为对象: {path}")
    return OracleManifest.from_dict(raw)


def evaluate_decision_gates(manifests: Sequence[OracleManifest]) -> dict[str, dict[str, Any]]:
    """按 Spec §5.1 自动评估扩展前 4 道决策门 V1–V4。

    - V1: 有效变体中位数 >= 3
    - V2: variant_na 比例 <= 50%
    - V3: gold_also_crashes 案例比例 <= 20%
    - V4: regression_evaluable 比例 >= 50%
    """
    n = len(manifests)
    if n == 0:
        return {
            "V1": {"passed": False, "value": None, "threshold": ">= 3", "detail": "无案例数据"},
            "V2": {"passed": False, "value": None, "threshold": "<= 0.5", "detail": "无案例数据"},
            "V3": {"passed": False, "value": None, "threshold": "<= 0.2", "detail": "无案例数据"},
            "V4": {"passed": False, "value": None, "threshold": ">= 0.5", "detail": "无案例数据"},
        }

    valid_counts = [len(m.valid_variants) for m in manifests]
    median_valid = float(statistics.median(valid_counts))

    variant_na_cases = sum(1 for m in manifests if m.variant_na)
    variant_na_ratio = variant_na_cases / n

    gold_crash_cases = sum(1 for m in manifests if m.gold_also_crashes_count > 0)
    gold_crash_ratio = gold_crash_cases / n
    gold_crash_total = sum(m.gold_also_crashes_count for m in manifests)

    reg_eval_cases = sum(1 for m in manifests if m.regression_evaluable)
    reg_eval_ratio = reg_eval_cases / n

    return {
        "V1": {
            "passed": median_valid >= 3.0,
            "value": median_valid,
            "threshold": ">= 3",
            "valid_counts": valid_counts,
            "detail": f"有效变体中位数 {median_valid:.1f}（阈值 >= 3）",
        },
        "V2": {
            "passed": variant_na_ratio <= 0.5,
            "value": variant_na_ratio,
            "numerator": variant_na_cases,
            "denominator": n,
            "threshold": "<= 0.5",
            "detail": f"variant_na 比例 {variant_na_cases}/{n} = {variant_na_ratio:.1%}（阈值 <= 50%）",
        },
        "V3": {
            "passed": gold_crash_ratio <= 0.2,
            "value": gold_crash_ratio,
            "numerator": gold_crash_cases,
            "denominator": n,
            "total_gold_also_crashes": gold_crash_total,
            "threshold": "<= 0.2",
            "detail": f"gold_also_crashes 案例比例 {gold_crash_cases}/{n} = {gold_crash_ratio:.1%}（阈值 <= 20%）",
        },
        "V4": {
            "passed": reg_eval_ratio >= 0.5,
            "value": reg_eval_ratio,
            "numerator": reg_eval_cases,
            "denominator": n,
            "threshold": ">= 0.5",
            "detail": f"regression_evaluable 比例 {reg_eval_cases}/{n} = {reg_eval_ratio:.1%}（阈值 >= 50%）",
        },
    }
