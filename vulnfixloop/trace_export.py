"""Langfuse Trace 离线导出与零依赖 HTML 交互式回放器。

支持两种数据来源（统一 Schema）：
1. 通过 Langfuse v2 Observations API 分页拉取线上 Trace 并持久化为 JSON；
2. 直接读取 VulnFixLoop 运行时自动落盘的本地 runs/<run_id>/trace.json。

生成的 HTML 文件为单文件、零外链 CDN、完全离线可用，适合课堂演示与长期归档。
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import httpx

from .contracts import SCHEMA_VERSION
from .observability import LangfuseSettings, derive_trace_id

OBSERVATION_FIELDS = "core,basic,io,usage,metadata,time,model"


def _parse_iso_ms(ts: str | None) -> float | None:
    if not ts or not isinstance(ts, str):
        return None
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp() * 1000.0


_SENSITIVE_META_FRAGMENTS = (
    "public_key",
    "secret_key",
    "api_key",
    "authorization",
    "password",
    "access_token",
    "refresh_token",
)


def _sanitize_metadata(meta: Any) -> dict[str, Any]:
    """剔除 Langfuse/OTel 元数据中自带的密钥字段（如 scope.attributes.public_key）。"""
    if not isinstance(meta, dict):
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in meta.items():
        key_str = str(k)
        lowered = key_str.lower()
        if any(frag in lowered for frag in _SENSITIVE_META_FRAGMENTS):
            continue
        if isinstance(v, dict):
            cleaned[key_str] = _sanitize_metadata(v)
        else:
            cleaned[key_str] = v
    return cleaned


def normalize_observation(raw: dict[str, Any]) -> dict[str, Any]:
    """将 Langfuse v2 或本地记录的 observation 统一规范为标准字典。"""
    start_time = raw.get("startTime")
    end_time = raw.get("endTime")
    duration_ms = raw.get("durationMs")
    if duration_ms is None:
        start_ms = _parse_iso_ms(start_time)
        end_ms = _parse_iso_ms(end_time)
        if start_ms is not None and end_ms is not None:
            duration_ms = max(0, int(round(end_ms - start_ms)))

    usage_details = raw.get("usageDetails")
    if not usage_details:
        in_u = raw.get("inputUsage")
        out_u = raw.get("outputUsage")
        tot_u = raw.get("totalUsage")
        if any(v is not None for v in (in_u, out_u, tot_u)):
            usage_details = {}
            if in_u is not None:
                usage_details["input"] = in_u
            if out_u is not None:
                usage_details["output"] = out_u
            if tot_u is not None:
                usage_details["total"] = tot_u

    obs_type = str(raw.get("type") or "SPAN").upper()
    parent_id = raw.get("parentObservationId")
    is_root = bool(raw.get("isRootObservation")) if "isRootObservation" in raw else (parent_id is None)

    return {
        "id": str(raw.get("id") or ""),
        "parentObservationId": parent_id,
        "traceId": str(raw.get("traceId") or ""),
        "name": str(raw.get("name") or "(unnamed)"),
        "type": obs_type,
        "isRootObservation": is_root,
        "startTime": start_time,
        "endTime": end_time,
        "durationMs": duration_ms,
        "input": raw.get("input"),
        "output": raw.get("output"),
        "model": raw.get("model"),
        "modelParameters": raw.get("modelParameters"),
        "usageDetails": usage_details,
        "metadata": _sanitize_metadata(raw.get("metadata")),
        "level": str(raw.get("level") or "DEFAULT"),
        "statusMessage": raw.get("statusMessage"),
        "sessionId": raw.get("sessionId"),
    }


def _sort_observations(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def _sort_key(obs: dict[str, Any]) -> tuple[int, float, str]:
        ms = _parse_iso_ms(obs.get("startTime"))
        return (
            0 if obs.get("isRootObservation") else 1,
            ms if ms is not None else float("inf"),
            obs.get("id", ""),
        )

    return sorted(observations, key=_sort_key)


def _default_get_json(
    url: str,
    params: dict[str, Any],
    auth: tuple[str, str],
    timeout_s: float,
) -> dict[str, Any]:
    with httpx.Client(timeout=timeout_s) as client:
        resp = client.get(url, params=params, auth=auth)
        resp.raise_for_status()
        return resp.json()


def fetch_langfuse_trace(
    trace_id: str,
    *,
    settings: LangfuseSettings | None = None,
    run_id: str = "",
    case_id: str = "",
    page_limit: int = 100,
    timeout_s: float = 30.0,
    get_fn: Callable[[str, dict[str, Any], tuple[str, str], float], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """从 Langfuse v2 API 分页拉取单条 Trace 的全部 observations。"""
    resolved = settings or LangfuseSettings.from_env()
    if not (resolved.public_key and resolved.secret_key):
        raise ValueError("缺少 LANGFUSE_PUBLIC_KEY 或 LANGFUSE_SECRET_KEY，无法从 Langfuse 拉取记录")

    base_url = resolved.host.rstrip("/")
    url = f"{base_url}/api/public/v2/observations"
    auth = (resolved.public_key, resolved.secret_key)
    requester = get_fn or _default_get_json

    collected: dict[str, dict[str, Any]] = {}
    cursor: str | None = None
    seen_cursors: set[str] = set()

    while True:
        params: dict[str, Any] = {
            "traceId": trace_id,
            "limit": max(1, min(int(page_limit), 100)),
            "fields": OBSERVATION_FIELDS,
        }
        if cursor:
            params["cursor"] = cursor

        payload = requester(url, params, auth, timeout_s)
        batch = payload.get("data") or []
        for item in batch:
            if not isinstance(item, dict):
                continue
            norm = normalize_observation(item)
            obs_id = norm["id"] or f"anon-{len(collected) + 1}"
            norm["id"] = obs_id
            collected[obs_id] = norm

        meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
        next_cursor = meta.get("cursor")
        if not next_cursor or not batch or next_cursor in seen_cursors:
            break
        seen_cursors.add(str(next_cursor))
        cursor = str(next_cursor)

    ordered = _sort_observations(list(collected.values()))
    resolved_case_id = case_id
    if not resolved_case_id:
        for obs in ordered:
            if obs.get("sessionId"):
                resolved_case_id = str(obs["sessionId"])
                break
            meta_case = obs.get("metadata", {}).get("case_id")
            if meta_case:
                resolved_case_id = str(meta_case)
                break

    return {
        "schema_version": SCHEMA_VERSION,
        "source": "langfuse",
        "trace_id": trace_id,
        "run_id": run_id,
        "case_id": resolved_case_id,
        "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "observation_count": len(ordered),
        "observations": ordered,
    }


def _read_json_if_exists(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _read_text_if_exists(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8")
    except Exception:
        return None


def load_run_bundle(run_dir: Path) -> dict[str, Any]:
    """读取运行目录下的本地工件，用于丰富 HTML 回放页的概览与补丁演进视图。"""
    bundle: dict[str, Any] = {
        "run_dir": str(run_dir),
        "summary": _read_json_if_exists(run_dir / "summary.json"),
        "case": _read_json_if_exists(run_dir / "case.json"),
        "final_verify": _read_json_if_exists(run_dir / "final" / "verify.json"),
        "selected_patch": _read_text_if_exists(run_dir / "patch.diff"),
        "selected_verify": _read_json_if_exists(run_dir / "verify.json"),
        "regression_suite": _read_json_if_exists(run_dir / "regression" / "suite.json"),
        "root_causes": [],
        "attempts": [],
        "trajectory": [],
    }

    for rc_path in sorted(run_dir.glob("root_cause-*.json")):
        data = _read_json_if_exists(rc_path)
        if data is not None:
            bundle["root_causes"].append(data)

    for attempt_dir in sorted(run_dir.glob("attempt-*")):
        if not attempt_dir.is_dir():
            continue
        bundle["attempts"].append(
            {
                "name": attempt_dir.name,
                "candidate": _read_json_if_exists(attempt_dir / "candidate.json"),
                "patch_diff": _read_text_if_exists(attempt_dir / "patch.diff"),
                "verify": _read_json_if_exists(attempt_dir / "verify.json"),
                "regression": _read_json_if_exists(attempt_dir / "regression.json"),
            }
        )

    traj_path = run_dir / "trajectory.jsonl"
    if traj_path.is_file():
        events: list[dict[str, Any]] = []
        for line in traj_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except Exception:
                continue
        bundle["trajectory"] = events

    return bundle


def _safe_inline_json(obj: Any) -> str:
    """序列化为可安全嵌入 <script> 标签的 JSON，防止 </script> / 特殊行分隔符破坏 HTML。"""
    raw = json.dumps(obj, ensure_ascii=False)
    return (
        raw.replace("</", "<\\/")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>__TITLE__</title>
<style>
:root {
  --bg: #f6f8fb;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #dde3ec;
  --text: #0f172a;
  --muted: #526075;
  --accent: #2563eb;
  --accent-soft: #dbeafe;
  --selected: #eff6ff;
  --ok: #15803d;
  --ok-bg: #dcfce7;
  --warn: #b45309;
  --warn-bg: #fef3c7;
  --err: #b91c1c;
  --err-bg: #fee2e2;
  --code-bg: #0f172a;
  --code-fg: #e2e8f0;
  --t-agent: #7c3aed;
  --t-chain: #2563eb;
  --t-gen: #059669;
  --t-tool: #d97706;
  --t-eval: #db2777;
  --t-ret: #0891b2;
  --t-span: #475569;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
[data-theme="dark"] {
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #1e293b;
  --border: #283548;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --accent: #60a5fa;
  --accent-soft: #1e3a5f;
  --selected: #172554;
  --ok: #4ade80;
  --ok-bg: #14532d;
  --warn: #fbbf24;
  --warn-bg: #451a03;
  --err: #f87171;
  --err-bg: #450a0a;
  --code-bg: #020617;
  --code-fg: #e2e8f0;
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; height: 100%;
  background: var(--bg); color: var(--text);
  font-family: var(--font-sans); font-size: 14px; line-height: 1.5;
}
.app { display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
header.topbar {
  background: var(--surface); border-bottom: 1px solid var(--border);
  padding: 12px 18px; display: flex; flex-wrap: wrap; align-items: center;
  justify-content: space-between; gap: 12px; box-shadow: var(--shadow); z-index: 5;
}
.brand { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.brand h1 { margin: 0; font-size: 17px; font-weight: 700; letter-spacing: -0.01em; }
.pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600;
  border: 1px solid transparent; white-space: nowrap;
}
.pill-ok { background: var(--ok-bg); color: var(--ok); }
.pill-warn { background: var(--warn-bg); color: var(--warn); }
.pill-err { background: var(--err-bg); color: var(--err); }
.pill-info { background: var(--accent-soft); color: var(--accent); }
.pill-muted { background: var(--surface-alt); color: var(--muted); border-color: var(--border); }

.kpi-strip {
  display: flex; flex-wrap: wrap; gap: 8px; padding: 8px 18px;
  background: var(--surface); border-bottom: 1px solid var(--border);
}
.kpi {
  background: var(--surface-alt); border: 1px solid var(--border);
  border-radius: 8px; padding: 5px 11px; display: flex; flex-direction: column;
  min-width: 105px;
}
.kpi .label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
.kpi .val { font-size: 14px; font-weight: 700; font-family: var(--font-mono); }

.nav-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tabs { display: inline-flex; background: var(--surface-alt); padding: 3px; border-radius: 8px; border: 1px solid var(--border); }
.tab-btn {
  border: none; background: transparent; color: var(--muted);
  padding: 5px 12px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer;
}
.tab-btn.active { background: var(--surface); color: var(--accent); box-shadow: var(--shadow); }
.btn {
  border: 1px solid var(--border); background: var(--surface); color: var(--text);
  padding: 5px 10px; border-radius: 6px; font-size: 12px; font-weight: 500; cursor: pointer;
}
.btn:hover { border-color: var(--accent); color: var(--accent); }
.btn-sm { padding: 3px 8px; font-size: 11px; }

.main-view { flex: 1; min-height: 0; display: none; }
.main-view.active { display: flex; }

/* Trace Split Layout */
.split { flex: 1; display: grid; grid-template-columns: minmax(360px, 44%) 1fr; min-height: 0; width: 100%; }
.pane-left {
  border-right: 1px solid var(--border); display: flex; flex-direction: column;
  min-height: 0; background: var(--surface);
}
.pane-right {
  display: flex; flex-direction: column; min-height: 0; overflow-y: auto;
  padding: 16px 20px; background: var(--bg);
}
.toolbar {
  padding: 10px 12px; border-bottom: 1px solid var(--border);
  display: flex; flex-direction: column; gap: 8px; background: var(--surface);
}
.search-row { display: flex; gap: 6px; align-items: center; }
.search-input {
  flex: 1; padding: 6px 10px; border: 1px solid var(--border); border-radius: 6px;
  background: var(--bg); color: var(--text); font-size: 13px; outline: none;
}
.search-input:focus { border-color: var(--accent); }
.chips { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }
.chip {
  font-size: 11px; padding: 2px 8px; border-radius: 999px; cursor: pointer;
  border: 1px solid var(--border); background: var(--surface-alt); color: var(--muted); font-weight: 600;
}
.chip.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.tree-list { flex: 1; overflow-y: auto; padding: 6px 0; }
.tree-row {
  display: grid; grid-template-columns: 1fr 105px; align-items: center; gap: 8px;
  padding: 5px 10px; cursor: pointer; border-left: 3px solid transparent;
  user-select: none;
}
.tree-row:hover { background: var(--surface-alt); }
.tree-row.selected { background: var(--selected); border-left-color: var(--accent); }
.tree-row.is-error .node-name { color: var(--err); }
.tree-main { display: flex; align-items: center; gap: 5px; min-width: 0; }
.indent { display: inline-flex; flex-shrink: 0; }
.toggle {
  width: 16px; height: 16px; display: inline-flex; align-items: center; justify-content: center;
  font-size: 10px; color: var(--muted); border-radius: 3px; flex-shrink: 0;
}
.toggle:hover { background: var(--border); color: var(--text); }
.type-badge {
  font-size: 10px; font-weight: 700; padding: 1px 5px; border-radius: 4px;
  color: #fff; flex-shrink: 0; letter-spacing: 0.02em;
}
.tb-AGENT { background: var(--t-agent); }
.tb-CHAIN { background: var(--t-chain); }
.tb-GENERATION { background: var(--t-gen); }
.tb-TOOL { background: var(--t-tool); }
.tb-EVALUATOR { background: var(--t-eval); }
.tb-RETRIEVER { background: var(--t-ret); }
.tb-SPAN { background: var(--t-span); }
.node-name {
  font-family: var(--font-mono); font-size: 12.5px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.node-tokens {
  font-size: 10.5px; color: var(--muted); font-family: var(--font-mono); flex-shrink: 0;
}
.gantt-cell { display: flex; flex-direction: column; gap: 2px; align-items: flex-end; }
.dur-text { font-size: 11px; color: var(--muted); font-family: var(--font-mono); }
.gantt-track {
  width: 100%; height: 6px; background: var(--surface-alt); border-radius: 3px;
  position: relative; overflow: hidden;
}
.gantt-bar { position: absolute; top: 0; bottom: 0; min-width: 3px; border-radius: 3px; opacity: 0.9; }

/* Inspector */
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; margin-bottom: 14px; box-shadow: var(--shadow);
}
.card-header {
  display: flex; align-items: center; justify-content: space-between;
  gap: 10px; flex-wrap: wrap; margin-bottom: 10px;
}
.card-title { margin: 0; font-size: 14px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
.meta-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 8px; margin-top: 8px;
}
.meta-item { background: var(--surface-alt); padding: 7px 10px; border-radius: 6px; }
.meta-item .k { font-size: 11px; color: var(--muted); }
.meta-item .v { font-size: 12.5px; font-family: var(--font-mono); word-break: break-all; font-weight: 600; }

pre.code-block {
  margin: 0; padding: 12px; border-radius: 8px; background: var(--code-bg); color: var(--code-fg);
  font-family: var(--font-mono); font-size: 12px; line-height: 1.5;
  overflow-x: auto; white-space: pre-wrap; word-break: break-word; max-height: 520px; overflow-y: auto;
}
.msg-list { display: flex; flex-direction: column; gap: 10px; }
.msg-box { border: 1px solid var(--border); border-radius: 8px; overflow: hidden; background: var(--surface); }
.msg-head {
  padding: 6px 11px; background: var(--surface-alt); border-bottom: 1px solid var(--border);
  display: flex; justify-content: space-between; align-items: center; font-size: 12px; font-weight: 700;
  cursor: pointer;
}
.msg-role-system { color: #7c3aed; }
.msg-role-user { color: #2563eb; }
.msg-role-assistant { color: #059669; }
.msg-body {
  padding: 10px 12px; font-family: var(--font-mono); font-size: 12px;
  white-space: pre-wrap; word-break: break-word; max-height: 460px; overflow-y: auto;
}
.msg-body.collapsed { display: none; }

/* Overview & Diffs Tab */
.overview-scroll { flex: 1; overflow-y: auto; padding: 18px 24px; width: 100%; }
.overview-container { max-width: 1260px; margin: 0 auto; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 14px; }
.diff-view {
  font-family: var(--font-mono); font-size: 12px; line-height: 1.45;
  background: var(--code-bg); color: var(--code-fg); border-radius: 8px;
  padding: 10px 0; overflow-x: auto;
}
.diff-line { padding: 0 12px; white-space: pre; }
.diff-add { background: rgba(34, 197, 94, 0.18); color: #86efac; }
.diff-del { background: rgba(239, 68, 68, 0.20); color: #fca5a5; }
.diff-hunk { background: rgba(59, 130, 246, 0.22); color: #93c5fd; font-weight: 700; }
.diff-file { color: #fde047; font-weight: 700; }

table.tbl { width: 100%; border-collapse: collapse; font-size: 12.5px; }
table.tbl th, table.tbl td {
  border-bottom: 1px solid var(--border); padding: 7px 10px; text-align: left; vertical-align: top;
}
table.tbl th { background: var(--surface-alt); font-weight: 700; color: var(--muted); font-size: 11.5px; }
.muted { color: var(--muted); }
.empty-hint { text-align: center; padding: 48px 20px; color: var(--muted); }
@media (max-width: 960px) {
  .split { grid-template-columns: 1fr; grid-template-rows: 46vh 1fr; }
  .pane-left { border-right: none; border-bottom: 1px solid var(--border); }
}
</style>
</head>
<body>
<div class="app">
  <header class="topbar">
    <div class="brand">
      <h1>VulnFixLoop Trace Replay</h1>
      <span id="hdr-case" class="pill pill-info"></span>
      <span id="hdr-status" class="pill pill-muted"></span>
      <span id="hdr-final" class="pill pill-muted" style="display:none"></span>
      <span id="hdr-source" class="pill pill-muted"></span>
    </div>
    <div class="nav-controls">
      <div class="tabs">
        <button class="tab-btn active" data-tab="trace">Trace 调用树与时间线</button>
        <button class="tab-btn" data-tab="overview">修复演进与最终评测</button>
      </div>
      <button class="btn" id="theme-toggle" title="切换浅色/深色主题">深色模式</button>
    </div>
  </header>

  <section class="kpi-strip" id="kpi-strip"></section>

  <main class="main-view active" id="view-trace">
    <div class="split">
      <aside class="pane-left">
        <div class="toolbar">
          <div class="search-row">
            <input id="search-box" class="search-input" type="search" placeholder="搜索节点名称、模型、工具参数或输出正文..." />
            <button class="btn btn-sm" id="btn-expand-all">全部展开</button>
            <button class="btn btn-sm" id="btn-collapse-stages">仅看阶段</button>
          </div>
          <div class="chips" id="type-chips"></div>
          <div class="muted" style="font-size:11.5px; display:flex; justify-content:space-between;">
            <span id="match-count"></span>
            <span>快捷键：↑ / ↓ 切换节点</span>
          </div>
        </div>
        <div class="tree-list" id="tree-list"></div>
      </aside>
      <section class="pane-right" id="inspector">
        <div class="empty-hint">点击左侧任意 Observation 节点查看 Prompt、模型输出、工具调用与耗时详情。</div>
      </section>
    </div>
  </main>

  <main class="main-view" id="view-overview">
    <div class="overview-scroll">
      <div class="overview-container" id="overview-content"></div>
    </div>
  </main>
</div>

<script id="trace-data" type="application/json">__TRACE_JSON__</script>
<script id="bundle-data" type="application/json">__BUNDLE_JSON__</script>
<script>
(() => {
  const TRACE = JSON.parse(document.getElementById("trace-data").textContent);
  const BUNDLE = JSON.parse(document.getElementById("bundle-data").textContent);

  const TYPE_COLORS = {
    AGENT: "var(--t-agent)",
    CHAIN: "var(--t-chain)",
    GENERATION: "var(--t-gen)",
    TOOL: "var(--t-tool)",
    EVALUATOR: "var(--t-eval)",
    RETRIEVER: "var(--t-ret)",
    SPAN: "var(--t-span)"
  };

  const escapeHtml = (s) => String(s ?? "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  const fmtDuration = (ms) => {
    if (ms === null || ms === undefined || Number.isNaN(ms)) return "-";
    if (ms < 1000) return `${Math.round(ms)}ms`;
    const s = ms / 1000;
    if (s < 60) return `${s.toFixed(s < 10 ? 2 : 1)}s`;
    const m = Math.floor(s / 60);
    const remS = Math.round(s % 60);
    if (m < 60) return `${m}m ${remS}s`;
    const h = Math.floor(m / 60);
    return `${h}h ${m % 60}m ${remS}s`;
  };

  const fmtNum = (n) => (n === null || n === undefined) ? "-" : Number(n).toLocaleString("en-US");

  const parseMs = (iso) => {
    if (!iso) return null;
    const t = Date.parse(iso);
    return Number.isNaN(t) ? null : t;
  };

  // Build tree structure from observations
  const rawObs = Array.isArray(TRACE.observations) ? TRACE.observations : [];
  const nodeMap = new Map();
  let minStart = Infinity, maxEnd = -Infinity;

  rawObs.forEach((o, idx) => {
    const startMs = parseMs(o.startTime);
    const endMs = parseMs(o.endTime);
    const durMs = (o.durationMs !== null && o.durationMs !== undefined)
      ? o.durationMs
      : (startMs !== null && endMs !== null ? Math.max(0, endMs - startMs) : 0);
    if (startMs !== null) {
      if (startMs < minStart) minStart = startMs;
      const e = endMs !== null ? endMs : startMs + durMs;
      if (e > maxEnd) maxEnd = e;
    }
    const searchable = [
      o.name, o.type, o.model, o.level, o.statusMessage,
      typeof o.input === "string" ? o.input : JSON.stringify(o.input ?? ""),
      typeof o.output === "string" ? o.output : JSON.stringify(o.output ?? "")
    ].join(" ").toLowerCase();

    nodeMap.set(o.id || `obs-${idx}`, {
      ...o,
      _id: o.id || `obs-${idx}`,
      _startMs: startMs,
      _endMs: endMs !== null ? endMs : (startMs !== null ? startMs + durMs : null),
      _durMs: durMs,
      _children: [],
      _depth: 0,
      _search: searchable
    });
  });

  const roots = [];
  nodeMap.forEach((node) => {
    if (node.parentObservationId && nodeMap.has(node.parentObservationId) && node.parentObservationId !== node._id) {
      nodeMap.get(node.parentObservationId)._children.push(node);
    } else {
      roots.push(node);
    }
  });

  const sortChildren = (list) => {
    list.sort((a, b) => (a._startMs ?? Infinity) - (b._startMs ?? Infinity));
    list.forEach((c) => sortChildren(c._children));
  };
  sortChildren(roots);

  const assignDepth = (list, depth) => {
    list.forEach((n) => {
      n._depth = depth;
      assignDepth(n._children, depth + 1);
    });
  };
  assignDepth(roots, 0);

  const totalSpanMs = (minStart < Infinity && maxEnd > minStart) ? (maxEnd - minStart) : 1;

  // Header & KPIs
  const summary = BUNDLE && BUNDLE.summary;
  const finalVerify = BUNDLE && BUNDLE.final_verify;
  const caseId = TRACE.case_id || (summary && summary.case_id) || "unknown-case";
  document.getElementById("hdr-case").textContent = `Case: ${caseId}`;
  document.getElementById("hdr-source").textContent = `Source: ${TRACE.source || "trace"} (${rawObs.length} obs)`;

  const statusEl = document.getElementById("hdr-status");
  const statusVal = (summary && summary.status) || (roots[0] && roots[0].output && roots[0].output.status) || "recorded";
  statusEl.textContent = `Status: ${statusVal}`;
  statusEl.className = "pill " + (statusVal === "passed" ? "pill-ok" : (statusVal === "inconclusive" ? "pill-warn" : "pill-err"));

  if (finalVerify) {
    const fEl = document.getElementById("hdr-final");
    const clean = finalVerify.poc_block && (finalVerify.variant_block || finalVerify.variant_na) && !finalVerify.silent_fix && !finalVerify.regression && !finalVerify.build_fail;
    fEl.style.display = "inline-flex";
    fEl.textContent = clean ? "Final Eval: RESOLVED CLEAN" : `Final Eval: ${finalVerify.security_verdict} / reg=${finalVerify.regression}`;
    fEl.className = "pill " + (clean ? "pill-ok" : "pill-warn");
  }

  // Compute aggregate stats from observations (fallback if no summary.json)
  let obsInTok = 0, obsOutTok = 0, genCount = 0, toolCount = 0;
  nodeMap.forEach((n) => {
    if (n.type === "GENERATION") {
      genCount++;
      if (n.usageDetails) {
        obsInTok += Number(n.usageDetails.input || 0);
        obsOutTok += Number(n.usageDetails.output || 0);
      }
    }
    if (n.type === "TOOL" || n.type === "RETRIEVER") toolCount++;
  });

  const kpis = [
    { label: "Run / Trace", val: (TRACE.run_id || TRACE.trace_id || "-").slice(0, 12) },
    { label: "Profile / Mode", val: summary ? `${summary.profile || summary.scenario || "-"} (${summary.mode})` : (TRACE.source || "-") },
    { label: "Attempts", val: summary ? `${summary.attempts} (selected #${summary.selected_attempt ?? "-"})` : "-" },
    { label: "Total Duration", val: fmtDuration(summary && summary.usage ? summary.usage.duration_ms : (maxEnd > minStart ? maxEnd - minStart : null)) },
    { label: "LLM Generations", val: fmtNum(genCount) },
    { label: "Tool Calls", val: fmtNum(summary && summary.usage ? summary.usage.tool_calls : toolCount) },
    { label: "Prompt Tokens", val: fmtNum(summary && summary.usage ? summary.usage.prompt_tokens : obsInTok) },
    { label: "Completion Tokens", val: fmtNum(summary && summary.usage ? summary.usage.completion_tokens : obsOutTok) },
  ];
  if (finalVerify) {
    const vCount = finalVerify.variant_outcomes ? Object.keys(finalVerify.variant_outcomes).length : 0;
    kpis.push({ label: "Held-out Variants", val: finalVerify.variant_block ? `Blocked (${vCount}/${vCount})` : String(finalVerify.variant_block) });
    kpis.push({ label: "R1 Regression", val: finalVerify.regression ? "FAIL" : "0 Regressions" });
  }
  document.getElementById("kpi-strip").innerHTML = kpis.map((k) =>
    `<div class="kpi"><span class="label">${escapeHtml(k.label)}</span><span class="val">${escapeHtml(k.val)}</span></div>`
  ).join("");

  // State for Tree
  const expanded = new Set();
  nodeMap.forEach((n) => { if (n._depth <= 1) expanded.add(n._id); });
  let selectedId = roots[0] ? roots[0]._id : null;
  let activeType = "ALL";
  let searchQuery = "";
  let visibleFlat = [];

  // Type chips
  const typeCounts = { ALL: rawObs.length, ERROR: 0 };
  nodeMap.forEach((n) => {
    typeCounts[n.type] = (typeCounts[n.type] || 0) + 1;
    if (n.level === "ERROR") typeCounts.ERROR++;
  });
  const chipOrder = ["ALL", "AGENT", "CHAIN", "GENERATION", "TOOL", "RETRIEVER", "EVALUATOR", "SPAN", "ERROR"]
    .filter((t) => t === "ALL" || (typeCounts[t] || 0) > 0);

  const renderChips = () => {
    const el = document.getElementById("type-chips");
    el.innerHTML = chipOrder.map((t) =>
      `<button class="chip ${activeType === t ? "active" : ""}" data-type="${t}">${t} (${typeCounts[t] || 0})</button>`
    ).join("");
    el.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeType = btn.dataset.type;
        renderChips();
        renderTree();
      });
    });
  };

  const nodeMatches = (node) => {
    if (activeType === "ERROR" && node.level !== "ERROR") return false;
    if (activeType !== "ALL" && activeType !== "ERROR" && node.type !== activeType) return false;
    if (searchQuery && !node._search.includes(searchQuery)) return false;
    return true;
  };

  const renderTree = () => {
    const filtering = activeType !== "ALL" || searchQuery.length > 0;
    visibleFlat = [];

    if (filtering) {
      // Keep tree ancestors of matching nodes so context stays clear
      const keepSet = new Set();
      const dfsMark = (node) => {
        let hit = nodeMatches(node);
        for (const ch of node._children) {
          if (dfsMark(ch)) hit = true;
        }
        if (hit) keepSet.add(node._id);
        return hit;
      };
      roots.forEach(dfsMark);

      const walkFiltered = (list) => {
        for (const n of list) {
          if (!keepSet.has(n._id)) continue;
          visibleFlat.push(n);
          walkFiltered(n._children);
        }
      };
      walkFiltered(roots);
    } else {
      const walk = (list) => {
        for (const n of list) {
          visibleFlat.push(n);
          if (n._children.length > 0 && expanded.has(n._id)) {
            walk(n._children);
          }
        }
      };
      walk(roots);
    }

    document.getElementById("match-count").textContent =
      `显示 ${visibleFlat.length} / ${rawObs.length} 个节点`;

    const treeEl = document.getElementById("tree-list");
    treeEl.innerHTML = visibleFlat.map((n) => {
      const hasKids = n._children.length > 0;
      const isExp = filtering || expanded.has(n._id);
      const leftPct = (n._startMs !== null && minStart < Infinity)
        ? Math.max(0, Math.min(98, ((n._startMs - minStart) / totalSpanMs) * 100))
        : 0;
      const widthPct = (n._durMs && totalSpanMs > 0)
        ? Math.max(1.5, Math.min(100 - leftPct, (n._durMs / totalSpanMs) * 100))
        : 1.5;
      const barColor = TYPE_COLORS[n.type] || "var(--t-span)";
      const tok = n.usageDetails && n.usageDetails.total ? `${fmtNum(n.usageDetails.total)} tok` : "";
      const isDirectMatch = !filtering || nodeMatches(n);

      return `<div class="tree-row ${n._id === selectedId ? "selected" : ""} ${n.level === "ERROR" ? "is-error" : ""}"
                   data-id="${escapeHtml(n._id)}" style="${isDirectMatch ? "" : "opacity:0.55"}">
        <div class="tree-main">
          <span class="indent" style="width:${n._depth * 14}px"></span>
          <span class="toggle" data-toggle="${escapeHtml(n._id)}">${hasKids ? (isExp ? "▾" : "▸") : "·"}</span>
          <span class="type-badge tb-${escapeHtml(n.type)}">${escapeHtml(n.type.slice(0, 4))}</span>
          <span class="node-name" title="${escapeHtml(n.name)}">${escapeHtml(n.name)}</span>
          ${tok ? `<span class="node-tokens">${tok}</span>` : ""}
        </div>
        <div class="gantt-cell">
          <span class="dur-text">${fmtDuration(n._durMs)}</span>
          <div class="gantt-track"><div class="gantt-bar" style="left:${leftPct.toFixed(2)}%;width:${widthPct.toFixed(2)}%;background:${barColor}"></div></div>
        </div>
      </div>`;
    }).join("");

    treeEl.querySelectorAll(".tree-row").forEach((row) => {
      row.addEventListener("click", (e) => {
        const toggleEl = e.target.closest("[data-toggle]");
        const id = row.dataset.id;
        if (toggleEl && !filtering) {
          const node = nodeMap.get(id);
          if (node && node._children.length > 0) {
            if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
            renderTree();
            return;
          }
        }
        selectedId = id;
        renderTree();
        renderInspector(nodeMap.get(id));
      });
    });
  };

  const tryPrettyJson = (val) => {
    if (typeof val === "string") {
      const trimmed = val.trim();
      if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
        try { return JSON.stringify(JSON.parse(trimmed), null, 2); } catch {}
      }
      return val;
    }
    if (val === null || val === undefined) return "(null)";
    return JSON.stringify(val, null, 2);
  };

  const renderInputBlock = (node) => {
    const inp = node.input;
    if (Array.isArray(inp) && inp.length > 0 && inp.every((m) => m && typeof m === "object" && "role" in m && "content" in m)) {
      return `<div class="msg-list">` + inp.map((m, i) => {
        const role = String(m.role || "unknown").toLowerCase();
        const content = typeof m.content === "string" ? m.content : JSON.stringify(m.content, null, 2);
        const autoCollapse = (role === "system" && content.length > 900) || (inp.length > 4 && i < inp.length - 2);
        return `<div class="msg-box">
          <div class="msg-head" onclick="this.nextElementSibling.classList.toggle('collapsed')">
            <span class="msg-role-${escapeHtml(role)}">#${i + 1} ${escapeHtml(role.toUpperCase())}</span>
            <span class="muted">${fmtNum(content.length)} chars · 点击展开/折叠</span>
          </div>
          <div class="msg-body ${autoCollapse ? "collapsed" : ""}">${escapeHtml(content)}</div>
        </div>`;
      }).join("") + `</div>`;
    }
    return `<pre class="code-block">${escapeHtml(tryPrettyJson(inp))}</pre>`;
  };

  const renderInspector = (node) => {
    const el = document.getElementById("inspector");
    if (!node) {
      el.innerHTML = `<div class="empty-hint">未选中节点。</div>`;
      return;
    }
    const parent = node.parentObservationId ? nodeMap.get(node.parentObservationId) : null;
    const usage = node.usageDetails || {};

    el.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">
            <span class="type-badge tb-${escapeHtml(node.type)}">${escapeHtml(node.type)}</span>
            <span>${escapeHtml(node.name)}</span>
            ${node.level === "ERROR" ? `<span class="pill pill-err">ERROR: ${escapeHtml(node.statusMessage || "")}</span>` : ""}
          </h2>
          <div style="display:flex;gap:6px;">
            ${parent ? `<button class="btn btn-sm" id="jump-parent">↑ 父节点: ${escapeHtml(parent.name)}</button>` : ""}
            <button class="btn btn-sm" id="copy-raw">复制原始 JSON</button>
          </div>
        </div>
        <div class="meta-grid">
          <div class="meta-item"><div class="k">Duration</div><div class="v">${fmtDuration(node._durMs)}</div></div>
          <div class="meta-item"><div class="k">Start / End (UTC)</div><div class="v">${escapeHtml((node.startTime || "-").replace("T", " ").slice(0, 19))}</div></div>
          <div class="meta-item"><div class="k">Model</div><div class="v">${escapeHtml(node.model || "-")}</div></div>
          <div class="meta-item"><div class="k">Tokens (in / out / total)</div><div class="v">${usage.total !== undefined ? `${fmtNum(usage.input)} / ${fmtNum(usage.output)} / ${fmtNum(usage.total)}` : "-"}</div></div>
          <div class="meta-item"><div class="k">Observation ID</div><div class="v">${escapeHtml(node._id)}</div></div>
          <div class="meta-item"><div class="k">Children</div><div class="v">${node._children.length}</div></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Input</h3>
          <button class="btn btn-sm" id="copy-input">复制 Input</button>
        </div>
        ${renderInputBlock(node)}
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Output</h3>
          <button class="btn btn-sm" id="copy-output">复制 Output</button>
        </div>
        <pre class="code-block">${escapeHtml(tryPrettyJson(node.output))}</pre>
      </div>

      ${(node.metadata && Object.keys(node.metadata).length > 0) || node.modelParameters ? `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Metadata & Model Parameters</h3></div>
        <pre class="code-block">${escapeHtml(JSON.stringify({ metadata: node.metadata, modelParameters: node.modelParameters }, null, 2))}</pre>
      </div>` : ""}
    `;

    const jp = document.getElementById("jump-parent");
    if (jp && parent) {
      jp.addEventListener("click", () => {
        selectedId = parent._id;
        renderTree();
        renderInspector(parent);
      });
    }
    const copyText = (txt, btn) => {
      navigator.clipboard?.writeText(txt).then(() => {
        const old = btn.textContent;
        btn.textContent = "已复制";
        setTimeout(() => btn.textContent = old, 1200);
      });
    };
    document.getElementById("copy-raw").onclick = (e) => copyText(JSON.stringify(node, (k, v) => k.startsWith("_") ? undefined : v, 2), e.target);
    document.getElementById("copy-input").onclick = (e) => copyText(tryPrettyJson(node.input), e.target);
    document.getElementById("copy-output").onclick = (e) => copyText(tryPrettyJson(node.output), e.target);
  };

  // Render Overview & Patch Evolution tab
  const renderDiff = (diffText) => {
    if (!diffText) return `<div class="muted">(无补丁内容)</div>`;
    return `<div class="diff-view">` + diffText.split("\n").map((line) => {
      let cls = "diff-line";
      if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git")) cls += " diff-file";
      else if (line.startsWith("@@")) cls += " diff-hunk";
      else if (line.startsWith("+")) cls += " diff-add";
      else if (line.startsWith("-")) cls += " diff-del";
      return `<div class="${cls}">${escapeHtml(line || " ")}</div>`;
    }).join("") + `</div>`;
  };

  const renderOverview = () => {
    const el = document.getElementById("overview-content");
    if (!BUNDLE || (!BUNDLE.summary && (!BUNDLE.attempts || BUNDLE.attempts.length === 0))) {
      el.innerHTML = `<div class="empty-hint">未加载本地运行目录工件（仅提供 trace.json）。使用 --run-dir 参数可同时展示补丁演进与最终评测结果。</div>`;
      return;
    }

    let html = "";

    // Trajectory Summary
    if (BUNDLE.trajectory && BUNDLE.trajectory.length > 0) {
      html += `<div class="card">
        <div class="card-header"><h3 class="card-title">状态机轨迹（trajectory.jsonl）</h3></div>
        <table class="tbl">
          <thead><tr><th>Step</th><th>Stage</th><th>Status / Decision</th><th>Detail</th></tr></thead>
          <tbody>
            ${BUNDLE.trajectory.map((ev) => {
              const info = ev.decision || ev.security_verdict || ev.status || ev.suite_id || "-";
              const detail = ev.reason || ev.detail || (ev.failure_type ? `failure=${ev.failure_type}, reg=${ev.regression_status}` : "") || (ev.patch_id ? `patch=${ev.patch_id.slice(0,12)}` : "");
              return `<tr>
                <td>${ev.step}</td>
                <td><code>${escapeHtml(ev.stage)}</code></td>
                <td><b>${escapeHtml(info)}</b></td>
                <td>${escapeHtml(detail)}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>`;
    }

    // Root Causes
    if (BUNDLE.root_causes && BUNDLE.root_causes.length > 0) {
      html += `<div class="card">
        <div class="card-header"><h3 class="card-title">根因演进（Root Cause Reports）</h3></div>
        <div class="grid-2">
          ${BUNDLE.root_causes.map((rc) => `
            <div style="border:1px solid var(--border);border-radius:8px;padding:12px;">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                <b>Root Cause v${rc.version}</b>
                <span class="pill pill-info">${escapeHtml(rc.status)}</span>
              </div>
              <p style="margin:0 0 8px 0;"><b>Claim:</b> ${escapeHtml(rc.claim)}</p>
              <p style="margin:0 0 6px 0;"><b>Repair Targets:</b> <code>${escapeHtml((rc.repair_targets || []).join(", "))}</code></p>
              <p style="margin:0;"><b>Preserve (${(rc.preserve || []).length}):</b></p>
              <ul style="margin:4px 0 0 18px;padding:0;font-size:12.5px;">
                ${(rc.preserve || []).map((p) => `<li>${escapeHtml(p)}</li>`).join("")}
              </ul>
            </div>
          `).join("")}
        </div>
      </div>`;
    }

    // Attempts & Diffs
    if (BUNDLE.attempts && BUNDLE.attempts.length > 0) {
      html += `<div class="card">
        <div class="card-header"><h3 class="card-title">候选补丁演进与验证反馈（Attempts）</h3></div>
        ${BUNDLE.attempts.map((a) => {
          const v = a.verify || {};
          const r = a.regression || null;
          const isSel = summary && summary.selected_attempt && a.name === `attempt-${String(summary.selected_attempt).padStart(2, "0")}`;
          return `<div style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:12px;">
            <div class="card-header">
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <b>${escapeHtml(a.name)}</b>
                ${isSel ? `<span class="pill pill-ok">FROZEN / SELECTED</span>` : ""}
                <span class="pill ${v.security_verdict === "blocked" ? "pill-ok" : "pill-err"}">security: ${escapeHtml(v.security_verdict || "-")}</span>
                <span class="pill ${v.regression_status === "pass" ? "pill-ok" : "pill-warn"}">regression: ${escapeHtml(v.regression_status || "-")}</span>
                <span class="pill pill-muted">reviewer: ${escapeHtml(v.reviewer_status || "-")}</span>
                ${v.failure_type && v.failure_type !== "none" ? `<span class="pill pill-err">failure: ${escapeHtml(v.failure_type)}</span>` : ""}
              </div>
              <span class="muted" style="font-family:var(--font-mono);font-size:11.5px;">
                rc_v${a.candidate ? a.candidate.root_cause_version : "-"} · patch ${(a.candidate && a.candidate.patch_id || "").slice(0, 12)}
              </span>
            </div>
            ${v.detail ? `<p style="margin:0 0 8px 0;"><b>Verify / Reviewer Feedback:</b> ${escapeHtml(v.detail)}</p>` : ""}
            ${r ? `<p class="muted" style="margin:0 0 8px 0;font-size:12px;">Regression Coverage: requirement=${(r.requirement_coverage*100).toFixed(0)}%, execution=${(r.execution_coverage*100).toFixed(0)}%, pass_rate=${(r.pass_rate*100).toFixed(0)}% (${r.passed_checks}/${r.executed_checks})</p>` : ""}
            ${renderDiff(a.patch_diff)}
          </div>`;
        }).join("")}
      </div>`;
    }

    // Final Held-out Evaluation
    if (finalVerify) {
      html += `<div class="card">
        <div class="card-header">
          <h3 class="card-title">私有 Held-out 最终评测（eval-final）</h3>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <span class="pill ${finalVerify.poc_block ? "pill-ok" : "pill-err"}">PoC Block: ${finalVerify.poc_block}</span>
            <span class="pill ${finalVerify.variant_block ? "pill-ok" : "pill-err"}">Variant Block: ${finalVerify.variant_block}</span>
            <span class="pill ${!finalVerify.silent_fix ? "pill-ok" : "pill-err"}">Silent Fix: ${finalVerify.silent_fix}</span>
            <span class="pill ${!finalVerify.regression ? "pill-ok" : "pill-err"}">R1 Regression: ${finalVerify.regression}</span>
          </div>
        </div>
        <table class="tbl">
          <thead><tr><th>Check ID</th><th>Stage</th><th>Result</th><th>Detail</th></tr></thead>
          <tbody>
            ${(finalVerify.checks || []).map((c) => `
              <tr>
                <td><code>${escapeHtml(c.check_id)}</code></td>
                <td>${escapeHtml(c.stage)}</td>
                <td><span class="pill ${c.result === "pass" ? "pill-ok" : "pill-err"}">${escapeHtml(c.result)}</span></td>
                <td>${escapeHtml((c.detail || "").slice(0, 180))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>`;
    }

    el.innerHTML = html;
  };

  // Controls
  document.getElementById("search-box").addEventListener("input", (e) => {
    searchQuery = e.target.value.trim().toLowerCase();
    renderTree();
  });
  document.getElementById("btn-expand-all").addEventListener("click", () => {
    nodeMap.forEach((n) => expanded.add(n._id));
    renderTree();
  });
  document.getElementById("btn-collapse-stages").addEventListener("click", () => {
    expanded.clear();
    nodeMap.forEach((n) => { if (n._depth <= 1) expanded.add(n._id); });
    renderTree();
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".main-view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`view-${btn.dataset.tab}`).classList.add("active");
    });
  });

  const themeBtn = document.getElementById("theme-toggle");
  themeBtn.addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "light" : "dark");
    themeBtn.textContent = isDark ? "深色模式" : "浅色模式";
  });

  document.addEventListener("keydown", (e) => {
    if (document.activeElement && document.activeElement.tagName === "INPUT") return;
    if (!document.getElementById("view-trace").classList.contains("active")) return;
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const idx = visibleFlat.findIndex((n) => n._id === selectedId);
    const nextIdx = e.key === "ArrowDown"
      ? Math.min(visibleFlat.length - 1, idx + 1)
      : Math.max(0, idx - 1);
    if (visibleFlat[nextIdx]) {
      selectedId = visibleFlat[nextIdx]._id;
      renderTree();
      renderInspector(visibleFlat[nextIdx]);
      const row = document.querySelector(`.tree-row[data-id="${CSS.escape(selectedId)}"]`);
      if (row) row.scrollIntoView({ block: "nearest" });
    }
  });

  renderChips();
  renderTree();
  if (selectedId && nodeMap.has(selectedId)) renderInspector(nodeMap.get(selectedId));
  renderOverview();
})();
</script>
</body>
</html>
"""


def render_trace_html(
    trace_payload: dict[str, Any],
    *,
    run_bundle: dict[str, Any] | None = None,
    title: str | None = None,
) -> str:
    """将统一 Trace JSON（及可选本地工件）渲染为单文件完全离线 HTML 回放器。"""
    normalized_obs = [
        normalize_observation(obs)
        for obs in (trace_payload.get("observations") or [])
        if isinstance(obs, dict)
    ]
    payload = {
        **trace_payload,
        "observation_count": len(normalized_obs),
        "observations": _sort_observations(normalized_obs),
    }
    case_id = payload.get("case_id") or (run_bundle or {}).get("summary", {}).get("case_id") or "trace"
    resolved_title = title or f"VulnFixLoop Trace Replay — {case_id}"
    safe_title = (
        resolved_title.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return (
        _HTML_TEMPLATE.replace("__TITLE__", safe_title)
        .replace("__TRACE_JSON__", _safe_inline_json(payload))
        .replace("__BUNDLE_JSON__", _safe_inline_json(run_bundle or {}))
    )


def _atomic_write(path: Path, text: str) -> None:
    from .artifacts import _atomic_write_text

    _atomic_write_text(path, text)


def _resolve_run_meta(run_dir: Path | None, trace_id: str | None) -> tuple[str, str, str]:
    run_id = ""
    case_id = ""
    if run_dir is not None:
        summary = _read_json_if_exists(run_dir / "summary.json") or {}
        run_id = str(summary.get("run_id") or run_dir.name)
        case_id = str(summary.get("case_id") or "")
    resolved_trace_id = trace_id or (derive_trace_id(run_id) if run_id else "")
    if not resolved_trace_id:
        raise ValueError("必须提供 --trace-id 或包含 summary.json 的 --run-dir")
    return resolved_trace_id, run_id, case_id


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="导出 Langfuse Trace 并生成离线交互式 HTML 回放器"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_exp = sub.add_parser(
        "export-langfuse",
        help="从 Langfuse v2 API 拉取整条 Trace 为 JSON，并生成离线 HTML 回放页",
    )
    p_exp.add_argument("--run-dir", type=Path, default=None, help="本地运行目录（自动推导 trace_id 并融合工件）")
    p_exp.add_argument("--trace-id", type=str, default=None, help="显式指定 Langfuse trace_id")
    p_exp.add_argument("--output-json", type=Path, default=None, help="导出 JSON 路径（默认 <run-dir>/trace.json）")
    p_exp.add_argument("--output-html", type=Path, default=None, help="导出 HTML 路径（默认 <run-dir>/trace-viewer.html）")
    p_exp.add_argument("--no-html", action="store_true", help="仅导出 JSON，不生成 HTML")

    p_ren = sub.add_parser(
        "render-html",
        help="将本地 trace.json（Langfuse 导出或运行时自动落盘）渲染为离线 HTML 回放页",
    )
    p_ren.add_argument("--trace-json", type=Path, required=True, help="trace.json 文件路径")
    p_ren.add_argument("--run-dir", type=Path, default=None, help="可选：运行目录（默认取 trace.json 所在目录）")
    p_ren.add_argument("--output-html", type=Path, default=None, help="导出 HTML 路径（默认 <trace-dir>/trace-viewer.html）")

    args = parser.parse_args(argv)

    if args.cmd == "export-langfuse":
        trace_id, run_id, case_id = _resolve_run_meta(args.run_dir, args.trace_id)
        payload = fetch_langfuse_trace(trace_id, run_id=run_id, case_id=case_id)
        out_json = args.output_json or (
            (args.run_dir / "trace.json") if args.run_dir else Path(f"trace-{trace_id}.json")
        )
        _atomic_write(out_json, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        print(f"exported json: {out_json} ({payload['observation_count']} observations)")

        if not args.no_html:
            out_html = args.output_html or out_json.with_name("trace-viewer.html")
            bundle = load_run_bundle(args.run_dir) if args.run_dir else None
            html = render_trace_html(payload, run_bundle=bundle)
            _atomic_write(out_html, html)
            print(f"rendered html: {out_html}")
        return

    if args.cmd == "render-html":
        payload = json.loads(args.trace_json.read_text(encoding="utf-8"))
        run_dir = args.run_dir or args.trace_json.parent
        bundle = load_run_bundle(run_dir) if run_dir.is_dir() else None
        out_html = args.output_html or args.trace_json.with_name("trace-viewer.html")
        html = render_trace_html(payload, run_bundle=bundle)
        _atomic_write(out_html, html)
        print(f"rendered html: {out_html} ({len(payload.get('observations') or [])} observations)")


if __name__ == "__main__":
    main()
