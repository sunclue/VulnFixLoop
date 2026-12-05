# Orchestrator & Artifacts 模块规格说明书（`graph.py` / `artifacts.py`）

> 定义 VulnFixLoop 的 LangGraph 状态机调度、统一预算控制、结构化回退路由、候选择优冻结与工件落盘规格。  
> 状态：当前规格（v1，对齐 `ai/vulnfixloop/vulnfixloop/graph.py` 与 `artifacts.py`）。  
> 上游见 [Spec 索引](README.md)、[模块详细设计](../proposal/module-design.md#4-丙--补丁生成与编排) 和 [SEC-Bench Walkthrough](../secbench-walkthrough.md)。

---

## 1. 职责与非职责

### 负责
- 编排 `prepare → diagnose → patch → verify → finish` 主循环及条件回退边。
- 校验跨模块工件的一致性（`case_id`、`base_commit`、`version`、`patch_id`、`scope`），防止脏数据在图内流转。
- 持有并统一扣减单案 `Budget`（候选轮数、工具调用次数、总执行时长），累计全流程 `Usage`。
- 累积开发期已证实的修复要求（按 `check_id` 去重/保留），在候选中择优冻结最终 `patch_id`。
- 负责 `runs/<run_id>/` 全量工件与 `trajectory.jsonl` 的原子化归档与续跑支撑。

### 不负责
- **不直接读写目标仓库源码或执行编译/PoC**（由 `Diagnosis`、`Patcher`、`Harness` 各自执行）。
- **不调用 LLM**（仅按依赖注入的函数签名调度各业务模块）。
- **不解释原始构建/崩溃日志**（只依据 `Verification` 输出的结构化 `VerifyReport.failure_type` 路由，并把当前 `RootCauseReport` 与同根因版本的失败历史提供给 `Verification` 用于分流判定）。

---

## 2. 对外接口与状态定义

### 2.1 装配入口（`graph.py`）

```python
def build_graph(
    load_case: Callable[[], CaseInput],
    analyze: Callable[[CaseInput, VerifyReport | None, int, Budget], RootCauseReport],
    propose_patch: Callable[
        [CaseInput, RootCauseReport, tuple[VerifyReport, ...], Budget], PatchCandidate
    ],
    check_candidate: Callable[[CaseInput, PatchCandidate, int], tuple[ExecutionRecord, ...]],
    verify_candidate: Callable[
        [PatchCandidate, tuple[ExecutionRecord, ...], VerifyScope], VerifyReport
    ],
) -> CompiledStateGraph
```

### 2.2 图状态 `RunState`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `case` | `CaseInput` | 当前案例公开视图 |
| `budget` | `Budget` | 案例级硬预算上限（`max_attempts=3, max_tool_calls=15, max_duration_ms=600_000`） |
| `usage` | `Usage` | 累计消耗（`tool_calls / prompt_tokens / completion_tokens / duration_ms`） |
| `analyses` | `tuple[RootCauseReport, ...]` | 历次根因报告（按 `version` 1, 2, ... 递增追加） |
| `rounds` | `tuple[tuple[PatchCandidate, tuple[ExecutionRecord, ...], VerifyReport], ...]` | 每轮候选、执行记录与验证报告的三元组历史 |
| `candidate` | `PatchCandidate` | 当前轮候选补丁 |
| `verify` | `VerifyReport` | 当前轮开发期验证报告 |
| `status` | `RunStatus` | 终态（`passed / needs_evidence / not_reproducible / inconclusive / budget_exhausted`） |
| `trajectory` | `tuple[dict, ...]` | 逐步状态迁移与消耗事件 |

---

## 3. 状态机流转与路由规格

```mermaid
flowchart TD
    S(("START")) --> P["prepare (INTAKE + REPRODUCE)"]
    P -->|"baseline_reproduced == False"| F["finish"]
    P -->|"otherwise"| D["diagnose (LOCALIZE + ROOT_CAUSE)"]
    D -->|"status == needs_evidence OR budget exhausted"| F
    D -->|"status == ready"| PA["patch (PATCH)"]
    PA --> V["verify (Harness + Verification)"]
    V -->|"failure_type in (none, infra_error) OR budget exhausted"| F
    V -->|"failure_type == root_cause_conflict"| D
    V -->|"failure_type == candidate_failed"| PA
    F --> E(("END"))
```

### 3.1 各节点不变量检查（防脏数据）

| 节点 | 前置/后置强制断言 | 违背时行为 |
| --- | --- | --- |
| `prepare` | `budget.max_attempts >= 1`、`max_tool_calls >= 1`、`max_duration_ms >= 1` | 抛出 `ValueError` 拒绝启动 |
| `diagnose` | `(report.case_id, report.base_commit, report.version) == (case.case_id, case.base_commit, len(analyses) + 1)` | 抛出 `ValueError` 中止运行 |
| `patch` | `(candidate.case_id, candidate.base_commit, candidate.root_cause_version) == (case.case_id, case.base_commit, latest_rc.version)` 且 `candidate.diff.strip() != ""` | 抛出 `ValueError` |
| `verify` | `records` 非空；`(report.case_id, report.patch_id) == (candidate.case_id, candidate.patch_id)`；`report.scope == "development"` | 抛出 `ValueError` |

### 3.2 预算计算与止损规则

- 每次调用 `analyze` 或 `propose_patch` 前计算剩余预算：
  ```python
  remaining = Budget(
      max_attempts=max(0, budget.max_attempts - len(rounds)),
      max_tool_calls=max(0, budget.max_tool_calls - usage.tool_calls),
      max_duration_ms=max(0, budget.max_duration_ms - usage.duration_ms),
  )
  ```
- 消耗累加来源：
  - `diagnose` 累加 `report.usage`；
  - `patch` 累加 `candidate.usage`；
  - `verify` 累加 `Usage(duration_ms=sum(r.duration_ms for r in records))`。
- 耗尽条件（满足任一即不可开启新一轮）：`len(rounds) >= budget.max_attempts` 或 `usage.tool_calls >= budget.max_tool_calls` 或 `usage.duration_ms >= budget.max_duration_ms`。
- 递归保护：`graph.invoke(..., config={"recursion_limit": max_attempts * 3 + 4})`。

### 3.3 终态判定优先级（`finish`）

按严格先后顺序裁定 `RunStatus`：
1. `case.baseline_reproduced is False` → **`not_reproducible`**
2. `analyses` 非空且 `analyses[-1].status == "needs_evidence"` → **`needs_evidence`**
3. 未产生任何 `verify`（例如 `diagnose` 阶段已耗尽预算）→ **`budget_exhausted`**
4. `verify.failure_type == "none"` → **`passed`**
5. `verify.failure_type == "infra_error"` → **`inconclusive`**
6. 其余（重试仍失败且预算用尽）→ **`budget_exhausted`**

### 3.4 候选选择与冻结策略（二期增强）

- 当前骨架默认交付最后一轮候选 `rounds[-1]`；进入多轮真实模型生成后，升级为确定性选优函数 `select_final_candidate(rounds)`：
  1. 优先选 `failure_type == "none"` 的候选；
  2. 若均未全通过，优先选 `security_verdict == "blocked"` 且通过 `checks` 数更多的候选；
  3. 平局按 diff 变更行数更小者胜出（最小修改原则）；
  4. 若无任何可应用候选（全部 `apply_failed` / `build_failed`），在 `summary.json` 显式标记 `frozen_patch_id: null`。

---

## 4. 工件归档规格（`artifacts.py`）

### 4.1 落盘目录树

```text
runs/<run_id>/
├── case.json
├── root_cause-01.json ... root_cause-NN.json
├── root_cause.json                  # 仅当 analyses 非空时写出
├── attempt-01/
│   ├── candidate.json               # attempt, base_commit, root_cause_version, patch_id, usage
│   ├── patch.diff                   # UTF-8, LF 换行
│   ├── execution.json               # attempt, patch_id, records[]
│   └── verify.json                  # VerifyReport (含 scope)
├── patch.diff                       # 冻结候选的补丁（无候选时不写出）
├── verify.json                      # 冻结候选的开发期 VerifyReport
├── trajectory.jsonl                 # 每行一个带 step 编号的事件 JSON
└── summary.json                     # scenario, status, attempts, budget, usage
```

### 4.2 公共元数据、原子写与 Langfuse 调试追踪

- 所有 JSON 工件顶层必须包含：`schema_version`、`run_id`、`case_id`、`mode`（`mock` 或 `live`）。
- 正式批跑版本应采用**临时文件写入 + 原子重命名**（`write tmp → fsync → rename`），确保进程被中断时不会留下半截 JSON，支持按已登记工件续跑。
- **Langfuse 调试集成（`observability.py`）**：
  - `Orchestrator` 启动单次运行时创建 `Tracer`（与 `run_id`、`case_id`、`scenario`、`mode` 绑定）；
  - 当环境变量 `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` 已配置且 `VULNFIXLOOP_LANGFUSE_ENABLED` 未设为禁用时，自动挂载 Langfuse trace/span（覆盖 LangGraph 节点、LLM generation、工具调用与 subAgent），并在结束时 `flush()`；
  - 未配置或未安装 `langfuse` 时静默降级为 `NoopTracer`，确保离线单测与无网评测环境零故障。`runs/<run_id>/trajectory.jsonl` 始终保持为离线权威数据源。

---

## 5. 验收标准与测试清单

- [ ] **全终态覆盖**：单测完整覆盖 `passed`、`needs_evidence`、`not_reproducible`、`inconclusive`、`budget_exhausted`（按 `max_attempts` 和按 `max_tool_calls` 两种触发）。
- [ ] **两条回退路径**：
  - `candidate_failed` 回到 `patch`，`root_cause_version` 保持不变，生成新 `patch_id`；
  - `root_cause_conflict` 回到 `diagnose`，`root_cause.version` 递增，下一轮候选绑定新版本。
- [ ] **契约防篡改测试**：构造不匹配的 `patch_id`、`base_commit`、`root_cause_version`、`scope="final"` 注入编排器，均被断言拦截抛出 `ValueError`。
- [ ] **归档一致性**：`summary.json` 中 `attempts == len(rounds)`、`usage` 与各阶段事件累加一致；`not_reproducible` 场景下不生成 `root_cause.json` 和 `patch.diff`。
