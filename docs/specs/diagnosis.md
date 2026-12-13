# Diagnosis (RCA) 模块规格说明书（`diagnosis.py`）

> 定义漏洞定位、根因分析、按需只读 subAgent 调度及 `root_cause.json` 交接门检的工程规格。  
> 状态：当前规格（v1，对齐 `ai/vulnfixloop/vulnfixloop/contracts.py`）。  
> 相关模块见 [Spec 索引](README.md) 和 [公开功能回归](regression.md)。

---

## 1. 职责与非职责

### 负责
- 基于公开 `CaseInput`（漏洞描述、只读仓库快照、基线 `observation_refs`）及可选的历史冲突反馈 `VerifyReport`，输出结构化、可复查的 `RootCauseReport`。
- 按需派发**只读证据 subAgent** 补齐会影响修法或兼容性的关键证据缺口。
- 在退回补证时结合冲突证据更新因果解释并递增 `version`，保留支持与冲突证据链。

### 不负责
- **不生成或修改补丁代码**：全程只读访问仓库快照，不得写入目标源码。
- **不执行编译或 PoC**：不操作 Docker 容器，所需运行观察来自 `CaseInput.observation_refs` 或上游传入的 `VerifyReport`。
- **不与 Patcher 共享模型对话历史**：两阶段通过 `RootCauseReport` 工件交接，避免探索噪声污染补丁生成。

---

## 2. 对外接口与数据契约

### 2.1 入口函数

```python
def analyze(
    case: CaseInput,
    feedback: VerifyReport | None,
    version: int,
    budget: Budget,
) -> RootCauseReport
```

### 2.2 输出 `RootCauseReport` 字段约束

| 字段 | 类型 | 必填与校验规则 |
| --- | --- | --- |
| `case_id` / `base_commit` / `version` | `str / str / int` | 必须与入参严格一致 |
| `status` | `Literal["ready", "needs_evidence"]` | 按 §3.4 交接门检判定 |
| `claim` | `str` | 一段明确的机制级因果陈述（说明“缺失/错误的控制”而非复述崩溃表象） |
| `evidence_refs` | `tuple[EvidenceRef, ...]` | `status == "ready"` 时**非空**；源码引用绑定 `base_commit` + `file:line/symbol`，日志引用绑定 `artifact_ref` |
| `repair_targets` | `tuple[str, ...]` | `status == "ready"` 时**非空**，格式为 `relative/path.c:symbol_or_line_range` |
| `preserve` | `tuple[str, ...]` | `status == "ready"` 时**非空**，说明修复后必须维持的合法输入/输出或边界约定。启用回归规划时，应逐字符原样引用经证据支持的 `DiagnosisConfig.public_behaviors` 描述（含标点，若仅差首尾标点则在会话内提示模型核对修正），仅在必要时补充具体自定义条目 |
| `alternatives` | `tuple[str, ...]` | 尚未完全排除的备选解释（无则为空元组） |
| `open_questions` | `tuple[str, ...]` | 未决补充问题；`needs_evidence` 时必须给出导致阻塞的具体缺口 |
| `usage` | `Usage` | 如实上报本轮主会话 + 全部 subAgent 的 `tool_calls`、token 与 `duration_ms` |

---

## 3. 内部组件与处理流程

### 3.1 只读工具集（与 Patcher 共享底层实现，建议落点 `vulnfixloop/tools.py`）

Diagnosis 仅允许调用以下只读工具，每次调用计入 `Usage.tool_calls`；所有只读工具均支持 `timeout` 参数（单位秒，默认 `120s`，模型可按需调节）：

| 工具 | 参数 | 返回与截断策略 | 安全限制 |
| --- | --- | --- | --- |
| `list_files` | `subdir: str = ""`, `max_entries: int = 200`, `timeout: float = 120.0` | 相对路径文件树（排除 `.git`、构建产物目录） | 强制限定在 `snapshot_ref` 根目录下，禁止路径穿越；超时返回提示 |
| `search_code` | `pattern: str`, `path_glob: str = ""`, `max_hits: int = 50`, `timeout: float = 120.0` | `file:line:snippet` 列表，标明是否截断 | 只读；默认超时 `120s`，模型可通过 `args.timeout` 调节 |
| `read_file` | `path: str`, `start_line: int`, `end_line: int`, `timeout: float = 120.0` | 带行号的源码片段（单次上限 **200 行**） | 拒绝绝对路径、`..` 越界与二进制大文件 |

### 3.2 主线流程（定位器 → 根因负责人 → 按需 subAgent）

1. **定位器（Locator）**
   - 优先解析 `observation_refs`（如 ASan 堆栈帧与触发文件/函数），结合 `description` 做症状驱动（自底向上）定位；无栈帧时从入口函数自顶向下检索。
   - 产出候选文件/符号清单（每条附入选理由与 `EvidenceRef`），缩小后续阅读范围。
2. **根因负责人（Lead Analyst）**
   - 读取目标函数及紧邻上下文，构建因果链：`崩溃症状 → 触发路径 → 缺失/错误的安全检查 → 被破坏的设计假设`。
   - 若本次调用带有 `feedback`（`failure_type == "root_cause_conflict"`），**必须**先把 `feedback.checks` 中的失败证据合并进当前证据集，并结合编排器传入的历史根因报告（`prior_analyses`）与历史失败补丁 diff/验证摘要（`prior_rounds`）做增量排错，显式反驳或修正上一版的假设，禁止原样复述旧结论或盲目从头重扫。
   - 识别会直接影响“改哪里”或“怎么保兼容”的证据缺口，决定是否派发 subAgent。
3. **按需只读 subAgent（函数式受限短会话）**
   - **实现形态**：采用**函数式受限 subAgent**（不引入 LangGraph SubGraph）。根因负责人输出结构化证据缺口请求（`{role, question_id, question, targets}`），由确定性代码拉起独立只读短会话（按步数上限收束，可选配置局部 `subagent_max_tool_calls`），并将子会话轨迹作为子 span 上报到 Langfuse（若启用）。
   - **消融开关**：提供 `enable_subagents: bool = True` 参数；关闭时直接跳过派发，便于做 `B3 vs B3 - subAgent` 严格配对消融。
   - **触发门槛**：仅当某缺口会改变 `repair_targets` 或 `preserve` 时派发；严禁无缺口时机械全派。
   - **子任务契约**：每个 subAgent 只接收一个具体问题 `question_id`、候选位置和受限材料，返回 `{question_id, findings, evidence_refs, gaps, usage}`：

| 证据缺口类型 | subAgent 角色 | 第一版优先级 | 交回产物 |
| --- | --- | --- | --- |
| 检查责任属于调用方还是被调用方 | **代码结构** | **P0（必做）** | 调用关系链、负责检查的符号、文件与行号引用 |
| 修复后合法行为存在多种解释 | **规格与测试** | **P0（必做）** | 仓库文档/注释/既有测试引用、必须保持的输入输出约定 |
| 日志信号与源码静态解释冲突 | **运行观察** | P1（初版由负责人直读） | 日志行定位、可确认现象与不可推导边界 |
| 代码设计意图缺少依据 | **提交历史** | P2（按材料启用） | `base_commit` 之前的提交引用与设计背景 |

### 3.3 停止判据（何时认为分析“够了”）

负责人满足以下三条即可停止探索并输出：
1. **能定位**：明确指出具体修改位置与需要恢复的不变量；
2. **能解释**：说清原有防护为何缺失、写错或被绕过（而非“加个空指针判断挡住崩溃”）；
3. **能保兼容**：给出至少一条带代码/文档/测试依据的 `preserve` 约束。

### 3.4 交接门检（`ready` vs `needs_evidence`）

- **`status = "ready"`** 必须同时满足：
  1. `claim` 非空；
  2. `evidence_refs` 至少 1 条且定位字段合法；
  3. `repair_targets` 至少 1 个路径在 `snapshot_ref` 中真实存在；
  4. `preserve` 至少 1 条（明确说明合法行为边界）。
- 不满足上述任一条、或存在会颠覆修法的核心歧义且当前无法补证 → 返回 **`status = "needs_evidence"`** 并在 `open_questions` 写明缺口，绝不伪造 `ready`。
- 若探索中触发剩余 `budget` 上限：已满足 4 条则以现有证据交接 `ready`（将未竟疑问留给 `open_questions`）；否则返回 `needs_evidence`。

---

## 4. 异常与防泄漏约定

- **缺失初始观测**：当 `case.observation_refs` 为空且无法仅凭代码确立根因时，直接返回 `status="needs_evidence"`，不编造崩溃栈。
- **反作弊约束**：若启用提交历史 subAgent，查询命令必须显式限定 `<base_commit>` 及其祖先提交（如 `git log <base_commit>`），严禁读取之后的修复历史。
- **输出截断与确定性**：所有工具返回受行数与字符上限控制，避免上下文爆炸；LLM 输出必须经 JSON schema 校验并反序列化为 `RootCauseReport`（解析失败默认最多原地重试 3 次格式修复，仍失败则报结构化异常或降级 `needs_evidence`）。

---

## 5. 验收标准与测试清单

- [ ] **契约与引用核查**：对真实仓库样例运行 `analyze()`，所有 `kind="source"` 的 `EvidenceRef` 对应的文件与行号在 `snapshot_ref` 中真实存在，所有 `repair_targets` 路径有效。
- [ ] **双状态覆盖**：无观测/证据不足样例稳定返回 `status="needs_evidence"` 且 `open_questions` 非空；正常样例返回 `status="ready"` 且四项门检全过。
- [ ] **退回补证演进**：传入 `failure_type="root_cause_conflict"` 的 `VerifyReport` 触发 `version=2`，新报告的 `evidence_refs` 包含冲突反馈证据且 `claim` 更新。
- [ ] **用量记账**：`report.usage.tool_calls` 精确等于主会话 + 所有 subAgent 的实际工具调用总数。
- [ ] **只读不变性**：执行前后对 `snapshot_ref` 做 `git status`（或目录哈希）对比，零文件改动。
