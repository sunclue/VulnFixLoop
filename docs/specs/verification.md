# Verification 模块规格说明书（`verification.py`）

> 定义独立规则裁判、三值安全判定、回归状态分离、可选语义 Reviewer 与开发/最终双 `scope` 反馈过滤的工程规格。  
> 状态：当前规格（v1，对齐 `ai/vulnfixloop/vulnfixloop/verification.py` 与 `contracts.py`）。  
> 相关文档见 [Spec 索引](README.md) 和 [回归规划](regression.md)。

---

## 1. 职责与非职责

### 负责
- 消费 `Harness` 产出的客观多阶段 `tuple[ExecutionRecord, ...]`，执行确定性**规则裁判**，输出结构化 `VerifyReport`。
- 将**安全结论（`security_verdict`）**与**功能回归结论（`regression_status`）**严格拆开记录，不把回归失败混进安全通过率，也不把环境错误伪装成补丁失败。
- 提供可开关的**语义 Reviewer** 扩展点（用于 B3 消融实验），独立审查补丁是否符合 `RootCauseReport` 的约束与 `preserve` 列表。
- 按 `scope`（`development` vs `final`）严格控制反馈范围，防止开发期泄露私有评测信息。

### 不负责
- **不直接执行编译、Docker 命令或变异脚本**：所有执行证据由 `Harness` 和离线 `Oracle Pipeline` 提供。
- **不直接修改代码或决定重试次数**：只输出 `failure_type` 和结构化 `checks`，由 `Orchestrator` 结合预算做路由。

---

## 2. 对外接口与数据契约

### 2.1 入口函数

```python
def verify_candidate(
    candidate: PatchCandidate,
    records: tuple[ExecutionRecord, ...],
    scope: VerifyScope = "development",
) -> VerifyReport
```

可选扩展签名（支持 `repro` 失败分流与语义 Reviewer，均保持向后兼容）：
```python
def verify_candidate(
    candidate: PatchCandidate,
    records: tuple[ExecutionRecord, ...],
    scope: VerifyScope = "development",
    *,
    root_cause: RootCauseReport | None = None,
    prior_repro_failures: int = 0,
    enable_reviewer: bool = False,
    regression_suite: RegressionTestSuite | None = None,
) -> VerifyReport
```

### 2.2 输出 `VerifyReport` 契约

| 字段 | 类型 | 语义 |
| --- | --- | --- |
| `case_id` / `patch_id` | `str` | 必须与入参 `candidate` 一致 |
| `scope` | `Literal["development", "final"]` | `development` 用于在线返工；`final` 用于冻结补丁后的正式评测 |
| `security_verdict` | `Literal["repro", "blocked", "inconclusive"]` | 三值安全结论（基于 `repro` 与 `variant` 阶段） |
| `regression_status` | `Literal["pass", "fail", "inconclusive"]` | 独立回归结论（基于 `functional` 阶段） |
| `regression_coverage` | `RegressionCoverage` 或 `None` | 启用规划后含套件标识、版本、缺口、ID 差异和三项覆盖统计 |
| `failure_type` | `Literal["none", "candidate_failed", "root_cause_conflict", "infra_error"]` | 给 `Orchestrator` 做 `REFLECT` 路由的标准化原因码 |
| `checks` | `tuple[CheckResult, ...]` | 每项检查的 `check_id / stage / result(pass|fail|inconclusive) / evidence_refs / detail` |
| `detail` | `str` | 面向反馈和报告的核心判定摘要 |
| `reviewer_status` | `skipped / completed / degraded` | 审查未调用、已完成或调用/解析失败后降级 |
| `reviewer_usage` | `Usage` | 审查单次实际用量，未调用时为零，解析失败时保留模型已返回的用量 |

---

## 3. 规则裁判精确映射逻辑

开发期传入套件时，先核对案例、基线和根因版本。裁判在记录副本上比较标准输出摘要，原始记录留在 `execution.json`。输出不符记功能失败。重复、意外 ID 或缺少输出摘要记为证据异常，已完成的原 PoC 判定保留。缺失计划 ID 或必测需求时，回归不得判通过。无其他失败时直接以 `inconclusive` 收尾。`final` 禁止传入开发套件。

### 3.1 前置校验
1. `records` 为空 → 抛出 `ValueError("执行记录为空")`。
2. 任意 `rec.patch_id != candidate.patch_id` → 抛出 `ValueError("执行记录与候选补丁不匹配")`。
3. `development` 收到 `stage == "variant"` 的记录时直接拒绝，禁止进入裁判、审查或返工反馈。

### 3.2 单条 `ExecutionRecord` → `CheckResult` 映射

| `ExecutionRecord` 条件 | `CheckResult.result` | `EvidenceRef` |
| --- | --- | --- |
| `status == "timeout"` 或 `reason_code in {"infra_error", "missing_observation", "timeout"}` | `inconclusive` | `kind="execution"`, `artifact_ref=log_ref`, `locator=stage` |
| `status == "ok"` | `pass` | 同上 |
| 其余（`status == "error"` 且非设施错误） | `fail` | 同上 |

### 3.3 聚合裁定优先级（严格按序）

| 优先级 | 触发条件 | `security_verdict` | `regression_status` | `failure_type` |
| --- | --- | --- | --- | --- |
| **1. 设施/超时/缺观测** | 任意记录 `status == "timeout"` 或 `reason_code in {"infra_error", "missing_observation", "timeout"}` | `inconclusive` | `inconclusive` | `infra_error` |
| **2. 应用/构建失败** | 任意 `stage in {"apply", "build"}` 且 `status != "ok"` | `inconclusive` | `inconclusive` | `candidate_failed` |
| **3. 安全与回归独立裁定** | `apply / build` 均正常时，分别统计：<br>• `security_records = [stage in {repro, variant}]`：空→`inconclusive`；任一非 `ok`→`repro`；全 `ok`→`blocked`<br>• `functional_records = [stage == functional]`：空→`inconclusive`；任一非 `ok`→`fail`；全 `ok`→`pass` | 见左 | 见左 | 见下表 3.4 |

### 3.4 `failure_type` 路由映射（已冻结：规则分流）

当优先级 1（设施错误）、优先级 2（apply/build 失败）未命中时，按以下规则分流：

1. 存在显式 `reason_code == "root_cause_mismatch"` → **`root_cause_conflict`**（退回 `Diagnosis`）
2. 若 `security_verdict == "repro"`（原 PoC 依然触发崩溃），按**规则分流**：
   - 若同时满足：① 传入了 `root_cause` 且失败 `repro` 记录的 `detail` 命中原 `root_cause.repair_targets`（说明崩溃仍在同一目标文件/函数内，未漂移到新路径）；② 当前 `root_cause.version` 下此前尚无 `repro` 失败（`prior_repro_failures == 0`）；③ 未被语义 Reviewer 标为 `root_cause_dispute` → **`candidate_failed`**（先回 `Patcher` 修正条件/边界，节省 RCA 预算）；
   - 否则（崩溃漂移到新文件/函数、同一根因版本已连续 2 次 `repro` 失败、未提供 `root_cause` 定位上下文、或 Reviewer 判 `root_cause_dispute`）→ **`root_cause_conflict`**（退回 `Diagnosis` 补证并升级根因版本）。
3. 否则若 `regression_status == "fail"` → **`candidate_failed`**（回 `Patcher`）
4. 否则若 `security_verdict == "inconclusive"`（缺少有效安全执行记录）→ **`infra_error`**
5. 否则（`security_verdict == "blocked"` 且 `regression_status in {"pass", "inconclusive"}`）→ **`none`**

> `failure_type == "none"` 表示没有已知的返工原因。无功能记录时，`regression_status` 为 `inconclusive`，完整闭环的编排器以 `inconclusive` 收尾。未执行的检查在轨迹覆盖记录中标为 `skipped`，三值裁判契约保持不变。

---

## 4. 可选语义 Reviewer 与反馈过滤规则

### 4.1 语义 Reviewer（可开关，支持消融实验）
- **输入限制**：仅接收 `candidate.diff`、`root_cause`（`claim / repair_targets / preserve`）以及当前 `scope` 允许的 `checks`；**不读取 `gold patch` 或私有变体**。
- **输出分类**：每条审查意见带源码/检查引用，区分三类：
  - `patch_issue`（如硬编码 PoC 常量、漏处理边界分支）→ 可将 `failure_type` 标记为 `candidate_failed`；
  - `root_cause_dispute`（如补丁仅压制崩溃未恢复不变量、与规格矛盾）→ 可升级为 `root_cause_conflict`；
  - `advisory`（待核实提醒）→ 仅记录到审查字段，**不阻断通过**。
- **消融开关**：通过配置项 `enable_reviewer: bool` 开关，用于 B3 vs B3-no-reviewer 配对对照实验。

### 4.2 双 `scope` 反馈隔离
- **`scope == "development"`**：
  - 只消费开发期 `ExecutionRecord`（`apply / build / repro(原PoC) / 开发期 functional`）；
  - 回传给 `Orchestrator` 和 `Patcher` 的 `VerifyReport` 仅含 `failure_type`、`checks` 与截断 `detail`，绝不包含 held-out 变体输入或 gold 差分详情。
- **`scope == "final"`**：
  - 仅在 `patch_id` 冻结后由正式评测入口调用，消费包含私有 `variant` 和 R1 `functional` 差分在内的全量 `ExecutionRecord`；
  - `Orchestrator` 断言禁止 `scope == "final"` 进入在线修复循环。

---

## 5. 验收标准与测试清单

- [ ] **全状态映射单测**：覆盖 `apply_failed`、`build_failed`、`timeout`、`infra_error`、`missing_observation`、`sanitizer_triggered`、`root_cause_mismatch`、`test_failed`、无 `functional` 记录、全 `ok` 共 10 种组合。
- [ ] **安全与回归正交性验证**：原 PoC 通过（`repro=ok`）但功能测试失败（`functional=error`）时，断言 `security_verdict == "blocked"` 且 `regression_status == "fail"` 且 `failure_type == "candidate_failed"`。
- [ ] **输入完整性防护**：空 `records` 或混合错误 `patch_id` 的 `records` 必须抛出 `ValueError`。
- [ ] **双 `scope` 与 Reviewer 开关**：验证 `scope="final"` 正确透传；验证 `enable_reviewer=False` 时行为 100% 确定性且零 LLM 调用。
