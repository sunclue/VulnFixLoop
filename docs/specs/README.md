# VulnFixLoop 模块规格说明书（Specs）

> 本目录存放 VulnFixLoop 按实际系统模块拆分的工程规格说明书，用于指导代码实现、接口联调与验收测试。  
> 当前规格 v1 采用 [公共契约](../../vulnfixloop/contracts.py)。整体流程见 [系统架构](../../README.md#系统架构) 与 [SEC-Bench Walkthrough](../secbench-walkthrough.md)。

---

## 1. 模块索引

| 模块 | Spec 文档 | 代码落点 | 一句话边界 |
| --- | --- | --- | --- |
| **Harness** | [harness.md](harness.md) | `vulnfixloop/harness.py` | SEC-Bench 数据脱敏、容器工作区管理与客观执行事实采集 |
| **Orchestrator & Artifacts** | [orchestrator.md](orchestrator.md) | `vulnfixloop/graph.py`、`artifacts.py`、`__main__.py` | LangGraph 状态机调度、统一预算扣减、结构化路由与工件归档 |
| **Diagnosis (RCA)** | [diagnosis.md](diagnosis.md) | `vulnfixloop/diagnosis.py`（及只读工具） | 只读定位、根因分析、按需 subAgent 补证与带版本交接 |
| **Regression Test Agent** | [regression.md](regression.md) | `vulnfixloop/regression.py`、`regression_tools.py` | 公开功能测试规划、声明式准入和增量覆盖 |
| **Patcher** | [patching.md](patching.md) | `vulnfixloop/patching.py`（及补丁检查工具） | 独立会话补丁生成、本地安全/应用校验与确定性 `patch_id` |
| **Verification** | [verification.md](verification.md) | `vulnfixloop/verification.py` | 消费多阶段执行记录、独立规则裁判、可选语义 Reviewer 与双 `scope` 过滤 |
| **Oracle & Eval Pipeline** | [oracle-eval.md](oracle-eval.md) | `ai/verify/`（规划中） | 离线变体生成与配对过滤、R0/R1 回归基线、B0–B3 批量实验与指标计算 |
| **Shared Infra（共享基建）** | 见各 Spec 对应章节 | `vulnfixloop/tools.py`、`llm.py`、`observability.py` | 4 个只读/补丁校验工具、OpenAI 兼容模型客户端、可选 Langfuse 调试追踪 |

---

## 2. 跨模块公共契约速查

所有在线模块通过 `vulnfixloop/contracts.py`（`SCHEMA_VERSION = 1`）中的不可变 `@dataclass(frozen=True)` 交换数据：

```text
CaseInput
  ─(Diagnosis)────► RootCauseReport (version, status, EvidenceRef[], repair_targets, preserve, usage)
  ─(可选基础规划)──► RegressionPlanReport (suite, added, reused, rejected, usage)
  ─(Patcher)──────► PatchCandidate  (patch_id, root_cause_version, diff, usage)
  ─(可选增量规划)──► RegressionPlanReport (patch_id, suite, usage)
  ─(Harness)──────► ExecutionRecord[] (stage, status, reason_code, check_id, returncode, duration_ms, log_ref)
  ─(Verification)─► VerifyReport    (scope, security_verdict, regression_status, failure_type, checks[])
  ─(Orchestrator)─► RunStatus + 冻结 patch_id + runs/<run_id>/ 全量归档
```

### 公共不变量（所有模块共同遵守）

1. **不可变对象传递**：契约对象全部 `frozen=True`、序列使用 `tuple`，禁止在模块内原地修改上游对象。
2. **公开/私有物理隔离**：`patch`（gold）、`exit_code`、私有 held-out `oracles/` 与 R1 黄金基线**不得出现在线工作区和 `CaseInput` 中**。
3. **执行与裁判解耦**：`Harness` 只报告客观执行事实（`ExecutionRecord`），不做安全/回归/根因冲突判定；`Verification` 统一负责裁判与反馈过滤。
4. **单案统一预算**：`Budget(max_attempts=3, max_tool_calls=15, max_duration_ms=600_000)` 由 `Orchestrator` 持有并按各模块上报的 `Usage` 统一扣减。
5. **跨平台确定性 `patch_id`**：计算 `sha256(f"{case_id}\0{base_commit}\0{normalized_diff}")` 前必须将 `\r\n` 规范化为 `\n`。
6. **诚实终态与分母**：不伪造通过；所有无法判定或不可评测的情况均使用显式终态（`not_reproducible / needs_evidence / inconclusive / budget_exhausted`）或 N/A 标记。
7. **离线权威与 Langfuse 调试分离**：所有实验指标与论文数据必须可纯离线从 `runs/<run_id>/trajectory.jsonl` 与 `summary.json` 复算；**Langfuse** 作为可选开发/联调追踪层（按环境变量开关，未配置或未安装时静默降级为 no-op），负责可视化追踪 LangGraph 节点、LLM generation、工具调用与 subAgent 耗时。

---

## 3. 已冻结的关键工程决策

1. **运行与模型约束**：共享一台 WSL2/Linux + Docker 评测机跑 Harness 与评测；模型统一走 OpenAI 兼容 API（各自本地 `.env` 配 key 开发，批跑共用主 key）。
2. **开发期验证红线**：`scope="development"` 只跑 `apply + build + 原 PoC + R0 冒烟/公开测试`（+ 可选 Reviewer）；所有配对过滤变体（held-out）与 R1 gold 差分严格留在 `scope="final"`。
3. **`repro` 失败规则分流**：原 PoC 仍崩在原 `repair_targets` 内且首次失败先回 `Patcher`；崩到新位置、同一根因版本连续 2 次 `repro` 失败或 Reviewer 报 `root_cause_dispute` 时退回 `Diagnosis`。
4. **Patcher 编辑方式**：模型输出结构化 `{file, old_block, new_block}` 编辑块，由确定性代码唯一匹配并生成 `unified diff`，再经路径保护与 `git apply --check`。
5. **Diagnosis subAgent 形态**：函数式受限只读短会话（固定微预算，带 `enable_subagents` 开关便于 B3 消融）。
6. **30 条案例抽样**：聚焦 4–6 个代表性项目分层抽样（兼顾二进制解析与文本解释器）。
7. **Langfuse 调试追踪**：通过 `observability.py` 统一接入，按 `run_id` 关联整条执行链；未配置密钥时自动降级，不阻塞离线单测与批跑。
