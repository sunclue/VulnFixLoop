# SEC-Bench 数据集结构与系统执行 Walkthrough

> 梳理 SEC-Bench 数据集与 Docker 镜像结构，并按实际系统模块端到端走查 VulnFixLoop 的执行流程。  
> 状态：当前方案文档（已与 `ai/vulnfixloop` 最新 `contracts.py` 对齐）。  
> 上游见 [项目总档案](a-dossier.md)、[模块详细设计](module-design.md)、[验证层设计](verify-design.md) 和 [数据集选型](datasets.md)。

---

## 1. SEC-Bench 数据集结构

[SEC-bench/SEC-bench](https://huggingface.co/datasets/SEC-bench/SEC-bench) 由 **HuggingFace 元数据表** 与 **配套 Docker 镜像** 两部分构成。本项目使用其中的 `patch` 任务模式，计划从 300 条实例中分层抽取约 **30 条子集**（候选池 50 条，切分 dev/test）进行评测。

### 1.1 Splits

| Split | 样本数 | 说明 | 来源 |
| --- | --- | --- | --- |
| `cve` | 200 | 真实开源 C/C++ 项目 CVE 漏洞（如 `njs`、`gpac`、`libredwg`、`libarchive`、`php`、`openexr` 等） | HF 数据集 / `repos/agenticrepair/ARTIFACTS.md` |
| `oss` | 100 | OSS-Fuzz 发现的漏洞实例 | HF 数据集 / `repos/agenticrepair/ARTIFACTS.md` |
| `eval` | 300 | `cve` + `oss` 全集 | HF 数据集 / `repos/agenticrepair/ARTIFACTS.md` |

### 1.2 元数据字段与系统权限分级

HuggingFace 表中每条记录包含 **15 个字段**。在进入 VulnFixLoop 前，系统按隔离边界将其分为三层，严禁直接把原始整行喂给 Agent：

| 权限层 | HF 字段 | 含义与系统内用途 |
| --- | --- | --- |
| **公开视图**<br>（脱敏后写入 `CaseInput`） | `instance_id`、`repo`、`project_name`、`lang`、`work_dir`、`base_commit`、`sanitizer` | 标识项目语言、目标基线提交、容器内工作目录及 sanitizer 类型（Address / Memory / Undefined）。给 Agent 前将 CVE 编号脱敏为内部 `case_id`，防止靠记忆作答。 |
| **公开视图**<br>（脱敏后写入 `CaseInput`） | `bug_description`、`bug_report`、`sanitizer_report` | 漏洞描述、原始 issue 文本（SEC-Bench 构建时已剔除 issue 中直接给出的补丁）以及基线触发的 sanitizer 崩溃栈。其中 `sanitizer_report` 作为初始观测封装进 `observation_refs`。 |
| **执行基座内部**<br>（仅 `Harness` 使用） | `build_sh`、`secb_sh`、`dockerfile` | 编译脚本、容器内 `secb` 辅助脚本（记录 `$BIN` 与 `$INPUT` 复现命令）及镜像构建配方。 |
| **评测私有真值**<br>（物理隔离，仅离线准备与最终评测使用） | `patch`、`exit_code` | `patch` 为官方参考补丁（gold patch）；`exit_code` 为官方期望的修复后退出码（用于 `medium` 口径）。 |

### 1.3 配套 Docker 镜像与官方评测流程

HF 表格本身**不包含仓库源码和 PoC 文件**，它们均打包在对应的官方镜像中（核实自 `repos/agenticrepair/secb/evaluator/eval_instances.py` 与 `templates/eval_patch_script.j2`）：

- **镜像命名**：`hwiwonlee/secb.eval.x86_64.<instance_id>:patch`
- **镜像内关键路径**：
  - `{{ work_dir }}`：检出到 `base_commit` 的漏洞版 Git 仓库；
  - `/testcase/`：烧录好的原始触发 PoC 文件（例如 `/testcase/poc` 或 `/testcase/poc.js`，具体路径可从 `/app/secb_helper.sh` 的 `$INPUT` 解析）；
  - `/app/secb_helper.sh`：提供 `secb patch`（执行 `git apply`）、`secb build`（编译）与 `secb repro`（回放原 PoC）三个入口。
- **官方 `patch` 评测流水线**：
  ```text
  cp model_patch.diff /testcase/
  cd {{ work_dir }} && secb patch       # Step 1: 应用补丁
  secb build                            # Step 2: 编译
  timeout 10 secb repro                 # Step 3: 跑原 PoC（124/137 视为超时）
  ```
- **官方三种通过口径**（`repos/agenticrepair/ARTIFACTS.md`）：
  - `strict`：仅接受 `exit_code == 0` 且无 sanitizer 报告（本项目 `resolved` 对齐此口径）；
  - `medium`：退出码与数据集 `exit_code` 一致且无 sanitizer 报告；
  - `generous`：任意非超时退出且无 sanitizer 报告。

> **关键空白**：SEC-Bench 官方流程只有「单条原 PoC」，**没有变体测试，也没有功能回归测试**（ContraFix 代码复核亦确认其回归门未实现，见 [contrafix-code-review-2026-11.md](../research/contrafix-code-review-2026-11.md)）。因此 VulnFixLoop 在独立验证层补上了**配对过滤变体**与**R1 良性语料差分回归**。

---

## 2. 系统模块总览

VulnFixLoop 按功能职责拆为 **6 个核心模块**，模块间通过 `ai/vulnfixloop/vulnfixloop/contracts.py` 中的不可变数据类解耦交互：

| 模块 | 代码落点 | 核心职责 | 主要产出工件 |
| --- | --- | --- | --- |
| **Harness（案例与执行基座）** | `harness.py` | 案例公开/私有双视图准备、干净工作区与容器执行（`apply / build / repro / functional / variant`）、日志归档 | 公开 `CaseInput`、多阶段 `tuple[ExecutionRecord, ...]` |
| **Orchestrator（编排与预算控制）** | `graph.py`、`artifacts.py` | LangGraph 状态机流转、统一 `Budget / Usage` 扣减、结构化回退路由、候选择优冻结与落盘 | `trajectory.jsonl`、`summary.json`、冻结 `patch_id` |
| **Diagnosis（根因分析）** | `diagnosis.py` | 定位器 + 根因负责人 + 按需只读 subAgent（代码结构、规格与测试等），生成带引用的修复依据 | `RootCauseReport`（`root_cause-XX.json`） |
| **Patcher（补丁生成）** | `patching.py` | 独立模型会话读取当前根因与源码片段生成 diff，执行本地格式/路径/`git apply --check` 校验 | `PatchCandidate`（`patch.diff`、`patch_id`） |
| **Verification（独立验证裁判）** | `verification.py` | 消费多阶段 `ExecutionRecord`（+ 可选语义 Reviewer），输出三值安全判定、回归状态与开发/最终报告 | `VerifyReport`（`verify.json`，带 `scope`） |
| **Oracle & Eval Pipeline（离线素材与实验汇总）** | `verify/`（规划中） | 离线生成与配对过滤 held-out 变体、构建 R1 良性语料黄金基线、批量执行 B0–B3 与指标统计 | 私有 `oracles/`、最终评分表与失败分类 |

---

## 3. 端到端系统执行 Walkthrough

系统完整生命周期分为 **阶段 0（离线准备）→ 阶段 1（在线修复闭环）→ 阶段 2（离线最终评测）**。

```mermaid
sequenceDiagram
    autonumber
    participant SEC as "SEC-Bench (HF + Docker)"
    participant Har as "Harness"
    participant Ora as "Oracle & Eval Pipeline"
    participant Orc as "Orchestrator (LangGraph)"
    participant RCA as "Diagnosis (RCA)"
    participant Pat as "Patcher"
    participant Ver as "Verification"

    Note over SEC,Ora: 阶段 0：离线素材准备（每案例执行一次，全实验复用）
    SEC->>Har: 拉取元数据与 :patch 镜像
    Har->>Har: 脱敏导出公开 CaseInput；构建并 commit :gold 复用镜像
    Har->>Ora: 提供漏洞镜像、:gold 镜像、原 PoC、repro_cmd
    Ora->>Ora: 变异 + 配对过滤 → 私有 held-out 变体 + R1 良性语料基线

    Note over Har,Ver: 阶段 1：在线修复闭环（scope = development）
    Orc->>Har: prepare：load_case()
    Har-->>Orc: 公开 CaseInput（含 observation_refs、baseline_reproduced）
    Orc->>RCA: diagnose：analyze(case, feedback, version, budget)
    RCA->>RCA: 定位器 → 根因负责人 → 按需只读 subAgent
    RCA-->>Orc: RootCauseReport (v1, status=ready)
    Orc->>Pat: patch：propose_patch(case, root_cause, feedback, budget)
    Pat->>Pat: 独立会话生成 diff → 本地格式/路径/git apply 检查
    Pat-->>Orc: PatchCandidate (patch_id #1)
    Orc->>Har: verify：check_candidate(case, candidate, attempt)
    Har-->>Orc: 多阶段 ExecutionRecord (apply/build/repro/functional)
    Orc->>Ver: verify_candidate(candidate, records, scope="development")
    Ver-->>Orc: VerifyReport (security_verdict, regression_status, failure_type)
    Note over Orc,RCA: REFLECT 路由：candidate_failed 回 Patcher；root_cause_conflict 回 Diagnosis 产 v2
    Orc->>Orc: finish：择优冻结最终 patch_id，落盘全量工件与 trajectory.jsonl

    Note over Har,Ora: 阶段 2：离线正式评测与统计（scope = final）
    Orc->>Har: 提交冻结的 patch.diff (patch_id)
    Har->>Har: 一次构建 → 依次执行 原PoC / 私有 held-out 变体 / R0+R1 语料
    Har-->>Ver: 完整 ExecutionRecord 集合
    Ver-->>Ora: VerifyReport (scope="final")
    Ora->>Ora: 汇总 resolved / resolved_clean / silent_fix / regression 与成本
```

---

### 3.1 阶段 0：离线案例准备与评测素材构建

在任何基线或 Agent 运行之前，对冻结的 30 条案例各执行一次离线准备，保证所有实验组（B0–B3 及消融组）面对完全相同的输入与判据：

1. **双视图切分（`Harness`）**
   - 拉取目标实例的 HF 元数据与 `hwiwonlee/secb.eval.x86_64.<instance_id>:patch` 镜像。
   - **公开目录**：写出脱敏后的 `case.json`（对应 `CaseInput`：`case_id`、`base_commit`、`description`、`snapshot_ref`、`lang`、`sanitizer`、`work_dir`、`observation_refs`、`baseline_reproduced`）以及干净的漏洞版源码快照。**不写入 `patch`（gold）与 `exit_code`**。
   - **黄金复用镜像**：利用私有 `patch`（gold）在容器内跑一次 `secb patch && secb build`，通过 `docker commit` 保存为 `<case>:gold`，避免后续每次变体和回归差分重复编译。
2. **评测素材生成与配对过滤（`Oracle Pipeline`）**
   - 从镜像内提取原始 PoC 并解析 `/app/secb_helper.sh` 获取 `repro_cmd`。
   - **变体生成与配对过滤**：以结构化脚本为主（二进制格式做字节/字段二分变异，脚本格式做语法感知数值边界变异，参数型案例做 argv 变异）、LLM 兜底，生成候选输入并分别在**漏洞镜像**与 **`:gold` 镜像**各跑 3 次（单次 10 秒超时）：
     - 满足 `triggers_vuln`（漏洞版 ≥2 次触发同类崩溃 `same_crash`）且 `clean_gold`（gold 版 0 次崩溃）→ 保留为 **valid held-out 变体**，存入私有 `oracles/`；排除触发其他 bug 的 `other_crash`；有效变体少于 3 条则标记 `variant_na`。
   - **R1 良性语料基线**：回收配对过滤中语法合法且不崩溃的输入，辅以仓库自带测试 fixture，在 `:gold` 镜像上各跑 2 次，剔除两次结果不一致的 `unstable` 输入，记录退出码、归一化 stdout/stderr 与输出文件哈希作为回归对照基线。

---

### 3.2 阶段 1：在线修复闭环（`Orchestrator` 驱动）

单条案例的在线运行由 `Orchestrator`（LangGraph `StateGraph`）统一调度，整个过程只读取**公开视图**，预算在 `Budget(max_attempts=3, max_tool_calls=15, max_duration_ms=600_000)` 内统一扣减。

#### Step 1：`prepare`（对应 `INTAKE` + `REPRODUCE`）
- **调用模块**：`Orchestrator` → `Harness.load_case()`
- **处理逻辑**：
  1. 校验 `Budget` 参数合法性，初始化 `Usage()` 累计器与运行轨迹 `trajectory`。
  2. 加载公开 `CaseInput`，检查基线复现标志 `baseline_reproduced` 与初始 `observation_refs`。
- **路由出口**：
  - `baseline_reproduced is False` → 直接进入 `finish`，最终状态记为 `not_reproducible`（避免对无法复现的误报强行打补丁）；
  - 其余情况 → 进入 `diagnose`。

#### Step 2：`diagnose`（对应 `LOCALIZE` + `ROOT_CAUSE`）
- **调用模块**：`Orchestrator` → `Diagnosis.analyze(case, feedback, version, remaining_budget)`
- **模块内部流程**：
  1. **定位器**：读取 `description` 与 `observation_refs`（如 ASan 堆栈），借助只读代码工具（`list_files`、`search_code`、`read_file`）锁定候选文件、符号与数据流路径。
  2. **根因负责人**：整合观测与源码约束，形成主解释，并标注会影响修法的歧义和备选解释（`alternatives`）。
  3. **按需只读 subAgent**：仅当证据缺口会影响修改点或兼容性约束时，向对应证据源派发只读子任务（第一版优先**代码结构**与**规格与测试**，消耗计入同一 `Usage`）：
     - 代码结构：确认校验责任属于调用方还是被调用方；
     - 规格与测试：确认修复后必须保留的合法边界行为（写入 `preserve`）。
  4. **交接门检**：产出带版本号的 `RootCauseReport`（首次 `version=1`，若从 `REFLECT` 退回补证则递增为 `version=2, 3...`，并将冲突证据并入 `evidence_refs`）。
- **编排校验与路由出口**：
  - `Orchestrator` 校验 `case_id / base_commit / version` 匹配并累加 `Usage`；
  - `status == "needs_evidence"` → 进入 `finish`（记 `needs_evidence`）；
  - 工具调用或总时长达到预算上限 → 进入 `finish`（记 `budget_exhausted`）；
  - `status == "ready"` 且预算充足 → 进入 `patch`。

#### Step 3：`patch`（对应 `PATCH`）
- **调用模块**：`Orchestrator` → `Patcher.propose_patch(case, root_cause, feedback, remaining_budget)`
- **模块内部流程**：
  1. **上下文隔离**：为本次候选开启**独立模型会话**，只注入当前版本的 `RootCauseReport`（`claim / repair_targets / preserve`）、按目标位置读取的源码片段，以及前序轮次已证实的开发期反馈 `feedback`。
  2. **候选生成与本地校验**：生成 `unified diff`，在本地先校验格式、目标文件路径合法性（**禁止修改测试文件、构建配置与评测工件**）以及 `git apply --check`。
  3. **身份绑定**：对换行符归一化后的 `diff` 计算 `sha256(case_id + base_commit + diff)` 得到确定性 `patch_id`，绑定 `root_cause_version`，返回 `PatchCandidate`。
- **编排校验**：`Orchestrator` 校验基线、根因版本与非空 diff，累加 `Usage`，进入 `verify`。

#### Step 4：`verify`（对应 `VERIFY` — 执行与裁判分离）
- **调用模块**：`Orchestrator` → `Harness.check_candidate(...)` → `Verification.verify_candidate(..., scope="development")`
- **两段式处理**：
  1. **`Harness` 只产出客观事实**：在干净的容器/工作区副本上基于 `base_commit` 依次执行 `apply` → `build` → `repro`（开发期原 PoC）→ `functional`（开发期冒烟/功能检查），输出多阶段 `tuple[ExecutionRecord, ...]`，明确区分 `status(ok|error|timeout)` 与 `reason_code(apply_failed|build_failed|sanitizer_triggered|test_failed|root_cause_mismatch|infra_error|missing_observation|timeout)`。
  2. **`Verification` 独立裁判（`scope="development"`）**：
     - 规则裁判将多阶段记录转为 `checks: tuple[CheckResult, ...]`，分别给出三值安全结论 `security_verdict(repro|blocked|inconclusive)` 和独立回归状态 `regression_status(pass|fail|inconclusive)`；
     - 可选开启 **语义 Reviewer**，对照 `RootCauseReport` 的 `preserve` 审查 diff，补充审查线索；
     - 过滤为有限开发反馈 `VerifyReport`（**严禁读取或泄露私有 held-out 变体与 gold patch**）。
- **编排校验**：`Orchestrator` 校验 `case_id / patch_id / scope == "development"`，累计执行耗时，进入路由决策。

#### Step 5：`after_verify`（对应 `REFLECT` 结构化路由）
`Orchestrator` 依据 `VerifyReport.failure_type` 和剩余预算决定下一步：

| 判定条件 | 典型成因 | 路由去向 |
| --- | --- | --- |
| `failure_type == "none"` | 开发期安全与功能检查均通过 | `finish`（记 `passed`） |
| `failure_type == "infra_error"` | 容器中断、超时、缺失日志或无有效安全记录 | `finish`（记 `inconclusive`，可恢复设施错误走基础设施重试） |
| 任意预算耗尽（尝试次数 / 工具调用 / 总时长） | 达到 `Budget` 上限 | `finish`（记 `budget_exhausted`） |
| `failure_type == "root_cause_conflict"` | `repro` 仍触发漏洞（`security_verdict == "repro"`）或观测证明根因假设与规格冲突（`root_cause_mismatch`） | 退回 `diagnose`：带冲突 `evidence_refs` 补证，生成 `root_cause` 新版本后再进 `patch` |
| `failure_type == "candidate_failed"` | `apply_failed`、`build_failed` 或 `regression_status == "fail"`（引入功能回归） | 退回 `patch`：复用当前 `root_cause` 版本，将已证实的 `check_id` 失败要求附给下一候选 |

#### Step 6：`finish`（冻结候选与全量归档）
- **调用模块**：`Orchestrator` → `Artifacts.save_run()`
- **处理逻辑**：
  1. 确定本案终态 `RunStatus`（`passed / needs_evidence / not_reproducible / inconclusive / budget_exhausted`）。
  2. 从历史候选中按既定策略择优（优先通过全部强制检查，平局取变更范围更小者）**冻结最终 `patch_id`**。
  3. 按 `runs/<run_id>/` 目录落盘所有阶段工件与事件日志（见 §4）。

---

### 3.3 阶段 2：离线正式评测与实验汇总（`scope = final`）

全部 30 条案例在 **B0（One-shot）、B1（+仓库检索）、B2（+开发期功能测试）、B3（完整闭环）及各消融组** 各自冻结 `patch_id` 后，进入统一正式评测：

1. **一次构建、三类全测（`Harness`）**
   - 对每个冻结的 `patch_id` 在容器内执行一次 `secb patch && secb build`；
   - ① **原 PoC**：`timeout 10 secb repro`；
   - ② **私有 held-out 有效变体**：在同一容器内循环替换 `/testcase/<poc>` 并运行 `repro`（每条跑 3 次，区分 `same_crash / other_crash / oracle_passing / timeout`）；
   - ③ **R0 冒烟 + R1 良性语料差分**：每条良性输入跑 2 次，与阶段 0 录制的 `:gold` 黄金基线做退出码、归一化 stdout/stderr 和产出文件比对。
2. **最终判定与指标计算（`Verification` + `Eval Pipeline`）**
   - 产出 `VerifyReport(scope="final")`；
   - 按 [verify-design.md](verify-design.md#6-指标算法) 汇总实验主表与消融表：
     - **`resolved`**：`apply + build + 原 PoC 阻断`（对齐 SEC-Bench 官方 `strict` 口径）；
     - **`resolved_clean`**（主指标）：`resolved ∧ 全部有效变体阻断 ∧ 无回归`；
     - **`silent_fix_rate`**：原 PoC 被挡但至少一个有效变体仍触发的比例（分母排除 `variant_na`）；
     - **`regression_rate`**：R1 差分不一致且经复核的比例（分母仅计 `regression_evaluable`）；
     - **`build_fail_rate`**、平均 token / 工具调用 / 耗时成本，以及必须附报的透明覆盖率数字（`variant_na`、`regression_evaluable`、`gold_also_crashes`、`other_crash`、`unstable_inputs`）。

---

## 4. 工件目录与数据契约流转

单次运行在 `Artifacts` 模块落盘后的目录结构如下（所有 JSON 统一携带 `schema_version`、`run_id`、`case_id`）：

```text
runs/<run_id>/
├── case.json                 # 公开 CaseInput（脱敏快照引用与基线观测）
├── root_cause-01.json        # 第 1 版根因报告（含 EvidenceRef、repair_targets、preserve）
├── root_cause-02.json        # 若触发 root_cause_conflict 退回补证后的第 2 版
├── root_cause.json           # 最终生效的根因报告（not_reproducible 时不生成）
├── attempt-01/
│   ├── candidate.json        # attempt、base_commit、root_cause_version、patch_id、usage
│   ├── patch.diff            # 候选补丁 unified diff
│   ├── execution.json        # 多阶段 ExecutionRecord 列表（apply/build/repro/functional）
│   └── verify.json           # VerifyReport（scope=development、security_verdict、regression_status、checks）
├── attempt-02/
│   └── ...
├── patch.diff                # 最终冻结候选的补丁
├── verify.json               # 最终冻结候选的开发期验证报告
├── trajectory.jsonl          # 逐步状态迁移、工具耗时与路由事件日志
└── summary.json              # 终态 RunStatus、尝试轮数、Budget 与总 Usage
```

核心契约流转链条（对应 `ai/vulnfixloop/vulnfixloop/contracts.py`）：

```text
CaseInput
  ─(Diagnosis)─► RootCauseReport (vN, EvidenceRef[], repair_targets, preserve)
  ─(Patcher)───► PatchCandidate  (patch_id, root_cause_version, diff)
  ─(Harness)───► ExecutionRecord[] (apply / build / repro / functional / variant)
  ─(Verify)────► VerifyReport    (scope, security_verdict, regression_status, checks[], failure_type)
  ─(Graph)─────► RunStatus + 冻结 patch_id + trajectory.jsonl
```

---

## 5. 关键工程约束与隔离红线

1. **公开/私有物理隔离**：`patch`（gold）、`exit_code`、私有 held-out `oracles/` 与 R1 黄金基线**绝不挂载进在线修复工作区**；`Patcher` 本地校验强制拒绝修改测试文件、构建脚本与评测配置。
2. **执行与裁判解耦**：`Harness` 只产出客观的 `ExecutionRecord`（`stage / status / reason_code / returncode / log_ref`），不越权下业务判定；`Verification` 统一做规则裁判与开发/最终 `scope` 区分。
3. **一次构建、多次复现**：C/C++ 编译是主要耗时瓶颈（单案 5–20 分钟），`repro` 仅需秒级（≤10 秒）；因此 `:gold` 镜像和待测补丁均采用“一次编译、容器内替换 `/testcase` 输入连续跑多条变体与良性语料”的执行策略。
4. **严格止损与诚实记账**：无法复现记 `not_reproducible`、证据缺口记 `needs_evidence`、环境/超时异常记 `inconclusive`、超预算记 `budget_exhausted`，不伪造 `passed`；所有指标均同步披露有效分母与覆盖率。
5. **跨平台 `patch_id` 一致性**：`PatchCandidate.patch_id` 计算前将 `\r\n` 统一规范为 `\n`，确保 Windows 开发端与 WSL2/Linux 容器评测端对同一补丁生成一致的标识哈希。
