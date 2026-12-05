# Oracle & Eval Pipeline 模块规格说明书（`ai/verify/` 与实验统计）

> 定义离线变体生成与配对过滤、R0/R1/R2 回归语料构建、B0–B3 批量评测与指标汇总的工程规格。  
> 状态：当前规格（v1，整合自 [验证层设计](../proposal/verify-design.md) 与 [项目总档案](../proposal/a-dossier.md#7-评测协议)）。  
> 上游见 [Spec 索引](README.md)、[Harness Spec](harness.md) 和 [Verification Spec](verification.md)。

---

## 1. 职责与非职责

### 负责
- **离线素材准备（每案例一次）**：生成候选变体、执行配对过滤产出私有 held-out 有效变体集、构建 R1 良性回归语料并录制 `:gold` 黄金基线。
- **批量实验调度**：统一运行主对照 **B0 / B1 / B2 / B3** 及配对消融实验（关闭按需 subAgent、关闭语义 Reviewer 等），保证同一案例集、同一预算与同一最终判据。
- **指标复算与失败分析**：基于冻结 `patch_id` 的 `scope="final"` 验证结果与 `trajectory.jsonl`，产出主结果表、消融表、成本表与覆盖率分母。

### 不负责
- **不参与在线补丁生成**：私有 `oracles/` 与黄金基线在阶段 1 对 `Diagnosis` 和 `Patcher` 完全不可见。
- **不篡改官方口径**：必须单独保留与 SEC-Bench 官方 `strict` 一致的 `resolved`，不得把回归或变体直接混改官方 `resolved` 的定义。

---

## 2. 离线素材流水线规格（阶段 0）

### 2.0 30 条案例分层抽样策略（已冻结）
- 从 SEC-Bench `eval`（300 条）中先选 50 条候选池，最终冻结 **30 条评测子集**（切分 dev/test）。
- **聚焦 4–6 个代表性项目分层抽样**，兼顾两类主要输入格式：
  - **二进制解析类**：如 `gpac`（MP4）、`libredwg`（DWG）、`libarchive`（tar/zip/rar）、`faad2`（AAC）等；
  - **文本脚本解释器类**：如 `njs`（JS）、`mruby`（Ruby）等。
- 目标是在覆盖多种 CWE 与输入格式的同时，把容器构建排查、结构化变异器与 R1 良性语料适配成本控制在课程周期可交付范围内。

### 2.1 动手前 6 项镜像勘察（阻塞前置）
在编写批量变异脚本前，先抽查 3–5 个 SEC-Bench 镜像核实：
1. `/testcase/` 内原 PoC 确切文件名；
2. `/app/secb_helper.sh` 中 `repro)` 分支与 `$BIN / $INPUT` 变量格式是否统一；
3. 镜像内 `work_dir` 是否已预编译（决定增量构建耗时）；
4. 单镜像体积与拉取耗时（规划磁盘清理与 `docker prune`）；
5. 文本类项目（`njs` / `mruby`）语法预检命令参数；
6. 单次 `secb repro` 实际耗时（确认是否接近 10 秒超时上限）。

### 2.2 三层变体生成器（脚本为主，LLM 兜底）

```text
层 1（脚本，必做）：按文件 magic / 语言分流 → 字段级/语法级结构化变异 + 边界二分搜索
层 2（LLM，兜底）：仅当层 1 有效变体不足 3 条时，输入描述 + sanitizer 栈 + 原 PoC 生成结构性变体
层 3（脚本，必做）：配对重跑 + 四态分类 + 门槛校验 + 溯源落盘
```

- **层 1 结构化变异算子**：
  - **二进制格式**（`gpac` / `libredwg` / `libarchive` / `faad2`）：位翻转（1–8 bit）、关键字节替换（`0x00 / 0xFF / 0x7F / 0x80`）、小块复制/删除（8–256B）、文件头附近 2/4 字节长度与整数边界替换（`0 / 1 / 255 / 256 / 32767 / 65535 / 0x7fffffff / 0xffffffff`）及临界值二分搜索。
  - **文本脚本格式**（`njs` / `mruby`）：先做目标解释器语法校验过滤非法脚本，再替换数字字面量、数组长度、循环上界与字符串长度。
  - **参数型案例**：解析 `repro_cmd` 变更尺寸/模式 argv。
- **候选上限与小批量早停**：单案例候选上限 **30 个**；先按小批量生成与校验，活下来 **3–8 个**有效变体即停；最终有效变体 **< 3 个**则标记 `variant_na = true`。

### 2.3 四态分类与配对过滤（Pair Filter）

对每个候选变体 `v`，在**漏洞镜像**与 **`:gold` 镜像**上各执行 **3 次**（单次 10 秒超时），先将每次运行归为四态之一：
- `same_crash`：出现 sanitizer 报告，且漏洞类型与顶层崩溃帧匹配原 PoC；
- `other_crash`：出现 sanitizer 报告，但属于其他 bug / 不同崩溃位置（**必须排除并单独计数**）；
- `oracle_passing`：退出码正常且无 sanitizer 报告；
- `other_failure`：超时（`124`/`137`）或无 sanitizer 但退出码异常。

**有效变体准入条件（缺一不可）**：
- `triggers_vuln`：漏洞版 3 次中 **≥ 2 次**为 `same_crash`；
- `clean_gold`：`:gold` 版 3 次中 **0 次**出现 sanitizer 报告（既无 `same_crash` 也无 `other_crash`）。
- 若某案例出现大量 `gold_also_crashes`（gold 版仍崩），记录计数并按决策门评估是否剔出主实验且在报告中单列说明。

### 2.4 回归三层设计（P0 必做 R0 + R1）

| 层级 | 内容 | 判定方法与稳定性过滤 |
| --- | --- | --- |
| **R0 构建 + 冒烟（必做）** | 编译通过 + `--help` / 空输入 / 无参数启动 | 不崩溃、无新 sanitizer 报告 |
| **R1 良性语料差分（主力）** | 来源：① 配对过滤中被筛下的语法合法且不崩输入；② 仓库自带 fixture（如 `njs/test/*.js`、`gpac/tests/` 等） | 以 **`:gold` 镜像**输出为黄金参照（非绝对 exit 0），对比退出码、归一化 stdout/stderr（剥离内存地址 `0x...`、路径、时间戳、PID）和产出文件哈希。每输入在 `:gold` 与 Agent 版均**跑 2 次**，两次不一致标 `unstable` 并排除。无可用良性语料则标 `regression_evaluable = false` |
| **R2 项目自带测试（可选）** | `make check` / `rake test` | 仅在 `:gold` 版全绿的案例启用，其余标 `regression_na` |

### 2.5 私有案例扩展元数据（`private/<case_id>/oracles/manifest.json`）

```json
{
  "schema_version": 1,
  "case_id": "case-001",
  "poc_path_in_image": "/testcase/poc.bin",
  "repro_cmd": "MP4Box -d -o /dev/null -f $INPUT",
  "variants": [
    {
      "id": "v001",
      "file": "variants/v001.bin",
      "gen": "byte",
      "triggers_vuln": true,
      "vuln_same_crash_hits": 3,
      "vuln_runs": 3,
      "clean_gold": true,
      "valid": true
    }
  ],
  "variant_na": false,
  "other_crash_count": 1,
  "gold_also_crashes_count": 0,
  "benign": ["benign/b001.bin", "benign/b002.bin"],
  "unstable_inputs_count": 0,
  "regression_evaluable": true
}
```

---

## 3. 实验矩阵与基线配置

### 3.1 主对照（B0–B3，共享同一 30 条测试集与最终判据）

| 组别 | 启用组件 | 研究目的 |
| --- | --- | --- |
| **B0 One-shot** | 仅漏洞描述 + 局部代码 → 直接生成 diff，不跑验证 | 衡量基础模型零闭环下界 |
| **B1 LLM + Context** | B0 + 只读仓库检索（`Diagnosis` 基础定位），不跑验证 | 衡量上下文检索与根因分析增量 |
| **B2 LLM + Dev Tests** | B1 + 开发期构建与功能/冒烟测试，不跑 PoC 反思环 | 衡量普通测试反馈增量 |
| **B3 Full VulnFixLoop** | 完整 `Diagnosis(含按需 subAgent) + Patcher + Verification(含 Reviewer) + REFLECT` 闭环 | 验证完整系统的收益与成本 |

### 3.2 配对消融实验（从 B3 单因素关闭）
- **B3 - subAgent**：关闭 `Diagnosis` 的按需只读 subAgent，仅由负责人单会话分析；
- **B3 - Reviewer**：关闭 `Verification` 的语义 Reviewer（`enable_reviewer=False`），仅保留规则裁判；
- （可选）**脚本变体 vs LLM 变体**：对比层 1 结构化二分变异与纯 LLM 变异的产量和成本。

每组配对记录案例级变化矩阵：**改善 / 持平 / 退化**。

---

## 4. 指标公式与必须附报的透明覆盖率

### 4.1 单案例布尔定义（来自 `VerifyReport(scope="final")`）

```text
poc_block(c)     = 原 PoC 阶段 status=="ok"（exit_code==0 且无 sanitizer，对齐官方 strict）
variant_block(c) = 全部 valid held-out 变体均无 sanitizer（仅 variant_na == false 时有定义）
silent_fix(c)    = poc_block(c) ∧ ∃v ∈ valid_variants: v 仍触发 same_crash
regression(c)    = R1 良性语料差分不一致且经确认（仅 regression_evaluable == true 时有定义）
```

### 4.2 聚合指标表

| 指标 | 公式（分子 / 分母） | 说明 |
| --- | --- | --- |
| `resolved` | `count(poc_block)` / `N_total` | 与 SEC-Bench 官方 `strict` 口径对齐 |
| `resolved_clean`（主指标） | `count(poc_block ∧ variant_block ∧ ¬regression)` / `N_total` | 综合安全干净度与无回归主指标（分母为全集，缺项单独说明） |
| `poc_block_rate` | `count(poc_block)` / `N_total` | 原 PoC 阻断率 |
| `variant_block_rate` | `count(variant_block)` / `count(¬variant_na)` | 分母排除 `variant_na` |
| `silent_fix_rate` | `count(silent_fix)` / `count(¬variant_na)` | 表面修复比例 |
| `regression_rate` | `count(regression)` / `count(regression_evaluable)` | 单列报告，不混入 `resolved` |
| `build_fail_rate` | `count(apply_failed ∨ build_failed)` / `N_total` | 区分编译失败与逻辑修错 |
| `cost` | 均值/中位数 `tool_calls`、`tokens`、`duration_ms`、美元成本 | 从 `summary.json` / `trajectory.jsonl` 复算 |

**必须同步附报的 4 个透明数字**：`variant_na` 比例、`regression_evaluable` 比例、`gold_also_crashes` 计数、`other_crash` 与 `unstable_inputs` 计数。另对 20% 的 `resolved` 案例做双人独立人工审计（报告 Cohen's kappa）以交叉验证语义正确性。

---

## 5. 阶段决策门与验收标准

### 5.1 扩展前 4 道决策门（先试 3 条再扩 30 条）

| 门 | 时机 | 达标判据 | 未达标处置 |
| --- | --- | --- | --- |
| **V1** | 3 条试产 | 有效变体中位数 ≥ 3 | 切换变异来源（字节→语法→LLM 兜底）或换案例 |
| **V2** | 扩至 30 条 | `variant_na` 比例 ≤ 50% | 收窄 CWE/项目范围至可稳定变异类型 |
| **V3** | 配对过滤完成 | `gold_also_crashes` ≤ 20% | 重新分层选例并单独记录异常案例 |
| **V4** | 回归语料就绪 | `regression_evaluable` ≥ 50% | 聚焦 R0 + R1，放弃 R2 |

### 5.2 验收清单
- [ ] 完成 6 项镜像勘察并记录到实验日志。
- [ ] 3 条试产通过 V1，产出可复现的 `manifest.json`、valid 变体与 R1 良性语料基线。
- [ ] 指标汇总脚本可纯离线从 `runs/<run_id>/` 与 `final/verify.json` 一键复算全部主表与消融表，报告中每个数字可回溯到具体 `run_id`。
