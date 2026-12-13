# Patcher 模块规格说明书（`patching.py`）

> 定义独立会话补丁生成、上下文组装、本地安全与可应用性校验以及确定性 `patch_id` 产出的工程规格。  
> 状态：当前规格（v1，对齐 `ai/vulnfixloop/vulnfixloop/contracts.py`）。  
> 上游见 [Spec 索引](README.md)、[模块详细设计](../proposal/module-design.md#42-patcher-内部) 和 [SEC-Bench Walkthrough](../secbench-walkthrough.md)。

---

## 1. 职责与非职责

### 负责
- 在**独立模型会话**中读取当前版本的 `RootCauseReport`、目标源码片段和前序已证实的开发期反馈，生成最小、语义正确的 `unified diff`。
- 对生成的候选 diff 做本地预检（diff 格式、路径安全边界、保护目录拦截、`git apply --check`），在进入昂贵的 Docker 编译前挡掉低级错误。
- 生成规范化的 `PatchCandidate`（带跨平台一致的 `patch_id`、绑定的 `root_cause_version` 及消耗 `Usage`）。

### 不负责
- **不做仓库级全局漏洞探索或重做根因分析**：如发现根因与代码事实冲突，不私自大改无关文件，而是由 `Verification` 与 `Orchestrator` 退回 `Diagnosis`。
- **不直接调用 Docker 编译或跑 PoC**：补丁提交后由 `Harness` 与 `Verification` 独立执行与裁判。
- **不修改原始仓库快照**：本地 `git apply --check` 必须在只读检查或临时副本上进行，不污染 `snapshot_ref`。

---

## 2. 对外接口与数据契约

### 2.1 入口函数

```python
def propose_patch(
    case: CaseInput,
    root_cause: RootCauseReport,
    feedback: tuple[VerifyReport, ...],
    budget: Budget,
) -> PatchCandidate
```

### 2.2 输出 `PatchCandidate` 约束

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| `case_id` / `base_commit` | `str` | 必须等于 `case.case_id` / `case.base_commit` |
| `root_cause_version` | `int` | 必须等于 `root_cause.version` |
| `diff` | `str` | 非空、标准 `git diff` unified diff 格式、UTF-8 且 LF 换行、保留必要尾部上下文空行（防止 `.strip()` 破坏 `git apply`，参见 `repos/agenticrepair/ARTIFACTS.md` 截断教训） |
| `patch_id`（只读属性） | `str` | `sha256(f"{case_id}\0{base_commit}\0{diff.replace('\r\n', '\n')}")` |
| `usage` | `Usage` | 如实记录本候选生成过程中的工具调用次数、token 消耗与墙钟毫秒 |

---

## 3. 内部组件与处理流程

### 3.1 上下文组装器（Context Assembler）

每次调用 `propose_patch` 必须初始化**全新、无前序聊天历史的独立会话**，仅组装以下 4 块受控输入：
1. **根因契约摘要**：`root_cause.claim`、`root_cause.repair_targets`、`root_cause.preserve`、`root_cause.evidence_refs`。
2. **目标源码窗口**：根据 `repair_targets` 调用只读 `read_file` 加载目标函数及上下各约 30–50 行上下文（单文件上限 200 行，必要时允许模型再做有限次只读补读，消耗计入 `budget`）。
3. **已证实修复要求（Accumulated Repair Requirements）**：从 `feedback: tuple[VerifyReport, ...]` 中按 `check_id` 聚合历史失败记录（包含每次失败的 `stage / check_id / detail`），明确要求新候选**同时满足所有历史已证实要求**，避免“修 B 破 A”。
4. **硬性编辑规则（System Prompt）**：
   - 遵循最小 diff 原则；
   - 严禁修改测试文件、构建配置、评测脚本；
   - 严禁引入新第三方依赖；
   - 严禁针对某个具体 PoC 输入字面值做硬编码特判（防 silent-fix）。

### 3.2 编辑输出与 Diff 规范化（已冻结方案）

Patcher 统一采用**结构化 `search/replace` 编辑块（`[{file, old_block, new_block}]`）→ 程序生成 `unified diff`**，禁止让模型直接手写行号和 `@@ -a,b +c,d @@` hunk 头：
1. 校验每个编辑块的 `file` 位于允许修改路径且 `old_block` 在目标文件中**唯一匹配**；
2. 内存应用替换后，由确定性程序用 `difflib.unified_diff` 生成标准 diff；
3. 规范化行尾为 `\n`，**禁止调用 `.strip()` 裁掉尾部上下文空格行**（仅允许确保文件末尾有单个换行）。

### 3.3 本地候选预检工具（`check_patch`）

返回 `PatchCandidate` 前，必须通过 4 道确定性检查：

| 检查项 | 校验逻辑 | 失败处理 |
| --- | --- | --- |
| **非空与格式校验** | diff 非空且包含合法 `--- a/...` / `+++ b/...` 与 `@@` hunk | 触发 Patcher 内局部自修重试 |
| **路径安全校验** | 拒绝绝对路径、`..` 路径穿越、空路径 | 拒绝并触发自修 |
| **保护文件拦截** | 拒绝修改 `tests/`、`test/`、`oracles/`、`meta.json`、`Dockerfile`、`secb_helper.sh`、`Makefile`/`CMakeLists.txt`（除非根因明确涉及构建宏且显式放行） | 拒绝并提示模型只改源码 |
| **可应用性校验** | 在 `snapshot_ref` 上运行 `git apply --check -`（不改写工作区，默认超时 `120s`，模型可通过 `check_timeout` / `timeout` 调节） | 失败则把 `git apply` 错误回传模型做局部自修 |

- **本地自修次数**：单次 `propose_patch` 内默认最多允许 **10 次**格式/应用自修重试（每次计入 `Usage`）；仍失败时保留最后一次合法 diff 或抛出/返回可追踪失败原因给编排器。

### 3.4 模型配置与调试追踪接口

- 复用公共 `vulnfixloop/llm.py`（OpenAI 兼容 HTTP 客户端），通过本地 `.env` 或环境变量配置 `VULNFIXLOOP_API_BASE`、`VULNFIXLOOP_API_KEY`、`VULNFIXLOOP_MODEL`（密钥文件已被 `.gitignore` 忽略）。
- 单次模型调用设置硬超时（如 60 秒）与温度固定（如 `temperature=0.0` 或可配置，便于 B0–B3 复现）。启用 Langfuse 时，默认仅记录模型、耗时、已报告的 token 用量、消息数量和响应长度；设置 `VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT=true` 时同步上报完整消息、回复正文与工具输入输出。

---

## 4. 异常与边界约定

| 边界情况 | 预期行为 |
| --- | --- |
| `root_cause.status != "ready"` | 直接抛出 `ValueError`（编排器不应在 `needs_evidence` 时调用 Patcher） |
| 目标文件不存在或 `old_block` 多处/零匹配 | 将精确错因返回模型重试一次，提醒补充上下文行 |
| 生成 diff 与历史轮次某个候选 `patch_id` 完全相同 | 本地检测到重复候选，提示模型换修复策略（避免白费一次 10 分钟 Docker 编译） |
| 模型 API 超时或网络错误 | 包装为可识别异常供编排器记录 `infra_error` / 重试，不伪造空补丁 |

---

## 5. 验收标准与测试清单

- [ ] **真仓库 `git apply --check` 通过**：在至少 1 个本地多文件 Git 仓库上，根据真实 `RootCauseReport` 产出的 `PatchCandidate.diff` 可干净通过 `git apply --check`。
- [ ] **路径保护拦截测试**：构造试图修改 `tests/test_a.py`、`../outside.c`、`secb_helper.sh` 的补丁，全部被 `check_patch` 拦截。
- [ ] **去重与跨平台哈希**：验证 `\r\n` 与 `\n` diff 产出相同 `patch_id`；验证尾部带空上下文行的 diff 不被截断破坏。
- [ ] **修复要求累积**：传入包含 `check_id="default-theme"` 失败的 `feedback`，确认组装的 prompt 显式携带该失败约束且新候选 `patch_id` 发生变化。
- [ ] **会话隔离验证**：连续两轮调用 `propose_patch`，确认第二轮会话消息列表仅包含当前 `root_cause`、源码片段和结构化 `feedback`，不残留上一轮思考过程。
