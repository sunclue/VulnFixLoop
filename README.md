# VulnFixLoop

VulnFixLoop 是面向 SEC-Bench `patch` 任务的仓库级漏洞修复 Agent。LangGraph 根据验证结果决定是重写补丁、重新分析根因，还是结束本次运行。系统保留每轮证据和候选补丁，供独立评测流水线复查。

## 系统架构

[运行入口](vulnfixloop/__main__.py) 将各模块注入同一张 [LangGraph 状态图](vulnfixloop/graph.py)。`run_demo()` 使用模拟案例和预设执行结果，`run_case()` 按实验配置装配模型客户端、Docker 执行环境和验证模块。下图展示完整 B3 配置的主要路径。

```mermaid
flowchart TD
    Public["公开案例与只读源码快照"] --> Prepare
    subgraph Online["在线修复 · development"]
        Prepare["prepare · 加载案例"] --> Diagnose["diagnose · 分析根因"]
        Diagnose -->|已配置公开回归规则| Plan["plan_regression · 规划基础回归"]
        Plan --> Patch["patch · 生成候选补丁"]
        Diagnose -->|未配置规则| Patch
        Patch -->|已启用规划| Extend["extend_regression · 按实际 diff 增补"]
        Extend --> Verify["verify · 执行与裁判"]
        Patch -->|未启用规划| Verify
        Verify -->|候选失败，复用根因| Patch
        Verify -->|根因冲突，重新取证| Diagnose
        Verify -->|通过、证据不足、环境异常或预算耗尽| Finish["finish · 确定终态并选择候选"]
        Prepare -->|基线未复现| Finish
        Diagnose -->|证据不足或预算耗尽| Finish
        Patch -->|生成失败| Finish
        Plan -->|预算耗尽| Finish
        Extend -->|预算耗尽| Finish
    end
    Finish --> Archive["归档运行记录与选中的补丁"]
    Archive -->|冻结的候选| Final["独立最终评测 · final"]
    Private["私有保留测试与良性行为基线"] --> Final
    Final --> Report["离线复算指标与消融对比"]
```

### 节点如何协作

各模块通过 [不可变数据契约](vulnfixloop/contracts.py) 交接。编排器在 `RunState` 中保存根因版本、候选历史和预算消耗，并校验案例、基线、根因版本和补丁标识是否匹配。

| 节点 | 职责 | 主要输出 |
| --- | --- | --- |
| `prepare` | 加载公开视图，检查已记录的基线复现状态。真实案例的 G0 准入检查由评测流水线单独执行 | `CaseInput` |
| `diagnose` | 只读检索源码，按需委派代码结构、规格与测试两个子 Agent 补证。交接前检查根因陈述、证据、修改目标和须保留的行为 | 带版本的 `RootCauseReport` |
| `plan_regression`（可选） | 每个就绪的根因版本先规划一次。将 `preserve` 和关联公开行为列为必测项，复用已有测试，按公开规格生成正常功能用例 | `RegressionPlanReport`、`RegressionTestSuite` |
| `patch` | 每轮开启独立会话，结合根因报告、源码片段和开发反馈生成编辑块。本地代码转换为 diff，检查受保护路径、可应用性和重复候选 | `PatchCandidate` |
| `extend_regression`（可选） | 每轮核对实际 diff，追加受影响行为的测试，跨候选和根因版本保留已准入的断言 | 绑定 `patch_id` 的增量规划与套件 |
| `verify` | Docker Harness 记录补丁应用、构建、原 PoC 和已配置的功能检查结果。规则裁判分别判定安全与回归状态，可选语义 Reviewer 审查补丁是否符合根因和行为约束 | `ExecutionRecord[]`、`VerifyReport` |
| `finish` | 确定运行终态，排除应用或构建失败的候选，优先选择验证通过的补丁。验证表现相同时优先选择改动行数较少的候选 | `RunStatus`、可为空的 `frozen_patch_id` |

### 验证失败后如何重试

`verify_candidate()` 将失败原因写入 `VerifyReport.failure_type`。`after_verify()` 检查剩余预算，决定下一步，并将这次路由决策记录为 `stage.reflect`。默认路径有五个节点，启用回归规划后有七个节点。

- **重写补丁**（`candidate_failed`）会保留根因版本。典型情况包括编译失败、功能回归，或当前根因版本下首次仍在原目标复现。模拟场景 `regression` 的两轮补丁都使用根因 v1。
- **重新诊断**（`root_cause_conflict`）会带着冲突证据、历史根因假设以及历史失败补丁 diff 和验证摘要进入新版根因分析，在已有证据上增量排错并生成新版根因报告。模拟场景 `root-conflict` 的第二轮补丁使用根因 v2。

### 开发期与最终评测

诊断和补丁生成只接收公开案例、源码和开发期反馈。参考补丁、私有保留测试和 R1 良性行为基线留在私有视图。在线图结束后，`save_run()` 将根因版本、各轮补丁与验证记录写入 `runs/<run_id>/`。`summary.json` 记录终态和选中轮次，`trajectory.jsonl` 记录状态迁移。

**完整闭环只有在补丁应用、编译、原 PoC、至少一项 R0 功能检查及全部已配置检查通过，且无阻断性审查意见时，才会返回 `passed`。** 原 PoC 已阻断但缺少 R0 证据时，运行以 `inconclusive` 结束，仍可保留候选供复查。单独冻结补丁不代表验证通过。B0、B1 跳过开发期执行验证，B2 过滤原 PoC 反馈，这些简化配置保留各自的结束条件。

[评测流水线](vulnfixloop/pipeline_cli.py) 的 `eval-final` 单独评测冻结补丁，将结果写入 `final/verify.json`。私有测试结果不回流到在线图。`report` 从本地工件复算指标，主指标 `resolved_clean` 要求原 PoC 已阻断、有效保留变体全部阻断，且回归检查明确判定无回归。

## 开始运行

在仓库根目录创建虚拟环境。以下离线流程已在 Linux 和 Python 3.12 上验证。真实案例使用 WSL2 或 Linux、Docker 和模型 API，先完成案例准入与 R0 配置。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
VULNFIXLOOP_LANGFUSE_ENABLED=false .venv/bin/python -m vulnfixloop --scenario root-conflict
VULNFIXLOOP_LANGFUSE_ENABLED=false .venv/bin/python -m unittest discover -s tests -v
```

Windows PowerShell 下可以运行模拟场景和离线测试。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# 模拟联调模式
.\.venv\Scripts\python.exe -m vulnfixloop --scenario root-conflict
# 运行全量单元测试与端到端集成测试
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Linux 或 macOS 上使用 `.venv/bin/python`。默认场景 `success`。输出位于 `runs/<run_id>/`，可以用 `--output` 指定目录。每次运行保留根因版本、每轮候选、多阶段执行记录、验证结论、预算消耗和事件轨迹。

### 配置在线 R0 功能检查

真实案例先准备公开和私有视图，移除公开源码快照中的 `.git`，确认 `verify_public_view_isolation(public_dir)` 返回 `[]`。再单独执行 G0 准入，确认空补丁复现、参考补丁阻断。原始 PoC 的判据是 SEC-Bench 元数据的 `exit_code`：修复后应回到该退出码且不再出现 sanitizer 报告。多数实例该值为 0，jq（5）和 yara（1）的 PoC 本身不是合法输入，修复后仍以正常错误退出。`run_case()` 读取已记录的基线状态，不会自动运行 G0。具体顺序见 [案例准入说明](AGENTS.md#4-wsl2--docker-运行与实测命令)。

默认 `run_case()` 支持同时采用以下两种功能检查。每轮候选只构建一次，原 PoC、冒烟命令和公开功能输入共用该轮的容器。

- **公开功能输入**放在 `data/public/<case_id>/r0/`，每个文件是一条已审核、正常运行应返回 0 的公开样例。入口按文件名排序并分配 `r0-001` 等编号。目录只允许普通文件，不放说明文件、子目录、符号链接或私有素材。
- **公开测试命令**通过可重复的 `--dev-smoke-cmd 'ID=命令'` 指定。命令在容器的项目工作目录内执行。示例中的 `./app --help` 需要换成目标项目支持的命令。命令按参数解析，复合 shell 语法不会自动展开。

```bash
.venv/bin/python -m vulnfixloop --mode live \
  --case-dir data/public/case-001 --private-dir data/private/case-001 \
  --dev-smoke-cmd 'help=./app --help' --output runs
```

自行注入 Harness 时，由调用方设置 `dev_smoke_commands` 和 `dev_functional_inputs`。静态 R0 检查进程状态和运行异常。精确比较输出可以使用自带断言的公开测试命令或下节的声明式功能测试。

查看 `trajectory.jsonl` 中 `stage` 为 `verify` 的事件，其 `coverage` 字段按阶段区分 `pass`、`fail`、`skipped` 和 `inconclusive`。`not_configured` 表示未配置，`short_circuit` 表示上游阶段提前结束。`summary.json` 的 `verification.stages` 汇总各轮检查数和耗时，`verification.reviewer_usage` 已计入总 `usage`，无需再次相加。

### 启用回归测试 Agent

在 `data/public/<case_id>/regression.json` 放入经审核的公开规则，`run_case()` 会在同时开启开发期功能测试和原 PoC 验证的 live 配置中自动启用规划。文件缺省时沿用静态 R0。静态检查始终执行，规则引用同一 `check_id` 时只跑一次。mock 和简化配置沿用原流程。

下面用主题程序示例说明三类证据。请把案例、基线、公开出处、路径和命令换成项目实际值。`paths` 为空的规则始终生效，其他规则由根因目标、补丁涉及的路径、匹配的保留行为或规划选择激活。

```json
{
  "case_id": "case-theme",
  "base_commit": "abc",
  "rules": [
    {
      "id": "help", "behavior": "帮助页可正常显示", "paths": [],
      "source": "existing", "ref": "tests/help", "check_id": "smoke-help"
    },
    {
      "id": "light", "behavior": "浅色主题忽略首尾空格", "paths": ["theme.py"],
      "source": "spec", "ref": "docs/theme.md#light", "adapter": "theme",
      "input": "light", "allow_padding": true, "stdout": "light\n"
    },
    {
      "id": "dark", "behavior": "深色主题输出保持稳定", "paths": ["ui.py"],
      "source": "baseline", "ref": "tests/public-observations#dark", "adapter": "theme",
      "input": "dark", "observations": ["dark\n", "dark\n"]
    }
  ]
}
```

```bash
.venv/bin/python -m vulnfixloop --mode live \
  --case-dir data/public/case-theme --private-dir data/private/case-theme \
  --dev-smoke-cmd 'help=./theme --help' --regression-adapter 'theme=./theme' \
  --output runs
```

- **输入与预期**由案例维护者审核。`existing` 引用已登记测试，`spec` 逐字比较标准输出，包含末尾换行。`baseline` 需要事先为同一正常输入记录至少两次完全一致的公开输出。规划器不会采集候选输出作为预期。
- **执行权限**由调用方配置。可重复使用 `--regression-adapter 'ID=程序 固定参数'`，或向 Harness 传入 `regression_adapters`。程序应将追加的一个位置参数当作普通文本。模型只能选择规则和输入，不能填写命令、文件路径或预期值。仅 `allow_padding` 为真的规格允许在输入两端合计增加至多八个空格。
- **必测覆盖**按 `RootCauseReport.preserve` 与公开 `behavior` 的文本精确匹配。诊断阶段可引用公开描述。无法对应的保留项、缺失的适配器和不稳定基线会留下缺口。基础阶段最多两次模型请求，增量阶段最多一次。只有缺证且没有其他返工原因时，结果为 `inconclusive`。已确认的功能失败会反馈给 Patcher。
- **复查运行**可先看 `summary.json` 中的 `regression.frozen_suite_id` 和 `frozen_root_cause_version`，再查 `attempt-XX/regression.json` 中的需求覆盖率、按 ID 计算的执行覆盖率与通过率。`regression/plan-XX.json` 和 `suite-XX.json` 按规划版本配对，`suite.json` 保存最新套件。只有在当前套件下验证过的候选参与冻结。规划 `usage` 已计入总消耗。

完整规则见 [回归模块规格](docs/specs/regression.md)。可用 `.venv/bin/python -m unittest discover -s tests -p test_regression.py -v` 离线验证规划与裁判路径。

### 模拟场景

| 场景 | 预期行为 |
| --- | --- |
| `success` | 一轮候选后结束（`blocked` + `pass`） |
| `regression` | 功能检查失败，回到补丁生成并复用根因版本 |
| `repro-retry` | 原 PoC 首次仍崩在原目标内，先回补丁生成；次轮通过 |
| `root-conflict` | 复现/根因冲突，回到根因分析并用新版工件重写补丁 |
| `infra-error` | 环境异常，以 `inconclusive` 收尾 |
| `missing-evidence` | 缺少有效证据，以 `needs_evidence` 收尾 |
| `not-reproducible` | 基线未复现，直接以 `not_reproducible` 收尾 |
| `regression --max-loops 1` | 以 `budget_exhausted` 收尾（兼容 `--max-attempts 1`） |

## 环境配置与 Langfuse 调试

复制 [.env.example](.env.example) 为 `.env` 并填写本地配置（`.env` 已被 Git 忽略）：

- **模型 API**：统一使用 OpenAI 兼容协议（`VULNFIXLOOP_API_BASE`、`VULNFIXLOOP_API_KEY`、`VULNFIXLOOP_MODEL`），由 [llm.py](vulnfixloop/llm.py) 读取并自动返回标准 `Usage`。
- **预算与工具超时**：案例级预算只限制修复循环次数（`--max-loops`，兼容 `--max-attempts`，默认 `30`），不限制工具调用次数与总执行时长。运行时间可能较长的本地工具（`list_files`、`search_code`、`read_file`、`check_patch`）均支持 `timeout` 参数，默认 `120s`，模型可按需调节。
- **Langfuse 调试追踪（可选）**。使用 Python 3.11+ 安装 `pip install -r requirements-dev.txt`，在 `.env` 中填写 `LANGFUSE_PUBLIC_KEY`、`LANGFUSE_SECRET_KEY` 和项目对应的 `LANGFUSE_BASE_URL`。也支持旧配置 `LANGFUSE_HOST`。SDK 5.3.0 支持 Langfuse Cloud 和自托管 Langfuse 4.59.0+。
- 运行 `python -m vulnfixloop --scenario root-conflict` 后，在 Langfuse 的 Traces 中查找 `vulnfixloop-run`，用 `run_id` 关联本地工件。每次运行记录一条 trace，包含编排阶段、子 Agent、工具和模型调用的耗时与结果摘要，并记录模型实际返回的 token 用量。默认仅上报标识、计数、状态和模型参数等结构化字段；设置 `VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT=true` 可同时上报模型提示词、回复正文以及工具输入输出。
- 缺少密钥或可选依赖时自动降级。可设置 `VULNFIXLOOP_LANGFUSE_ENABLED=false` 关闭远端追踪。`runs/<run_id>/trajectory.jsonl` 始终是离线评测的数据源。
- **本地 Trace 持久化与离线回放（不依赖云端留存期）**：每次运行（`mock` 与 `live`）都会自动在 `runs/<run_id>/trace.json` 落盘与 Langfuse 兼容的完整嵌套调用树（开启 `VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT=true` 时同步保留提示词、模型输出和工具 IO）。使用 [trace_export.py](vulnfixloop/trace_export.py) 可将本地 `trace.json` 或线上 Langfuse 记录渲染为单文件零外链的离线交互式 HTML 回放页：

```bash
# 从本地 trace.json 生成离线 HTML 回放页（默认输出 <run-dir>/trace-viewer.html）
.venv/bin/python -m vulnfixloop.trace_export render-html \
  --trace-json runs/<run_id>/trace.json

# 将历史 Langfuse Cloud 记录分页导出为脱敏 trace.json 并生成离线 HTML 回放页
.venv/bin/python -m vulnfixloop.trace_export export-langfuse \
  --run-dir runs/<run_id>
```

## 模块结构与认领

| 模块 | 文件 | 规格文档 | 接入方式 |
| --- | --- | --- | --- |
| 公共契约 | [contracts.py](vulnfixloop/contracts.py) | [docs/specs/README.md](docs/specs/README.md) | 全模块共享的不可变数据类（`CaseInput`、`RootCauseReport`、`PatchCandidate`、`ExecutionRecord`、`VerifyReport`、`Budget`/`Usage`） |
| 共享基建 | [tools.py](vulnfixloop/tools.py)、[llm.py](vulnfixloop/llm.py)、[observability.py](vulnfixloop/observability.py)、[trace_export.py](vulnfixloop/trace_export.py) | [docs/specs/patching.md](docs/specs/patching.md) | 本地仓库只读工具与 `check_patch`、OpenAI 兼容客户端、可选 Langfuse 与本地 Trace 持久化及离线 HTML 回放 |
| Harness（甲） | [harness.py](vulnfixloop/harness.py) | [docs/specs/harness.md](docs/specs/harness.md) | 提供案例公开视图和多阶段客观执行记录（`apply / build / repro / functional / variant`） |
| Diagnosis（乙） | [diagnosis.py](vulnfixloop/diagnosis.py) | [docs/specs/diagnosis.md](docs/specs/diagnosis.md) | 定位、根因分析、函数式按需只读 subAgent，返回带 `EvidenceRef` 与版本的根因报告 |
| Regression Test Agent | [regression.py](vulnfixloop/regression.py)、[regression_tools.py](vulnfixloop/regression_tools.py) | [docs/specs/regression.md](docs/specs/regression.md) | 公开规则准入、基础与增量规划、跨轮套件复用 |
| Patcher & Orchestrator（丙） | [patching.py](vulnfixloop/patching.py)、[graph.py](vulnfixloop/graph.py)、[artifacts.py](vulnfixloop/artifacts.py) | [docs/specs/patching.md](docs/specs/patching.md) · [docs/specs/orchestrator.md](docs/specs/orchestrator.md) | 结构化编辑块生成 diff、预算扣减、规则分流路由与工件归档 |
| Verification（丁） | [verification.py](vulnfixloop/verification.py) | [docs/specs/verification.md](docs/specs/verification.md) | 独立规则裁判、`repro` 失败分流与可选语义 Reviewer |
| Oracle & Eval（丁） | [oracle.py](vulnfixloop/oracle.py)、[eval_pipeline.py](vulnfixloop/eval_pipeline.py)、[pipeline_cli.py](vulnfixloop/pipeline_cli.py) | [docs/specs/oracle-eval.md](docs/specs/oracle-eval.md) | 案例准入、私有评测基线、冻结补丁评测、B0–B3 与消融指标复算 |

完整 SEC-Bench 结构与端到端模块走查见 [docs/secbench-walkthrough.md](docs/secbench-walkthrough.md)，小组多实例对照实验与评测手册见 [EXPERIMENT.md](EXPERIMENT.md)。编排入口 `build_graph()` 接收各模块函数，联调时可逐个替换。协作开发时请遵循 [AGENTS.md](AGENTS.md) 中的验收与文档同步要求。
