# AGENTS.md

面向在 **WSL2 / Linux + Docker** 环境下协作开发与实测 `vulnfixloop` 代码仓库的 AI Agent 说明。动手修改或运行实测前请先读完本文件。

---

## 1. 仓库定位

**VulnFixLoop**：基于 SEC-Bench（`patch` 档）的验证驱动仓库级漏洞修复 Agent。

- **核心链路**默认走 `prepare → diagnose → patch → verify → finish`。完整 live 闭环有公开 `regression.json` 时，在 `diagnose` 后插入 `plan_regression`，在 `patch` 后插入 `extend_regression`。`after_verify()` 记录 `stage.reflect` 并决定重写补丁、重新诊断或结束。`finish` 选择并冻结候选，入口调用 `save_run()` 归档。
- **独立评测**由 `pipeline_cli.py` 串联案例准入、私有评测准备、冻结补丁验证和报告生成。`oracle.py` 管理评测基线，`eval_pipeline.py` 提供配置与指标复算。
- **详细规格**：改动任何模块前，先读 `docs/specs/` 下对应模块的 Spec 与 `docs/secbench-walkthrough.md`。

---

## 2. 目录结构

```text
vulnfixloop/
├── AGENTS.md                 # 本文件
├── README.md                 # 运行说明与模块索引
├── EXPERIMENT.md             # 4 人小组 SEC-Bench 三组对照实验与评测手册
├── .env.example              # OpenAI 兼容 API 与 Langfuse 配置模板（复制到 .env 使用）
├── requirements.txt          # 核心依赖（langgraph 等）
├── requirements-dev.txt      # 可选调试依赖（langfuse）
├── docs/
│   ├── secbench-walkthrough.md
│   └── specs/                # 各模块工程规格（README / harness / orchestrator / diagnosis / regression / patching / verification / oracle-eval）
├── fixtures/
│   └── config-theme.json     # 模拟联调场景
├── vulnfixloop/
│   ├── contracts.py          # 全局不可变公共契约（SCHEMA_VERSION = 1）
│   ├── tools.py              # 4 个共享仓库工具 + 结构化编辑转 diff + check_patch
│   ├── llm.py                # 统一 OpenAI 兼容 HTTP 客户端（自动上报 Usage 与 Langfuse）
│   ├── observability.py      # 零依赖 .env 加载 + LangfuseTracer / LocalTraceTracer / TeeTracer（缺省降级 NoopTracer）
│   ├── trace_export.py       # Langfuse v2 分页导出（脱敏）与零依赖离线 HTML Trace 回放器
│   ├── harness.py            # MockHarness + 双视图隔离 prepare_case_views + SecBenchDockerHarness
│   ├── diagnosis.py          # mock analyze() + LLMDiagnosis（只读探索 + 函数式受限 subAgent + 四项交接门检）
│   ├── regression.py         # 公开功能回归 Agent，按根因版本规划、按候选增补
│   ├── regression_tools.py   # 公开声明式规则准入、正常输入约束与断言来源检查
│   ├── patching.py           # mock propose_patch() + LLMPatcher（独立会话 + need_files + 本地预检/去重/自修）
│   ├── verification.py       # 规则裁判 + repro 规则分流 + 可选 SemanticReviewer
│   ├── graph.py              # LangGraph 状态机 + Budget/Usage 扣减 + select_final_candidate
│   ├── artifacts.py          # 原子落盘 runs/<run_id>/（summary / trajectory / trace / root_cause / attempt-XX）
│   ├── oracle.py             # 离线变体变异、四态配对过滤、R0/R1 差分、manifest 与 V1–V4 决策门
│   ├── eval_pipeline.py      # B0–B3 / 消融预设 PROFILES 与纯离线指标复算
│   ├── pipeline_cli.py       # g0 / prepare-oracles / eval-final / report
│   └── __main__.py           # CLI 入口（--mode mock|live，run_demo / run_case）
├── tests/                    # 离线单测与集成测试，使用本地 Git 仓库及模拟 Docker 和模型响应
├── data/                     # 本地案例数据（public/ 与 private/，运行时生成，Git 忽略）
└── runs/                     # 单次运行产物与容器日志（运行时生成，Git 忽略）
```

---

## 3. 架构红线与契约不变量（严禁破坏）

1. **公开/私有物理隔离（最高优先级）**
   - `data/private/<case_id>/` 中的 `gold.diff`、`meta.json`、`oracles/`、`exit_code` **严禁暴露**给 `Diagnosis`、回归测试 Agent、`Patcher` 或在线工作区。
   - 导出给 Agent 的只读源码快照 `data/public/<case_id>/repo/` **必须删除 `.git/`**（防止通过 `git log` 泄漏后续修复提交）；准备完公开目录后必须用 `verify_public_view_isolation(public_dir)` 核验返回 `[]`。
   - `Patcher` 禁止修改测试目录、构建脚本与评测配置（由 `tools.is_protected_path` 强制拦截）。
2. **执行与裁判严格解耦**
   - `harness.py` 只采集客观执行事实（`ExecutionRecord`：`stage / status / reason_code / returncode / duration_ms / log_ref`），不下业务结论。
   - `verification.py` 统一产出三值 `security_verdict`（`repro | blocked | inconclusive`）、独立 `regression_status`（`pass | fail | inconclusive`）与 `failure_type` 路由信号。
3. **开发期 vs 最终评测双 `scope` 边界**
   - `scope="development"`（在线修复循环）：只允许跑 `apply + build + 原 PoC + R0 冒烟/公开测试`（+ 可选 `SemanticReviewer`）。
   - 完整闭环要求所有阶段通过且至少有一项 R0 功能检查。原 PoC 已阻断但缺少功能证据且无其他返工原因时，以 `inconclusive` 收尾。`frozen_patch_id` 只标识选中的候选。
   - 启用 [回归规划](docs/specs/regression.md) 后，静态 R0 仍执行。只准使用已审核的正常输入、已有测试和公开预期。禁止模型提供执行命令、任意路径或覆盖映射，禁止以候选输出定义预期。保留行为按 `preserve` 与 `behavior` 精确匹配。缺口经有限补测仍存在时不能判通过。
   - 回归套件跨轮只增不减。Harness 记录功能输出摘要，裁判按计划 ID 和公开断言核验。冻结候选限当前套件。核对 `regression/`、`attempt-XX/regression.json` 和 `summary.json` 的套件标识及用量，避免重复计费。
   - `trajectory.jsonl` 的 `verify` 事件按阶段记录 `coverage`。未执行的阶段记为 `skipped`，不要混入三值裁判结果。`summary.json` 的 `verification.reviewer_usage` 已计入总 `usage`。
   - `scope="final"`（冻结 `patch_id` 之后）：才允许使用私有 held-out 有效变体和 R1 gold 良性差分语料。
4. **不可变契约与兼容性**
   - 模块间只通过 `vulnfixloop/contracts.py` 中的 `frozen=True` 数据类和 `tuple` 交互；`PatchCandidate.patch_id` 统一按 LF 换行规范化后计算 SHA-256。
   - 保留 `MockHarness`、mock `analyze()`、`propose_patch()` 与 `run_demo()` 向后兼容，避免破坏回归测试。
5. **离线权威与 Langfuse 调试分离**
   - 所有实验指标必须可纯离线从 `runs/<run_id>/trajectory.jsonl`、`summary.json`、`final/verify.json` 与 `manifest.json` 复算。
   - Langfuse（`observability.py`）仅作可选开发调试追踪层；未装 `langfuse` 或未配密钥时必须静默降级为 `NoopTracer`，外部追踪异常不得中断主流程。
   - 每次 `mock` / `live` 运行会通过 `LocalTraceTracer` / `TeeTracer` 自动将完整嵌套调用树持久化到 `runs/<run_id>/trace.json`（与 Langfuse v2 schema 兼容），不受 Langfuse Cloud 留存期影响；可通过 `python -m vulnfixloop.trace_export` 导出历史云端 Trace 或渲染单文件离线 HTML 回放器。

---

## 4. WSL2 + Docker 运行与实测命令

> **路径要求**：请将本仓库放在 **WSL 原生 ext4 的纯 ASCII 路径**（如 `~/vulnfixloop`）并使用 Linux 本地 `.venv`，不要直接在 `/mnt/<drive>/...` 含中文路径下跑 Docker 挂载和 C/C++ 编译。

### 环境检查与全量离线测试

```bash
docker info > /dev/null && echo "Docker OK"
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m vulnfixloop --scenario root-conflict
```

### 真实 SEC-Bench 案例准入顺序（先 G0，后 Live）

1. **准备双视图**：拉取 `hwiwonlee/secb.eval.x86_64.<instance_id>:patch`，通过 `prepare_case_views(...)` 生成 `data/public/<case_id>/` 与 `data/private/<case_id>/`，导出容器内 `work_dir` 到 `data/public/<case_id>/repo/` 并删除 `.git`，执行 `verify_public_view_isolation` 确认为空列表。
2. **G0 门禁（零 LLM 消耗）**：用 `SecBenchDockerHarness` 验证同一案例下——**空补丁判 `repro`（`sanitizer_triggered`）**，**`gold.diff` 判 `blocked`**。`blocked` 的退出码判据取自私有 `meta.json` 的 `exit_code`（多数为 0），而不是写死 0；修复后仍以正常错误退出的实例（jq=5、yara=1）也据此判为阻断。G0 不过不要进入 LLM 闭环，也不要扩案例。
3. **配置公开 R0**。默认 `run_case()` 按文件名加载 `data/public/<case_id>/r0/` 下经审核的正常功能样例，拒绝子目录和符号链接。也可用可重复参数 `--dev-smoke-cmd 'ID=命令'` 指定项目已有的公开测试。自行注入 Harness 时，在其构造参数中配置 `dev_smoke_commands` 和 `dev_functional_inputs`。
   - 需要两阶段规划时，在公开案例根目录放入与案例、基线绑定的 `regression.json`，按需重复传入 `--regression-adapter 'ID=程序 固定参数'`。自定义 Harness 通过 `regression_adapters` 注册。参见 [配置样例](README.md#启用回归测试-agent)。
4. **低成本冒烟 → 完整 B3 闭环**。以下命令假设已准备公开 R0 样例，将 `case-001` 换成实际案例编号。
   ```bash
   case_id=case-001
   # 先用省预算配置验证 API + Docker 链路
   .venv/bin/python -m vulnfixloop --mode live \
     --case-dir "data/public/$case_id" \
     --private-dir "data/private/$case_id" \
     --profile b3-no-reviewer --no-subagents --max-loops 1 \
     --output runs

   # 确认链路正常后运行完整 B3（或 b0 / b1 / b2 / b3-no-subagent / b3-no-reviewer）
   .venv/bin/python -m vulnfixloop --mode live \
     --case-dir "data/public/$case_id" \
     --private-dir "data/private/$case_id" \
     --profile b3 \
     --output runs
   ```

---

## 5. 环境变量与资源安全

- 复制 `.env.example` 为 `.env` 配置 OpenAI 兼容模型（`VULNFIXLOOP_API_BASE`、`VULNFIXLOOP_API_KEY`、`VULNFIXLOOP_MODEL`）及可选 Langfuse（`LANGFUSE_PUBLIC_KEY`、`LANGFUSE_SECRET_KEY`、`LANGFUSE_BASE_URL`、`VULNFIXLOOP_LANGFUSE_ENABLED`、`VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT`）。未指定 `LANGFUSE_BASE_URL` 时兼容 `LANGFUSE_HOST`；`VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT=true` 时上报模型提示词/输出与工具输入输出（默认 `false` 仅上报摘要）。
- 预算仅通过 `--max-loops`（兼容 `--max-attempts`，默认 `30`）控制修复循环次数，不再按工具调用次数或总耗时强制中止；`list_files`、`search_code`、`read_file`、`check_patch` 均支持默认 `120s` 且模型可调节的 `timeout` 参数。
- **严禁提交** `.env`、密钥、`data/`、`runs/` 或任何私有评测素材到 Git。
- **Docker 磁盘与容器清理**：单个 SEC-Bench 镜像约 1–3 GB；每次容器执行必须确保 `cleanup(env)` 清理临时容器，多例试跑后检查 `docker ps -a` 与 `df -h`。

---

## 6. 开发与验收工作方式

- 改文件前先读原文件和对应 `docs/specs/<module>.md`。
- 声称“跑通 / 可用”前必须实际执行验证命令并贴出真实结果；只写了代码未跑真 Docker/真 API 时明确标“仅离线单测通过，未实测容器/模型”。
- 任何代码改动后都必须跑通全量测试：`.venv/bin/python -m unittest discover -s tests -v`。
- 遇到无法复现、证据不足、环境中断或预算耗尽，必须返回对应的显式 `RunStatus`（`not_reproducible / needs_evidence / inconclusive / budget_exhausted`），绝不通过改测试或放宽断言来伪造 `passed`。

## 7. 文档同步（强制）

每次修改仓库后，Agent **必须保证根目录的 `AGENTS.md` 和 `README.md` 与仓库实际状态同步**。交付前必须核对两份文档，涉及提交时在提交前完成核对。

1. 对照本次差异和实际实现，检查模块与目录、工作流和权限边界、依赖与环境变量、CLI 参数和默认值、验证判据、测试命令及产物路径。
2. `README.md` 面向使用者，说明当前能力、运行方式和结果含义。`AGENTS.md` 面向协作者，说明开发约束、操作顺序和验收要求。发现过时、遗漏或互相矛盾的内容，必须在同一变更中修正。规划中的能力必须明确标注。
3. 核验受影响的本地链接、命令示例和配置名称。提交时将必要的文档更新与对应实现一起提交。若核对后两份文档均准确，无需制造无意义的文字改动。
4. 交付说明中报告文档核对结果、已执行的验证和未实测的部分。无法确认的行为要明确说明，不得写成已验证的事实。

## 8. Git 提交规范（强制）

每次修改仓库文件（源码、测试或文档）并跑通全量测试、完成 §7 文档核对后，Agent **必须主动执行 `git commit`**（除非用户明确要求暂不提交；不要未经要求自动 `git push`）。

1. **提交前安全核查**：执行 `git status -s` 与 `git diff --cached --stat`，确认**不包含** `.env`、密钥、`data/`、`runs/`、私有评测素材或临时调试文件。
2. **Conventional Commits 格式**：提交信息必须采用规范格式：
   ```text
   <type>(<scope>): <简明祈使句摘要>

   - 关键改动与原因（按条列明）
   - 验证结果（测试命令与通过情况）
   ```
   - `type` 限定使用：`feat`、`fix`、`refactor`、`test`、`docs`、`chore`、`perf`、`ci`。
   - `scope` 为受影响模块或目录（如 `diagnosis`、`regression`、`graph`、`tools`、`observability`、`docs`、`eval`；跨模块改动可省略或用主要领域）。
   - 标题简明聚焦改动意图，避免“update files / fix bug / misc”等无意义描述；必要时在正文说明边界变化、兼容性与已执行的验证。
3. **按逻辑粒度提交**：一次任务若包含多个清晰独立的变更，可按主题拆分为多笔原子提交；文档同步更新应随对应实现一并提交。
