# AGENTS.md

面向在 **WSL2 / Linux + Docker** 环境下协作开发与实测 `vulnfixloop` 代码仓库的 AI Agent 说明。动手修改或运行实测前请先读完本文件。

---

## 1. 仓库定位

**VulnFixLoop**：基于 SEC-Bench（`patch` 档）的验证驱动仓库级漏洞修复 Agent。

- **核心链路**：`prepare → diagnose (RCA + 按需只读 subAgent) → patch (独立会话结构化编辑) → verify (Docker 执行 + 规则分流裁判 + 可选 SemanticReviewer) → reflect / finish (候选择优冻结 + 原子归档)`。
- **离线评测**：`oracle.py`（结构化变异 + 四态配对过滤 + R0/R1 回归差分）+ `eval_pipeline.py`（B0–B3 与消融指标复算）。
- **详细规格**：改动任何模块前，先读 `docs/specs/` 下对应模块的 Spec 与 `docs/secbench-walkthrough.md`。

---

## 2. 目录结构

```text
vulnfixloop/
├── AGENTS.md                 # 本文件
├── README.md                 # 运行说明与模块索引
├── .env.example              # OpenAI 兼容 API 与 Langfuse 配置模板（复制到 .env 使用）
├── requirements.txt          # 核心依赖（langgraph 等）
├── requirements-dev.txt      # 可选调试依赖（langfuse）
├── docs/
│   ├── secbench-walkthrough.md
│   └── specs/                # 各模块工程规格（README / harness / orchestrator / diagnosis / patching / verification / oracle-eval）
├── fixtures/
│   └── config-theme.json     # 模拟联调场景
├── vulnfixloop/
│   ├── contracts.py          # 全局不可变公共契约（SCHEMA_VERSION = 1）
│   ├── tools.py              # 4 个共享仓库工具 + 结构化编辑转 diff + check_patch
│   ├── llm.py                # 统一 OpenAI 兼容 HTTP 客户端（自动上报 Usage 与 Langfuse）
│   ├── observability.py      # 零依赖 .env 加载 + 可选 LangfuseTracer（缺省降级 NoopTracer）
│   ├── harness.py            # MockHarness + 双视图隔离 prepare_case_views + SecBenchDockerHarness
│   ├── diagnosis.py          # mock analyze() + LLMDiagnosis（只读探索 + 函数式受限 subAgent + 四项交接门检）
│   ├── patching.py           # mock propose_patch() + LLMPatcher（独立会话 + need_files + 本地预检/去重/自修）
│   ├── verification.py       # 规则裁判 + repro 规则分流 + 可选 SemanticReviewer
│   ├── graph.py              # LangGraph 状态机 + Budget/Usage 扣减 + select_final_candidate
│   ├── artifacts.py          # 原子落盘 runs/<run_id>/（summary / trajectory / root_cause / attempt-XX）
│   ├── oracle.py             # 离线变体变异、四态配对过滤、R0/R1 差分、manifest 与 V1–V4 决策门
│   ├── eval_pipeline.py      # B0–B3 / 消融预设 PROFILES 与纯离线指标复算
│   └── __main__.py           # CLI 入口（--mode mock|live，run_demo / run_case）
├── tests/                    # 全离线单元测试与真 Git 仓库端到端集成测试（基线 74 tests）
├── data/                     # 本地案例数据（public/ 与 private/，运行时生成，Git 忽略）
└── runs/                     # 单次运行产物与容器日志（运行时生成，Git 忽略）
```

---

## 3. 架构红线与契约不变量（严禁破坏）

1. **公开/私有物理隔离（最高优先级）**
   - `data/private/<case_id>/` 中的 `gold.diff`、`meta.json`、`oracles/`、`exit_code` **严禁暴露**给 `Diagnosis`、`Patcher` 或在线工作区。
   - 导出给 Agent 的只读源码快照 `data/public/<case_id>/repo/` **必须删除 `.git/`**（防止通过 `git log` 泄漏后续修复提交）；准备完公开目录后必须用 `verify_public_view_isolation(public_dir)` 核验返回 `[]`。
   - `Patcher` 禁止修改测试目录、构建脚本与评测配置（由 `tools.is_protected_path` 强制拦截）。
2. **执行与裁判严格解耦**
   - `harness.py` 只采集客观执行事实（`ExecutionRecord`：`stage / status / reason_code / returncode / duration_ms / log_ref`），不下业务结论。
   - `verification.py` 统一产出三值 `security_verdict`（`repro | blocked | inconclusive`）、独立 `regression_status`（`pass | fail | inconclusive`）与 `failure_type` 路由信号。
3. **开发期 vs 最终评测双 `scope` 边界**
   - `scope="development"`（在线修复循环）：只允许跑 `apply + build + 原 PoC + R0 冒烟/公开测试`（+ 可选 `SemanticReviewer`）。
   - `scope="final"`（冻结 `patch_id` 之后）：才允许使用私有 held-out 有效变体和 R1 gold 良性差分语料。
4. **不可变契约与兼容性**
   - 模块间只通过 `vulnfixloop/contracts.py` 中的 `frozen=True` 数据类和 `tuple` 交互；`PatchCandidate.patch_id` 统一按 LF 换行规范化后计算 SHA-256。
   - 保留 `MockHarness`、mock `analyze()`、`propose_patch()` 与 `run_demo()` 向后兼容，避免破坏回归测试。
5. **离线权威与 Langfuse 调试分离**
   - 所有实验指标必须可纯离线从 `runs/<run_id>/trajectory.jsonl`、`summary.json`、`final/verify.json` 与 `manifest.json` 复算。
   - Langfuse（`observability.py`）仅作可选开发调试追踪层；未装 `langfuse` 或未配密钥时必须静默降级为 `NoopTracer`，外部追踪异常不得中断主流程。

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
2. **G0 门禁（零 LLM 消耗）**：用 `SecBenchDockerHarness` 验证同一案例下——**空补丁判 `repro`（`sanitizer_triggered`）**，**`gold.diff` 判 `blocked`**。G0 不过不要进入 LLM 闭环，也不要扩案例。
3. **低成本冒烟 → 完整 B3 闭环**：
   ```bash
   # 先用省预算配置验证 API + Docker 链路
   .venv/bin/python -m vulnfixloop --mode live \
     --case-dir data/public/<case_id> \
     --private-dir data/private/<case_id> \
     --profile b3-no-reviewer --no-subagents --max-attempts 1 \
     --output runs

   # 确认链路正常后运行完整 B3（或 b0 / b1 / b2 / b3-no-subagent / b3-no-reviewer）
   .venv/bin/python -m vulnfixloop --mode live \
     --case-dir data/public/<case_id> \
     --private-dir data/private/<case_id> \
     --profile b3 \
     --output runs
   ```

---

## 5. 环境变量与资源安全

- 复制 `.env.example` 为 `.env` 配置 OpenAI 兼容模型（`VULNFIXLOOP_API_BASE`、`VULNFIXLOOP_API_KEY`、`VULNFIXLOOP_MODEL`）及可选 Langfuse（`LANGFUSE_PUBLIC_KEY`、`LANGFUSE_SECRET_KEY`、`LANGFUSE_HOST`、`VULNFIXLOOP_LANGFUSE_ENABLED`）。
- **严禁提交** `.env`、密钥、`data/`、`runs/` 或任何私有评测素材到 Git。
- **Docker 磁盘与容器清理**：单个 SEC-Bench 镜像约 1–3 GB；每次容器执行必须确保 `cleanup(env)` 清理临时容器，多例试跑后检查 `docker ps -a` 与 `df -h`。

---

## 6. 开发与验收工作方式

- 改文件前先读原文件和对应 `docs/specs/<module>.md`。
- 声称“跑通 / 可用”前必须实际执行验证命令并贴出真实结果；只写了代码未跑真 Docker/真 API 时明确标“仅离线单测通过，未实测容器/模型”。
- 任何代码改动后都必须跑通全量测试：`.venv/bin/python -m unittest discover -s tests -v`。
- 遇到无法复现、证据不足、环境中断或预算耗尽，必须返回对应的显式 `RunStatus`（`not_reproducible / needs_evidence / inconclusive / budget_exhausted`），绝不通过改测试或放宽断言来伪造 `passed`。
