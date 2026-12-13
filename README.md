# VulnFixLoop

> 四人组内联调用的 LangGraph 骨架与共享基建。
> 当前版本支持模拟场景联调、本地 Git 仓库读写/补丁校验工具、OpenAI 兼容模型客户端与可选 Langfuse 调试追踪。

## 开始运行

使用 Python 3.13。在此仓库根目录执行以下命令：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m vulnfixloop --scenario root-conflict
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Linux 或 macOS 上使用 `.venv/bin/python`。默认场景 `success`。输出位于 `runs/<run_id>/`，可以用 `--output` 指定目录。每次运行保留根因版本、每轮候选、多阶段执行记录、验证结论、预算消耗和事件轨迹。

| 场景 | 预期行为 |
| --- | --- |
| `success` | 一轮候选后结束（`blocked` + `pass`） |
| `regression` | 功能检查失败，回到补丁生成并复用根因版本 |
| `repro-retry` | 原 PoC 首次仍崩在原目标内，先回补丁生成；次轮通过 |
| `root-conflict` | 复现/根因冲突，回到根因分析并用新版工件重写补丁 |
| `infra-error` | 环境异常，以 `inconclusive` 收尾 |
| `missing-evidence` | 缺少有效证据，以 `needs_evidence` 收尾 |
| `not-reproducible` | 基线未复现，直接以 `not_reproducible` 收尾 |
| `regression --max-attempts 1` | 以 `budget_exhausted` 收尾 |

## 环境配置与 Langfuse 调试

复制 [.env.example](.env.example) 为 `.env` 并填写本地配置（`.env` 已被 Git 忽略）：

- **模型 API**：统一使用 OpenAI 兼容协议（`VULNFIXLOOP_API_BASE`、`VULNFIXLOOP_API_KEY`、`VULNFIXLOOP_MODEL`），由 [llm.py](vulnfixloop/llm.py) 读取并自动返回标准 `Usage`。
- **Langfuse 调试追踪（可选）**：安装可选依赖 `pip install -r requirements-dev.txt` 并在 `.env` 中填入 `LANGFUSE_PUBLIC_KEY`、`LANGFUSE_SECRET_KEY`、`LANGFUSE_HOST` 后，[observability.py](vulnfixloop/observability.py) 会自动按 `run_id` 上报 LangGraph 节点、LLM generation 与工具调用 span。未安装或未配置密钥时自动降级为 no-op，不影响离线单测和无网批跑；`runs/<run_id>/trajectory.jsonl` 始终作为离线权威数据源。

## 模块结构与认领

| 模块 | 文件 | 规格文档 | 接入方式 |
| --- | --- | --- | --- |
| 公共契约 | [contracts.py](vulnfixloop/contracts.py) | [docs/specs/README.md](docs/specs/README.md) | 全模块共享的不可变数据类（`CaseInput`、`RootCauseReport`、`PatchCandidate`、`ExecutionRecord`、`VerifyReport`、`Budget`/`Usage`） |
| 共享基建 | [tools.py](vulnfixloop/tools.py)、[llm.py](vulnfixloop/llm.py)、[observability.py](vulnfixloop/observability.py) | [docs/specs/patching.md](docs/specs/patching.md) | 本地仓库只读工具与 `check_patch`、OpenAI 兼容客户端、可选 Langfuse 追踪 |
| Harness（甲） | [harness.py](vulnfixloop/harness.py) | [docs/specs/harness.md](docs/specs/harness.md) | 提供案例公开视图和多阶段客观执行记录（`apply / build / repro / functional / variant`） |
| Diagnosis（乙） | [diagnosis.py](vulnfixloop/diagnosis.py) | [docs/specs/diagnosis.md](docs/specs/diagnosis.md) | 定位、根因分析、函数式按需只读 subAgent，返回带 `EvidenceRef` 与版本的根因报告 |
| Patcher & Orchestrator（丙） | [patching.py](vulnfixloop/patching.py)、[graph.py](vulnfixloop/graph.py)、[artifacts.py](vulnfixloop/artifacts.py) | [docs/specs/patching.md](docs/specs/patching.md) · [docs/specs/orchestrator.md](docs/specs/orchestrator.md) | 结构化编辑块生成 diff、预算扣减、规则分流路由与工件归档 |
| Verification & Eval（丁） | [verification.py](vulnfixloop/verification.py) | [docs/specs/verification.md](docs/specs/verification.md) · [docs/specs/oracle-eval.md](docs/specs/oracle-eval.md) | 独立规则裁判（含 `repro` 失败分流）、可选语义 Reviewer 与离线变体/回归评测 |

完整 SEC-Bench 结构与端到端模块走查见 [docs/secbench-walkthrough.md](docs/secbench-walkthrough.md)。编排入口 `build_graph()` 接收各模块函数，联调时可逐个替换；真实仓库补丁生成可直接实例化 `LLMPatcher(OpenAICompatibleClient(LLMConfig.from_env()), tracer=tracer)` 注入 `build_graph()`。

甲的真实 Docker 执行层、离线测试与 G0 命令见 [Harness 交接说明](docs/harness-handoff.md)。公开/私有数据与日志在 E 盘，Docker/containerd 数据盘在 D 盘 SSD 的 ext4 文件内；真实 G0 是否通过以实际镜像执行结果为准。
