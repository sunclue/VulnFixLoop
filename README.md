# VulnFixLoop

> 四人组内联调用的 LangGraph 骨架。
> 当前版本使用普通配置解析案例和固定模拟结果。
> 模块入口和样例均在本仓库内。

## 开始运行

使用 Python 3.13。在此仓库根目录执行以下命令。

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
| `root-conflict` | 复现/根因冲突，回到根因分析并用新版工件重写补丁 |
| `infra-error` | 环境异常，以 `inconclusive` 收尾 |
| `missing-evidence` | 缺少有效证据，以 `needs_evidence` 收尾 |
| `not-reproducible` | 基线未复现，直接以 `not_reproducible` 收尾 |
| `regression --max-attempts 1` | 以 `budget_exhausted` 收尾 |

## 模块认领

| 角色 | 模块 | 接入方式 |
| --- | --- | --- |
| 甲 | `harness.py` | 提供案例公开视图和多阶段客观执行记录（`apply / build / repro / functional / variant`） |
| 乙 | `diagnosis.py` | 返回带结构化 `EvidenceRef`、状态与版本的根因报告 |
| 丙 | `patching.py`、`graph.py` | 生成 diff，管理 `Budget / Usage` 扣减与路由 |
| 丁 | `verification.py` | 将多阶段执行记录独立裁定为三值安全结论、回归状态与开发/最终反馈 |

公共类型位于 [contracts.py](vulnfixloop/contracts.py)，编排入口 `build_graph()` 接收上述模块函数。联调时可以逐个替换函数。当前 `passed` 表示模拟开发检查通过，正式评分由评测侧（`scope="final"`）提供。

模拟样例、代码和运行说明都在本仓库内。运行工件、虚拟环境和本地密钥配置由 Git 忽略。
