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

Linux 或 macOS 上使用 `.venv/bin/python`。默认场景 `success`。输出位于 `runs/<run_id>/`，可以用 `--output` 指定目录。每次运行保留根因版本、每轮候选、验证记录和事件轨迹。

| 场景 | 预期行为 |
| --- | --- |
| `success` | 一轮候选后结束 |
| `regression` | 回到补丁生成，复用根因版本 |
| `root-conflict` | 回到根因分析，下一候选使用新版工件 |
| `infra-error` | 以 `inconclusive` 收尾 |
| `missing-evidence` | 以 `needs_evidence` 收尾 |
| `regression --max-attempts 1` | 以 `budget_exhausted` 收尾 |

## 模块认领

| 角色 | 模块 | 接入方式 |
| --- | --- | --- |
| 甲 | `harness.py` | 提供案例加载和候选执行记录 |
| 乙 | `diagnosis.py` | 返回带引用、状态与版本的根因报告 |
| 丙 | `patching.py`、`graph.py` | 生成 diff，管理预算与路由 |
| 丁 | `verification.py` | 把执行记录转为结构化开发反馈 |

公共类型位于 [contracts.py](vulnfixloop/contracts.py)，编排入口 `build_graph()` 接收上述模块函数。联调时可以逐个替换函数。当前 `passed` 表示模拟开发检查通过，正式评分由评测侧提供。

模拟样例、代码和运行说明都在本仓库内。运行工件、虚拟环境和本地密钥配置由 Git 忽略。
