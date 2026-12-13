# Harness 模块规格说明书（`harness.py`）

> 定义 SEC-Bench 案例接入、公开/私有双视图隔离、Docker 工作区管理与多阶段执行采集的工程规格。  
> 状态：当前规格（v1，对齐 `ai/vulnfixloop/vulnfixloop/contracts.py`）。  
> 相关文档见 [Spec 索引](README.md)、[SEC-Bench Walkthrough](../secbench-walkthrough.md) 和 [回归规划](regression.md)。

---

## 1. 职责与非职责

### 负责
- 从 HuggingFace `SEC-bench/SEC-bench` 与官方镜像 `hwiwonlee/secb.eval.x86_64.<instance_id>:patch` 准备冻结案例目录与公开/私有双视图。
- 维护基线镜像与 `:gold` 复用镜像（一次构建、`docker commit` 复用）。
- 为每次候选补丁提供干净的 `base_commit` 容器/工作区副本，按顺序执行 `apply → build → repro → functional / variant`。
- 采集结构化、客观的多阶段 `ExecutionRecord` 与原始日志归档（按 `run_id / case_id / attempt` 索引）。

### 不负责
- **不做业务裁判**：不判定补丁是否属于“功能回归”、“根因冲突”或 `resolved_clean`（由 [Verification](verification.md) 决定）。
- **不调用 LLM**：全确定性执行模块，不生成解释或修改补丁内容。
- **不向在线工作区暴露私有资产**：不挂载 `gold patch`、`exit_code`、held-out 变体集与 R1 黄金基线。

---

## 2. 对外接口与数据契约

### 2.1 在线编排接口（注入 `build_graph`）

```python
load_case() -> CaseInput

check_candidate(
    case: CaseInput,
    candidate: PatchCandidate,
    attempt: int,
) -> tuple[ExecutionRecord, ...]
```

### 2.2 底层四 API（供离线准备、在线检查与最终评测共用）

```python
setup(case_ref: str) -> EnvResult
apply_patch(env: EnvResult, patch_diff: str) -> ExecutionRecord
build_project(env: EnvResult) -> ExecutionRecord
run_input(
    env: EnvResult,
    stage: Literal["repro", "functional", "variant"],
    input_path: str | None,
    check_id: str,
    timeout_s: int = 10,
) -> ExecutionRecord
```

### 2.3 关键输入/输出结构

- **`CaseInput`（公开视图）**：
  - `case_id`：脱敏后的内部编号（不直接暴露原始 CVE 编号）。
  - `base_commit`：目标 Git commit hash。
  - `description`：脱敏后的漏洞描述（已移除上游修复提交链接与补丁内容）。
  - `snapshot_ref`：本地只读源码快照目录路径或 mock URI（禁止含 `.git` 中 `base_commit` 之后的提交历史）。
  - `lang` / `sanitizer` / `work_dir`：来自 SEC-Bench 元数据。
  - `observation_refs: tuple[EvidenceRef, ...]`：基线 `sanitizer_report` 等观测日志的引用条目。
  - `baseline_reproduced: bool | None`：基线漏洞镜像回放原 PoC 是否稳定触发（`False` 将由编排器直接收尾为 `not_reproducible`）。
  - `source: str = ""`：仅用于 mock 单测兼容；真实案例留空，代码通过 `snapshot_ref` 读取。
- **`ExecutionRecord`（单阶段客观事实）**：
  - `patch_id`：必须等于入参 `candidate.patch_id`。
  - `stage`：`apply | build | repro | functional | variant`。
  - `status`：`ok | error | timeout`。
  - `reason_code`：`none | apply_failed | build_failed | sanitizer_triggered | test_failed | root_cause_mismatch | infra_error | missing_observation | timeout`。
  - `check_id`：检查项唯一标识（如 `git-apply`、`secb-build`、`orig-poc`、`smoke-help`、`r1-b001`、`v001`）。
  - `returncode: int | None`：进程退出码；容器启动失败或基础设施中断时为 `None`。
  - `duration_ms: int`：单阶段墙钟耗时（毫秒）。
  - `log_ref: str`：原始 stdout/stderr 日志文件相对引用。
  - `stdout_sha256: str | None` 记录功能检查的标准输出文本摘要。标准错误和日志前缀不参与哈希，断言由裁判核对。
  - `detail: str`：截断后的摘要（供上游日志和错误定位，严禁将数 MB 原始日志直接塞入内存字段）。

---

## 3. 内部组件与处理流程

### 3.1 案例目录与双视图隔离

```text
data/
├── public/<case_id>/           # 在线 Agent 可访问
│   ├── case.json               # 对应 CaseInput
│   ├── regression.json         # 可选公开行为与断言目录
│   ├── r0/                     # 可选静态公开功能样例
│   ├── repo/                   # 干净快照（checkout base_commit，剔除未来 commit）
│   └── observations/
│       └── baseline_san.log    # 基线 sanitizer_report
└── private/<case_id>/          # 仅离线准备与 scope="final" 评测访问
    ├── meta.json               # 原始 instance_id、CVE、image_tag、poc_path_in_image、repro_cmd、exit_code
    ├── gold.diff               # HF patch 列
    └── oracles/                # 见 oracle-eval.md（held-out 变体 + R1 良性语料与黄金输出）
```

### 3.2 容器执行机制（一次构建、多次 `repro`）

1. **前置校验**：校验 `(candidate.case_id, candidate.base_commit) == (case.case_id, case.base_commit)`，否则直接抛出 `ValueError`。
2. **工作区隔离**：每个 `attempt` 从原始 `:patch` 镜像启动独立临时容器（或基于只读基础层创建新容器），运行完保留日志并销毁容器，防止候选间污染。
3. **阶段串行与短路**：
   - **Stage 1 `apply`**：写入 `/tmp/model_patch.diff` → 拷贝至 `/testcase/` → 在 `work_dir` 执行 `secb patch`（`git apply`）。失败则记录 `status="error", reason_code="apply_failed"` 并**立即短路返回**。
   - **Stage 2 `build`**：执行 `secb build`（配置独立构建超时，起步 10–20 分钟，按 G0 实测校准）。编译失败记 `status="error", reason_code="build_failed"`；超时记 `status="timeout", reason_code="timeout"`；容器/Docker Daemon 故障记 `status="error", reason_code="infra_error"`，均**短路返回**。
   - **Stage 3 `repro`**：执行 `timeout 10 secb repro`。解析日志提取 sanitizer 报告：
     - 退出码 `124` 或 `137` → `status="timeout", reason_code="timeout"`；
     - 检测到 sanitizer 报告 → `status="error", reason_code="sanitizer_triggered"`；
     - 退出码 `0` 且无 sanitizer 报告 → `status="ok", reason_code="none"`；
     - 退出码非 `0` 且无 sanitizer 报告 → 保留 `returncode` 并按配置记录（`strict` 下记 `status="error", reason_code="test_failed"`）。
   - **Stage 4 `functional` / `variant`**：**不重建容器**，在同一已编译容器内直接替换 `/testcase/<poc_filename>`（从 `/app/secb_helper.sh` 的 `$INPUT` 解析）或执行冒烟命令（`--help` / 空输入），循环跑完该 `scope` 允许的检查项。
4. **开发期 vs 最终评测检查清单边界（已冻结红线）**：
   - 评测机形态：全组共享一台 WSL2/Linux + Docker 评测机运行真实 `Harness`，其余模块支持在普通笔记本上脱离 Docker 开发和单测。
   - 在线 `check_candidate`（`scope="development"`）只跑 `apply`、`build`、`repro`（原 PoC）及公开 R0。提供 `regression_suite` 时，在静态检查之后追加登记的正常功能测试，静态 ID 只执行一次。禁止运行私有测试。
   - 最终评测入口（`scope="final"`）在冻结 `patch_id` 后调用同一底层 API 补跑私有 held-out `variant` 与 R1 `functional` 差分输入。

### 3.3 日志解析与截断规则

- 原始 stdout/stderr 完整落盘到 `logs/<run_id>/<attempt>/<stage>-<check_id>.log`，`ExecutionRecord.log_ref` 指向该路径。
- `detail` 字段只保留关键错误摘要（如 sanitizer 头部 15 行或编译最后 20 行，上限 2 KB）。
- sanitizer 提取复用 `repos/agenticrepair/secb/evaluator/utils.py::extract_sanitizer_report` 的判定模式，并对 ASan / MSan / UBSan 保持一致。

---

## 4. 异常与错误码约定

| 场景 | `stage` | `status` | `reason_code` | `returncode` |
| --- | --- | --- | --- | --- |
| `git apply` 失败 | `apply` | `error` | `apply_failed` | 非 0 |
| 编译报错 | `build` | `error` | `build_failed` | 非 0 |
| 编译/运行超时（`124`/`137`） | `build` / `repro` / `functional` / `variant` | `timeout` | `timeout` | `124` 或 `137` |
| 触发 ASan/MSan/UBSan | `repro` / `functional` / `variant` | `error` | `sanitizer_triggered` | 非 0 |
| 功能/冒烟断言失败 | `functional` | `error` | `test_failed` | 非 0 |
| Docker 守护进程异常 / OOM / 镜像缺失 | 对应阶段 | `error` | `infra_error` | `None` |
| 缺少预期日志文件或 PoC 路径 | 对应阶段 | `error` | `missing_observation` | `None` |

---

## 5. 验收标准与测试清单

- [ ] **G0 门禁（真实 SEC-Bench 单例）**：在同一案例镜像上，传入官方 `gold.diff` 时 `apply / build / repro` 全 `ok`；传入空补丁时 `repro` 返回 `status="error", reason_code="sanitizer_triggered"`。
- [ ] **短路与错误透传**：模拟无法 apply 的 diff、语法错误的 diff（触发 `build_failed`）和不存在的镜像（触发 `infra_error`），确认 `ExecutionRecord` 的 `stage / status / reason_code / log_ref` 完整无损传递到 `Verification`。
- [ ] **双视图隔离校验**：自动化扫描 `data/public/<case_id>/`，断言不包含 `gold.diff`、原始 CVE 修复 commit、`oracles/`。
- [ ] **资源清理与计时**：记录单次构建峰值内存、耗时和磁盘增量；单案执行完毕后无残留运行中容器。
- [ ] **Mock 兼容**：`MockHarness` 继续通过 `tests/test_flow.py` 全部 11 项单元测试。
