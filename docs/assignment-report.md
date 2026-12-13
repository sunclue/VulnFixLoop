# 软件安全大作业：VulnFixLoop 自动化漏洞修复 Agent —— 真实执行层与端到端实验报告

> 作者：成宗刚（甲 / Harness 模块负责人）　日期：2026-12-13
> 仓库：`D:\SE\VulnFixLoop`（分支 `codex/harness-a`）　评测数据：SEC-Bench
> 报告数据均来自本机真实 Docker 执行与评测侧归档，未用模拟结果冒充真实结果。文中涉及原始日志与私有补丁的位置在 E 盘数据盘，见第 6 节的数据盘说明。

## 摘要

VulnFixLoop 是一个基于 LangGraph 的自动化漏洞修复 Agent：从公开漏洞描述与源码快照出发，由 Diagnosis 定位根因，Patcher 生成候选补丁，Harness 在真实构建环境中执行“打补丁 → 编译 → 原 PoC 复现”，Verification 依据客观执行记录判定安全与回归结论，失败时按原因回退到根因或补丁阶段迭代，直至修复成功或预算耗尽。评测采用 SEC-Bench 官方镜像与元数据。

本人负责 Harness（真实执行层）与实验环境：完成 WSL2 + Docker 隔离容器执行、案例公开/私有双视图、G0 验收门禁、资源采样与清理、离线准备与验收脚本；集成 Diagnosis 分支并搭建真实案例的 Agent 端到端入口与实验汇总。主要结果：三条 dev 试跑案例（njs / mruby / faad2）**全部通过真实 Harness 验收（3/3）**；oracle 根因注入下，LLM Patcher 在 njs 案例上一轮生成补丁并通过真实 Docker 验证（PoC 阻断、冒烟通过、无回归），完整闭环可运行；纯 Agent 闭环（B3）在 njs 案例上因根因证据校验未通过以 `needs_evidence` 收尾，未进入补丁阶段，暴露出诊断阶段是当前自动化瓶颈。

## 1 项目背景与目标

- 目标：让 Agent 完成“分析漏洞根因 → 生成补丁 → 独立验证 → 根据失败原因迭代”的闭环。
- 评测：SEC-Bench（300 条 eval，含 CVE / OSS-Fuzz 两类），使用官方漏洞镜像 `hwiwonlee/secb.eval.x86_64.<instance>:patch`，以“原 PoC 是否被阻断”对齐官方 `strict` 口径。
- 分工：甲 Harness/执行环境；乙 Diagnosis；丙 Patcher/Orchestrator；丁 Verification/Eval。

## 2 系统架构（本人相关部分）

```text
CaseInput（公开视图：描述/快照/base_commit/work_dir/sanitizer）
   │
   ▼ build_graph(LangGraph)
prepare ──► diagnose(乙) ──► patch(丙) ──► verify(丁) ──► finish
                ▲                              │
                └───── 根因冲突时回退 ◄────────┘   （补丁失败则回退 patch）
   │
   ▼ 注入
DockerHarness（甲）：真实容器内 apply → build → repro → functional/variant
  ├─ 每候选独立容器，无宿主机挂载，cap-drop/无网络/no-new-privileges
  ├─ 完整日志落盘、sanitizer 全量扫描、2KB 摘要、超时与清理
  └─ 资源采样：cgroup memory.peak、docker inspect --size
```

- 公开/私有物理隔离：`data/public/<case_id>` 只含脱敏描述、无 `.git` 源码快照和基线 sanitizer 观测；`data/private/<case_id>` 保存原始元数据、`gold.diff` 与验收日志。Harness 加载公开案例时校验越界、CVE/修复提交泄露与符号链接。
- 多阶段执行：`secb patch`、`secb build`、`secb repro` 依次串行并短路；每阶段输出独立 `ExecutionRecord`（`stage/status/reason_code/returncode/log_ref/detail`），业务判定交给 Verification，Harness 不做裁判。
- 镜像复用：参考补丁应用、构建、原 PoC 验证通过后 `docker commit` 为 `:gold` 镜像，供 R0 冒烟与最终输入替换接口复用；提交超时可配置（默认 900 s）。

## 3 实验环境

| 项目 | 配置 |
|---|---|
| 宿主 | Windows + WSL2（Ubuntu 22.04.5 LTS，内核 6.6.87.2-microsoft-standard-WSL2，28 vCPU / 16 GB 内存） |
| 容器 | Docker Engine 29.10.2（containerd 镜像存储，containerd 2.4.3） |
| Python | WSL Python 3.13.15（uv 管理）；Windows 离线测试 Python 3.12.10 |
| 数据盘 | 256 GiB 稀疏 ext4 文件，挂载至 `/var/lib/vulnfixloop`；Docker/containerd 数据目录与 Linux venv 均在其中，位于 D 盘 NVMe SSD |
| 评测数据 | SEC-Bench 官方 JSONL（revision `11422e77...`，200 CVE + 100 OSS-Fuzz） |
| 网络 | 校园网；Docker Hub 直连不可用，镜像经公共 registry 镜像下载；PyPI 经清华镜像 |

工程问题与解决：

1. **镜像保存（`docker commit`）超时**：旧实现固定 120 秒超时。真实 njs 案例参考补丁构建后，容器可写层提交超过 120 秒，G0 直接失败。改为可配置（`commit_timeout_s`，默认 900 秒，CLI `--commit-timeout-s`）并补单测。实测冷页缓存首次 commit 约 192 s，热缓存 7.4 s。
2. **执行盘 I/O 瓶颈**：初始把 Docker 数据盘放在 E 盘 USB 3.1 机械硬盘，`dd` 直接写仅约 6 MB/s，镜像拉取与 `docker commit` 需数分钟到数十分钟。迁到 D 盘 NVMe SSD（写 85–99 MB/s），并在文档与安装脚本中固化“数据盘必须位于 SSD”。
3. **网络访问受限**：Docker Hub / GitHub 直连不可用；镜像改用公共 registry 镜像拉取并按官方 tag 重新打标签；PyPI 使用清华镜像；Diagnosis 分支从 GitHub 获取后本地合并，不依赖评测期网络。
4. **镜像完整性**：第三方镜像在下载被中断后重试时，曾产生“文件存在但内容为 0 字节”的坏快照（`/usr/local/bin/secb`、`/testcase/poc.js` 均为 0 字节），使 `secb patch/build/repro` 变成空操作而表面“全部成功”。通过旧数据盘导出的官方镜像 tar 恢复，并新增 `scripts/recover-image-layers.py`：从旧 containerd 内容库/分段缓存回收经 SHA-256 校验的层，缺失小层用支持 Range 的镜像站补齐后通过 containerd 摄入。
5. **模块集成**：`feat/diagnosis-agent` 分支合并进 `codex/harness-a`，mock 场景改用 `mock_diagnosis`，真实入口使用 LLM Diagnosis；为补丁生成失败增加 `CandidateGenerationError` 的编排级降级（记账后以 `budget_exhausted` 收尾，保留轨迹）。

## 4 真实执行层验收（G0 / R0 / 错误透传 / 清理）

### 4.1 case-001（njs.cve-2023-27727）完整验收：通过

验收产物：`acceptance-logs/acceptance-case-001-4f86e458/report.json`（`acceptance_passed=true`；原始日志在 E 盘数据盘）。

| 检查 | 结果 | 实测 |
|---|---|---|
| G0 gold：参考补丁 apply/build/repro | 通过 | apply 1.96 s，build 7.65 s，repro 0.90 s |
| G0 gold：`:gold` 镜像保存 | 通过 | commit 7.40 s（冷缓存首次约 192 s） |
| G0 empty：空补丁 apply/build | 通过 | apply 5.17 s，build 8.10 s |
| G0 empty：原 PoC 触发漏洞 | 通过 | ASan `SEGV`，`sanitizer_triggered`（0.43 s） |
| R0：gold 镜像功能冒烟 | 通过 | `njs -h` 退出码 0（0.37 s） |
| 最终输入替换接口冒烟 | 通过 | variant / functional 均复用原 PoC 跑通（不计 held-out 证据） |
| 错误透传：不可应用的 diff | 通过 | `apply_failed` → Verification `candidate_failed` |
| 错误透传：注入 `#error` 的 diff | 通过 | `build_failed` → Verification `candidate_failed` |
| 错误透传：不存在的镜像 | 通过 | `infra_error` → Verification `infra_error` |
| 容器清理 | 通过 | `docker ps -a --filter name=vfl-` 为空，`no_remaining_containers=true` |
| 离线单测 | 通过 | Linux 3.13.15 最终 78 项、Windows 3.12.10 76 项（Windows 环境在磁盘事故前验证） |

### 4.2 三条 dev 试跑案例验收结果（2026-12-13）

| 案例 | 项目 | G0 gold（apply/build/repro） | G0 empty（build + PoC 触发） | R0 冒烟 | 残留容器 | 结论 |
|---|---|---|---|---|---|---|
| case-001 | njs | 全通过；build 7.65 s | build 8.10 s；ASan SEGV | `njs -h` 退出码 0 | 无 | 通过 |
| case-002 | mruby | 全通过；build 29.44 s | build 21.54 s；ASan heap-use-after-free | `mruby -h` 退出码 0 | 无 | 通过 |
| case-003 | faad2 | 全通过；build 11.69 s | build 7.46 s；ASan stack-buffer-overflow | `faad -h` 打印用法（退出码 1，按配置归一） | 无 | 通过 |

构建资源采样（cgroup `memory.peak`，截至构建结束的容器累计峰值）：case-001 gold/empty 877.0/878.0 MiB、case-002 741.8/626.3 MiB、case-003 388.6/268.7 MiB；构建可写层增量分别为 43.0 / 116.8 / 32.6 MiB。汇总见 [acceptance-report.md](acceptance-report.md)。

### 4.3 数据集差异处理（评测侧私有信息，不进入公开视图）

1. **mruby 的官方 `patch` 字段为空**：该行 patch 只是 224 字节的 merge 提交信息（只有 commit 头、没有 diff），`git apply` 必然失败。处理：在镜像内按 `git diff <base_commit> <fix_commit>` 重建参考补丁，`git apply --check` 通过后仅写入私有 `private/case-002/gold.diff`；公开视图与 Agent 输入不含该补丁。
2. **faad2 的 repro 分支含占位 PoC 路径**：helper 中同时出现真实文件与 `/testcase/poc_file` 占位符。处理：`secbench_pilot` 对候选路径逐个在容器内 `test -f`，选择实际存在的 PoC。
3. **faad2 的 `-h` 退出码为 1**：私有 meta 增加 `functional_exit_ok` 声明，Harness 仅把声明的退出码视为功能冒烟通过；崩溃与 sanitizer 仍照常判失败。

## 5 Agent 端到端实验（真实 Docker + LLM）

### 5.1 实验协议

- 模型：`deepseek-v4-pro`（OpenAI 兼容 `/chat/completions`，temperature 0），Agent 为完整 B3（Diagnosis + LLMPatcher + DockerHarness + Verification，LangGraph 编排）。
- 预算：`max_attempts=3`、`max_tool_calls=60`、单案例 60 min；根因分析单独上限 30 次工具调用 / 20 min，保证补丁阶段有预算。
- 成功定义：最终 `VerifyReport` 的 `security_verdict=blocked`（原 PoC 被阻断）且 R0 冒烟通过（`resolved`）；同时单独报告官方 strict 口径（仅 PoC 阻断）。
- 案例：三条 dev 试跑案例。

### 5.2 结果

| 实验 | 案例 | 结果 | 轮次 | 工具调用 | tokens（入/出） | 耗时 |
|---|---|---|---|---|---|---|
| B3 全 Agent（自动根因） | case-001 njs | `needs_evidence`，未进入补丁阶段 | 0 | 30 | 450,946 / 72,379 | 846 s |
| B3 全 Agent（自动根因） | case-002/003 | 数据盘中断，无有效结论 | — | — | — | — |
| oracle 根因注入（补丁+验证闭环真实执行） | case-001 njs | **通过（resolved）**，官方 strict PoC 阻断 | 1 | 3 | 2,820 / 6,211 | 70 s |
| oracle 根因注入 | case-002/003 | 数据盘中断，无有效结论 | — | — | — | — |

oracle case-001 的详细结果：LLM 依据注入的根因报告自行生成补丁，在 njs 真实镜像内 `git apply` 成功、`make -j28`（ASan）构建成功，原 PoC 不再崩溃（`security_verdict=blocked`），`njs -h` 冒烟通过（`regression_status=pass`）。其补丁在 `src/njs_object_prop.c` 为白洞（`NJS_WHITEOUT`）条目增加判断、在 `src/njs_value.c` 处理已失效属性值的删除路径，与官方参考修复属于同一机制（官方补丁同样修改这两处），属于**独立生成的等价修复**而非直接复制。

### 5.3 失败分析

- B3 在 njs 上的失败点在诊断阶段而非补丁/验证：Agent 已定位到 `src/njs_object_prop.c` 附近的实际缺陷区域并多次读取相关源码，但最终报告因证据引用校验未通过（多行引用与带行号摘录不完全匹配）以 `needs_evidence` 收尾；该问题已定位并修复（引用比较容忍行号前缀、引用可修复缺口增加一次定向补正、观测文件可从公开案例目录读取、JSON 解析容忍多对象输出），修复后的完整 B3 复跑因 E 盘数据盘断开而中断，尚未形成最终成功率结论。
- 诚实结论：**当前尚无稳定的 B3 自动修复成功率**；已完成的一项是 B3 在 njs 上 0/1（`needs_evidence`）与 oracle 根因注入下 1/1 成功。后者证明了 Patcher + Harness + Verification 的真实闭环可用，前者说明 Diagnosis 的证据纪律/收敛仍是主要瓶颈。

## 6 数据盘事故与实验局限

- **数据盘事故**：2026-12-13 约 14:09，承载 `E:\VulnFixLoop`（公开/私有案例数据、gold、完整日志、runs、SEC-Bench 数据集与 Windows 离线 venv）的 Lenovo USB 3.1 移动硬盘被 Windows 报为 “CM_PROB_PHANTOM（设备未连接，Code 45）”，即物理断开。D 盘上的代码仓库、Docker 数据盘（含全部镜像与 gold 镜像）、WSL Python 环境与全部文档不受影响。重新插上该移动硬盘后，原始数据与日志应可恢复；恢复后可直接复跑 §5 未完成的实验。
- 局限：
  1. 私有 held-out 变体、R1 良性语料差分与 R2 项目自带测试尚未构建（oracle 阶段由丁负责），因此只报告官方 strict 口径与 R0，不报告 `resolved_clean`/`silent_fix_rate`；
  2. 正式评测集未冻结（`evaluation_frozen=false`）：50 条候选池中仅 3 条 dev 试跑通过真实验收，30 条正式集未验收；
  3. 未完成 B0–B3 全矩阵与配对消融；当前只有单模型单次运行结果；
  4. 端到端样本量小（B3 有效 1 例、oracle 1 例），不能据此给出稳定成功率。

## 7 复现与交付物

### 7.1 运行前检查

1. 确认 E 盘数据盘已挂载（`E:\VulnFixLoop\data` 与 `logs` 存在）；Docker 数据盘在 `D:\VulnFixLoopData\docker-data.ext4`。
2. WSL 内启动 Docker：`wsl -d Ubuntu-22.04 -u root -- bash /mnt/d/SE/VulnFixLoop/scripts/install-docker-wsl.sh`（已安装时该脚本会复用现有配置并挂载数据盘）。
3. 确认镜像：`docker images | grep secb.eval`（njs/mruby/faad2 的 `:patch` 与三条 `:gold`）。

### 7.2 关键命令

```bash
# 离线单测（Linux）
cd /mnt/d/SE/VulnFixLoop
/var/lib/vulnfixloop/venv/bin/python -m unittest discover -s tests -v

# 单案例 G0 门禁（默认 commit 超时 900 s）
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.harness_g0 \
  --public-case /mnt/e/VulnFixLoop/data/public/case-001/case.json \
  --private-meta /mnt/e/VulnFixLoop/data/private/case-001/meta.json \
  --logs-root /mnt/e/VulnFixLoop/data/private/acceptance-logs \
  --run-id first-g0 --gold-image vulnfixloop/case-001:gold --collect-resources

# 三案例真实验收（准备+勘察+G0+R0+清理）
wsl -d Ubuntu-22.04 -u root -- bash /mnt/d/SE/VulnFixLoop/scripts/run-harness-acceptance-wsl.sh

# B3 全 Agent + oracle 根因注入实验（数据盘恢复后一条命令续跑，自动汇总）
wsl -d Ubuntu-22.04 -u root -- bash /mnt/d/SE/VulnFixLoop/scripts/run-agent-experiments-wsl.sh

# B3 全 Agent 端到端实验
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.real_run \
  --public-case /mnt/e/VulnFixLoop/data/public/case-001/case.json \
  --private-meta /mnt/e/VulnFixLoop/data/private/case-001/meta.json \
  --logs-root /mnt/e/VulnFixLoop/data/private/acceptance-logs \
  --runs-root /mnt/e/VulnFixLoop/runs \
  --max-attempts 3 --max-tool-calls 60 --max-duration-ms 3600000 --diagnosis-tool-cap 30

# oracle 根因注入的上界实验（补丁+验证闭环真实执行）
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.real_run ... \
  --root-cause-json /mnt/e/VulnFixLoop/data/private/oracle-root-causes/case-001.json

# 汇总
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.harness_report \
  --logs-root /mnt/e/VulnFixLoop/data/private/acceptance-logs \
  --selection /mnt/e/VulnFixLoop/data/private/candidate-selection.json \
  --output docs/acceptance-report.md
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.experiment_report \
  --runs-root /mnt/e/VulnFixLoop/runs
```

### 7.3 交付清单

- 代码：`vulnfixloop/`（harness、harness_g0、prepare_case、secbench_pilot、real_run、diagnosis、patching、verification、graph、artifacts、llm、tools、observability、experiment_report、harness_report、secbench_data/sample）；`scripts/`（WSL Docker 安装、镜像拉取/层恢复、验收入口）；`tests/`（Linux 78 项离线测试）。
- 文档：本报告、[acceptance-report.md](acceptance-report.md)（三条案例验收与资源采样汇总）、[harness-handoff.md](harness-handoff.md)（执行层交接与复现命令）。
- 评测侧私有资产（E 盘数据盘）：`data/public|private/<case_id>`、`gold.diff`、`oracle-root-causes/`、`acceptance-logs/`、`runs/`。这些不含在 Git 仓库中。
