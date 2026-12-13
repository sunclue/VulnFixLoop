# 软件安全大作业：VulnFixLoop 自动化漏洞修复 Agent —— 真实执行层与端到端实验报告

> 作者：成宗刚（甲 / Harness 模块负责人）　日期：2026-12-13
> 仓库：`D:\SE\VulnFixLoop`（分支 `codex/harness-a`）　评测数据：SEC-Bench
> 报告数据均来自本机真实 Docker 执行与评测侧归档，未用模拟结果冒充真实结果。文中涉及原始日志与私有补丁的位置在 E 盘数据盘，见第 6 节的数据盘说明。

## 摘要

VulnFixLoop 是一个基于 LangGraph 的自动化漏洞修复 Agent：从公开漏洞描述与源码快照出发，由 Diagnosis 定位根因，Patcher 生成候选补丁，Harness 在真实构建环境中执行“打补丁 → 编译 → 原 PoC 复现”，Verification 依据客观执行记录判定安全与回归结论，失败时按原因回退到根因或补丁阶段迭代，直至修复成功或预算耗尽。评测采用 SEC-Bench 官方镜像与元数据。

本人负责 Harness（真实执行层）与实验环境：完成 WSL2 + Docker 隔离容器执行、案例公开/私有双视图、G0 验收门禁、资源采样与清理、离线准备与验收脚本；集成 Diagnosis 分支并搭建真实案例的 Agent 端到端入口与实验汇总。主要结果：三条 dev 试跑案例（njs / mruby / faad2）**全部通过真实 Harness 验收（3/3）**；oracle 根因注入下，LLM Patcher 在 3 个案例中 2 个一轮生成补丁并通过真实 Docker 验证（PoC 阻断、冒烟通过、无回归），完整闭环可运行；标准预算的纯 Agent 闭环（B3）三案例均在诊断阶段以 `needs_evidence` 收尾（0/3），暴露出诊断阶段的证据充分性是当前自动化瓶颈。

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
| 公开视图静态审计 | 通过 | 3 案例 `ok=true`、0 issue（451/618/231 个公开文件；无 CVE/修复提交泄露、无 gold/oracles/.git、引用不越界） |
| 离线单测 | 通过 | Linux 3.13.15 与 Windows 3.12.10 各 84 项 |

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
- 案例：三条 dev 试跑案例；数据使用 D 盘副本 `D:\VulnFixLoopData\data-primary`（与 E 盘原始数据 MD5 一致），全部执行真实镜像构建与容器验证。
- 评测集冻结：本次实验实际使用的 3 条 dev 案例已冻结为 `D:\VulnFixLoopData\experiment-sets\dev-pilot-3-frozen.json`（`frozen=true`，记录 public/private 目录树 SHA-256、gold SHA-256、镜像 ID、验收状态与冻结时间，数据集 revision 固定 `11422e77…`）。SEC-Bench 30 条正式评测集仍为 `evaluation_frozen=false`，本清单不替代正式集。
- 报告口径：先分别给出标准预算 B3、预算敏感性 B3-large 与 oracle 上界三组结果，再在 §5.5 给出合并工件，避免把不同协议混成一个“成功率”。

### 5.2 结果

**B3 全 Agent（自动根因 + 补丁 + 验证闭环，标准预算）**

| 案例 | 状态 | 轮次 | 工具调用 | tokens（入/出） | 耗时 |
|---|---|---:|---:|---|---:|
| case-001 njs | `needs_evidence`（未进入补丁阶段） | 0 | 30 | 507,687 / 73,526 | 821 s |
| case-002 mruby | `needs_evidence`（未进入补丁阶段） | 0 | 22 | 220,318 / 31,050 | 706 s |
| case-003 faad2 | `needs_evidence`（未进入补丁阶段） | 0 | 10 | 104,485 / 14,371 | 229 s |
| **汇总** | **0/3 resolved** | 0 | — | 832,490 / 118,947 | — |

**oracle 根因注入上界（补丁 + 验证闭环真实执行）**

| 案例 | 状态 | 轮次 | 工具调用 | tokens（入/出） | 耗时 | 关键结果 |
|---|---|---:|---:|---|---:|---|
| case-001 njs | **passed** | 1 | 3 | 2,820 / 10,418 | 111 s | PoC 阻断、R0 通过、patch `c43af8ef…` |
| case-002 mruby | `budget_exhausted` | 3 | 12 | 14,021 / 34,692 | 419 s | 3 次均可构建但 PoC 仍崩，`candidate_failed` |
| case-003 faad2 | **passed** | 1 | 2 | 2,213 / 7,286 | 85 s | PoC 阻断、R0 通过、patch `1937ffd7…` |
| **汇总** | **2/3 resolved（0.667）** | 1.67 | — | 19,054 / 52,396 | — | 官方 strict PoC 阻断 2/3 |

### 5.3 结果分析

- **oracle case-001（njs）**：LLM 依据根因报告自行生成补丁：`src/njs_object_prop.c` 在 hash/shared_hash 命中白洞条目（`NJS_WHITEOUT`）时继续查找、`src/njs_value.c` 删除时对失效值回退 `undefined`。该补丁与官方参考修复属于同一机制、同两个文件，但为独立生成；真实镜像内 `git apply` 成功、`make -j28`（ASan）构建成功、原 PoC 不再崩溃、`njs -h` 冒烟通过。两次独立运行（E 盘数据一次、D 盘副本一次）产生**完全相同的 patch_id**（`c43af8ef…`），说明 temperature 0 下该路径可复现。
- **oracle case-003（faad2）**：LLM 生成的补丁为 `rt = calc_sbr_tables(...); if (rt > 0) result = rt;`，与官方 `result += calc_sbr_tables(...)` 都属于“不再丢弃 SBR 表回退错误码”的修复；真实构建后原 PoC 被阻断、冒烟通过。
- **oracle case-002（mruby）失败**：官方修复要求在 `src/vm.c` 中 13 个可能触发 `mrb_realloc` 的位置重新取 `mrb->c->ci`。注入的 oracle 根因只点名了 3 处；Patcher 忠实按报告生成补丁（attempt-01/02 均为这 3 处刷新，方向与官方前三个 hunk 一致；attempt-03 改为宏级 `regs` 刷新），3 次构建均成功但原 PoC 仍触发 ASan heap-use-after-free，最终 `candidate_failed`。这说明**根因描述的完整性直接决定补丁完备性**，也验证了 Harness/Verification 能正确识别“编译通过但漏洞未修复”的候选。
- **B3 全 Agent 的失败点在诊断阶段而非补丁/验证**：三个案例均以 `needs_evidence` 收尾，没有生成候选补丁。逐案原因：
  - njs：用满 30 次工具调用预算后仍有真实证据缺口——无法从公开证据确认触发 PoC 的属性描述符路径、以及是否还有其他调用点把 `NJS_PROP_PTR_UNSET` 赋给 getter/需要同样防护；其报告已经定位到 `NJS_PROP_PTR_UNSET`/`njs_object_property` 机制，方向接近真实根因。
  - mruby：22 次工具调用后，复核要求的“修改位置上的直接证据”始终无法满足，按证据纪律收尾。
  - faad2：10 次工具调用后仍存在引用文字与可见摘录不一致的问题，一次定向补正后仍未通过。
- 本轮 B3 使用的是已修复“引用行号前缀、观测文件读取、JSON 容错、引用补正轮次”等问题的代码（离线 79 项测试通过），因此上述失败不是格式鲁棒性问题，而是**证据充分性/收敛策略**问题：当前 Diagnosis 在公开证据不足时严格选择 `needs_evidence` 而不是降低证据标准，这是设计取舍，但导致真实案例上的自动修复成功率为 0。
- **诚实结论**：标准预算下 B3 自动修复成功率 **0/3**（全部在诊断阶段止步）；oracle 根因注入下 **2/3**，证明 Patcher + Harness + Verification 的真实闭环可用，主要瓶颈在 Diagnosis。作为预算敏感性对照，另以 45 次工具调用上限对 njs 复跑（B3-large）并单独记录其结果。

### 5.4 预算敏感性对照（B3-large，njs）

以 `--diagnosis-tool-cap 45`、单案例 90 min 预算对 case-001 复跑（运行 `b3large-case-001-20261213-150549`）：

| 配置 | 状态 | 工具调用 | tokens（入/出） | 耗时 |
|---|---|---:|---|---:|
| 标准预算（诊断上限 30 次调用） | `needs_evidence` | 30（用满） | 507,687 / 73,526 | 821 s |
| 大预算（诊断上限 45 次调用） | `needs_evidence` | 9（未用满） | 59,623 / 13,975 | 235 s |

结论：**诊断预算不是 B3 的瓶颈**。大预算下模型仅用 9 次调用即被复核驳回（复核指出其草案把修复点归到 `njs_vm_invoke`，与 ASan 栈中的 `njs_function_call2` 路径不符，且 preserve 引用不支持结论），随后以证据不足收尾。主要限制是模型假设质量与证据充分性，而非工具配额。

### 5.5 汇总工件与可复现说明

- 合并汇总（3 条 B3 + 1 条 B3-large + 3 条 oracle，共 7 次真实运行）：`D:\VulnFixLoopData\runs-combined\experiment-summary.md`；其中 oracle 子集 2/3 resolved，B3 子集 0/3，B3-large 0/1。
- 单次运行工件：`runs-b3/`、`runs-b3large/`、`runs-oracle/` 下每个 run 目录（`case.json`、`root_cause.json`、`attempt-*/patch.diff`、`execution.json`、`verify.json`、`trajectory.jsonl`、`summary.json`）；追加式实验日志为各根目录下 `experiment-log.jsonl`。
- 冻结清单与哈希可用于核对“报告中的数字是否来自同一份数据”；`experiment_report` 可离线复算全部表格。

## 6 数据盘事故、恢复与实验局限

- **事故**：2026-12-13 约 14:09，承载 `E:\VulnFixLoop`（公开/私有案例数据、gold、完整日志、runs、SEC-Bench 数据集与 Windows 离线 venv）的 Lenovo USB 3.1 移动硬盘静默掉线：Windows 报 `CM_PROB_PHANTOM（设备未连接，Code 45）`，USB 总线上不再枚举，PnP/磁盘日志中没有移除或错误事件，判定为物理层掉线（USB-SATA 桥/线缆/供电），而非文件系统或驱动问题。
- **恢复**：14:33 重新插好硬盘后 E 盘恢复、数据完整：`case.json`、`gold.diff`、`candidate-selection.json` 与掉线前 D 盘副本的 MD5 完全一致，验收 `report.json` 全部在位，顺序读 200 MiB 正常。恢复后立即把 `data/`（42 MB，3102 个文件）与 `runs/` 备份到 `D:\VulnFixLoopData\{data-primary,runs-original}`；§5 的端到端实验全部改从 D 盘副本运行（`VFL_DATA_ROOT` 等环境变量覆盖），不再依赖移动硬盘。
- **兜底**：新增 `scripts/rebuild-case-data.py`，数据盘不可用时可从官方镜像离线重建公开/私有案例数据（git-archive 源码快照、基线 sanitizer 观测、gold 补丁）；本机已在 `D:\VulnFixLoopData\recovered-data` 重建三案例，其中 case-001 通过 G0 验证。新增 `scripts/backup-data-disk-wsl.sh` 用于数据盘备份。
- 局限：
  1. 私有 held-out 变体、R1 良性语料差分与 R2 项目自带测试尚未构建（oracle 阶段由丁负责），因此只报告官方 strict 口径与 R0，不报告 `resolved_clean`/`silent_fix_rate`；
  2. 正式评测集未冻结（`evaluation_frozen=false`）：50 条候选池中仅 3 条 dev 试跑通过真实验收，30 条正式集未验收；
  3. 未完成 B0–B3 全矩阵与配对消融；当前只有单模型单次运行结果；
  4. 端到端样本量小（B3 3 例、oracle 3 例），不能据此给出统计显著的成功率。

## 7 复现与交付物

### 7.1 运行前检查

1. Docker 数据盘在 `D:\VulnFixLoopData\docker-data.ext4`；WSL 内启动：`wsl -d Ubuntu-22.04 -u root -- bash /mnt/d/SE/VulnFixLoop/scripts/install-docker-wsl.sh`（已安装时复用现有配置并挂载数据盘）。
2. 确认镜像：`docker images | grep secb.eval`（njs/mruby/faad2 的 `:patch` 与三条 `:gold`）。
3. 案例数据优先级：D 盘备份 `D:\VulnFixLoopData\data-primary`（推荐，掉盘不影响实验）→ E 盘原始 `E:\VulnFixLoop\data` → 必要时用 `scripts/rebuild-case-data.py` 从镜像离线重建。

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

# 数据盘备份（E 盘可用时执行一次）
wsl -d Ubuntu-22.04 -u root -- bash /mnt/d/SE/VulnFixLoop/scripts/backup-data-disk-wsl.sh

# B3 全 Agent / oracle 根因注入实验：从 D 盘数据副本运行（推荐）
VFL_DATA_ROOT=/mnt/d/VulnFixLoopData/data-primary \
VFL_LOGS_ROOT=/mnt/d/VulnFixLoopData/experiment-logs \
VFL_RUNS_ROOT=/mnt/d/VulnFixLoopData/runs-b3 \
VFL_ORACLE_ROOT=/mnt/d/VulnFixLoopData/data-primary/private/oracle-root-causes \
bash /mnt/d/SE/VulnFixLoop/scripts/run-agent-experiments-wsl.sh b3

# 单次 B3 / oracle（等价底层命令）
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.real_run \
  --public-case <data>/public/case-001/case.json --private-meta <data>/private/case-001/meta.json \
  --logs-root <logs> --runs-root <runs> \
  --max-attempts 3 --max-tool-calls 60 --max-duration-ms 3600000 --diagnosis-tool-cap 30
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.real_run ... \
  --root-cause-json <data>/private/oracle-root-causes/case-001.json

# 数据盘不可用时从官方镜像重建案例数据
PYTHONPATH=. /var/lib/vulnfixloop/venv/bin/python scripts/rebuild-case-data.py \
  --specs /mnt/d/VulnFixLoopData/recovery-specs \
  --data-root /mnt/d/VulnFixLoopData/recovered-data

# 公开视图隔离静态审计（冻结/批跑前的红线检查）
PYTHONPATH=. /var/lib/vulnfixloop/venv/bin/python scripts/audit-public-view.py \
  --data-root /mnt/d/VulnFixLoopData/data-primary \
  --output /mnt/d/VulnFixLoopData/audit-public-view-primary.json

# 冻结本次实验使用的 dev-pilot 评测子集（哈希锁定）
PYTHONPATH=. /var/lib/vulnfixloop/venv/bin/python scripts/freeze-evaluation-set.py \
  --data-root /mnt/d/VulnFixLoopData/data-primary \
  --cases case-001 case-002 case-003 \
  --dataset-manifest /mnt/d/VulnFixLoopData/data-primary/private/dataset/11422e774857272b8f5460c699dca7a64046308b/manifest.json \
  --output /mnt/d/VulnFixLoopData/experiment-sets/dev-pilot-3-frozen.json

# 汇总
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.harness_report \
  --logs-root /mnt/e/VulnFixLoop/data/private/acceptance-logs \
  --selection /mnt/e/VulnFixLoop/data/private/candidate-selection.json \
  --output docs/acceptance-report.md
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.experiment_report \
  --runs-root /mnt/d/VulnFixLoopData/runs-b3
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.experiment_report \
  --runs-root /mnt/d/VulnFixLoopData/runs-oracle
```

### 7.3 交付清单

- 代码：`vulnfixloop/`（harness、harness_g0、prepare_case、secbench_pilot、real_run、diagnosis、patching、verification、graph、artifacts、llm、tools、observability、experiment_report、harness_report、freeze_set、audit、secbench_data/sample）；`scripts/`（WSL Docker 安装、镜像拉取/层恢复、验收、实验运行、数据盘备份、案例离线重建、公开视图审计、评测子集冻结）；`tests/`（Linux 3.13.15 与 Windows 3.12.10 各 84 项离线测试）。
- 文档：本报告、[acceptance-report.md](acceptance-report.md)（三条案例验收与资源采样汇总）、[harness-handoff.md](harness-handoff.md)（执行层交接与复现命令）。
- 评测侧私有资产：E 盘 `E:\VulnFixLoop\data`（原始）；D 盘 `D:\VulnFixLoopData\{data-primary,runs-original,runs-b3,runs-b3large,runs-oracle,runs-combined,experiment-logs,experiment-sets,recovered-data}`（备份、实验工件、冻结清单与重建数据）。这些不含在 Git 仓库中。
