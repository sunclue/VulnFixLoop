# 甲：Harness 本地实现与 G0 交接

本分支基于 `04532e6`，按 `docs/specs/harness.md` 实现执行层初版。公共契约和乙、丙、丁的模块保持现有接口。`MockHarness` 仍可用于无 Docker 联调。

## 本地布局

- 仓库：`D:\SE\VulnFixLoop`，分支 `codex/harness-a`。
- 大文件目录：`E:\VulnFixLoop\data\public`、`data\private`、`logs`（公开/私有数据与完整日志）。E 盘为 USB 3.1 移动硬盘，运行真实案例前必须确认该盘已连接并挂载（`/mnt/e/VulnFixLoop` 可读）；若盘符丢失，先恢复硬件连接再运行验收，Harness 不会回退到系统盘存放案例数据。
- Docker 数据盘：`D:\VulnFixLoopData\docker-data.ext4`（256 GiB 逻辑容量、NTFS 稀疏文件，实际占用约 28 GiB），挂载到 WSL 的 `/var/lib/vulnfixloop`。原先放在 E 盘 USB 机械硬盘上实测直接写只有约 6 MB/s，镜像解包与 `docker commit` 慢到不可用；迁移到 D 盘 NVMe SSD 后写约 85–99 MB/s。Docker 与 containerd 分别写入 `/var/lib/vulnfixloop/docker`、`/var/lib/vulnfixloop/containerd`，启动服务依赖该挂载（`RequiresMountsFor=/var/lib/vulnfixloop`，fstab 为 `noauto`，由 systemd 按需挂载）。
- Windows 离线测试环境：`E:\VulnFixLoop\.venv-win`，pip 缓存也在 E 盘。
- 对应 WSL 路径：`/mnt/e/VulnFixLoop/...`。Windows 虚拟环境不能直接在 WSL 使用；Linux 端虚拟环境在 `/var/lib/vulnfixloop/venv`，随 Docker 数据盘一起位于 ext4 镜像内。
- Windows 侧使用 `wsl -d Ubuntu-22.04 -u root -- docker version` 检查 Docker。迁移与首次挂载见 [scripts/install-docker-wsl.sh](../scripts/install-docker-wsl.sh)。

## 已实现

- `DockerHarness.load_case / check_candidate` 可直接按现有 `build_graph` 的依赖注入接口使用。
- `EnvResult`、`setup`、`apply_patch`、`build_project`、`run_input` 提供底层执行接口。每次候选创建独立容器，开发期拒绝变体和自定义私有输入；不挂载任何宿主机目录。
- 完整输出流式写入磁盘，摘要不超过 2 KB，扫描完整日志检测 ASan/MSan/UBSan。应用和构建失败短路，宿主机 exec 超时会停止容器；正常和失败路径都执行容器清理，清理失败明确上报。
- `prepare_case` 从已下载的 HF 单行 JSON、已导出的漏洞版源码准备双视图。剔除 `.git`，私有保存 gold 与原始元数据；公开 JSON 只使用白名单字段，并脱敏描述中的 CVE 和 URL。
- `build_gold_image('vulnfixloop/case-001:gold')` 仅在参考补丁应用、构建、原 PoC 验证通过后提交复用镜像。返回执行记录，不给出 `resolved` 业务判定。提交超时由 `DockerHarness(commit_timeout_s=...)`（默认 900 秒，可用 `--commit-timeout-s` 覆盖）控制；最初的硬编码 120 秒在真实构建产物上必然超时，故已改为可配置。
- `python -m vulnfixloop.harness_g0` 依次运行 gold 和空补丁，写出真实执行记录；无 Docker 时失败，不伪造 G0 通过。

## 配置与接入

离线准备需要先完成镜像勘察，拿到正确的 `work_dir`、原 PoC 路径及公开 R0 命令。准备函数不会自动声称基线已经复现；未测量时 `baseline_reproduced=None`。

```python
from pathlib import Path
from vulnfixloop.prepare_case import prepare_case
from vulnfixloop.harness import DockerHarness

# row 是 SEC-Bench 的一条原始元数据，只有离线准备侧持有。
public_case = prepare_case(
    row, 'case-001', Path('/mnt/e/VulnFixLoop/staging/repo'),
    Path('/mnt/e/VulnFixLoop/data'),
    poc_path_in_image='/testcase/poc',  # 按实际镜像替换
    baseline_reproduced=None,
    functional_checks={'smoke-help': 'actual_binary --help'},  # 勘察后配置真实命令
)
harness = DockerHarness(
    public_case,
    Path('/mnt/e/VulnFixLoop/data/private/case-001/meta.json'),
    Path('/mnt/e/VulnFixLoop/logs'), run_id='pilot-001',
)
# 注入 build_graph(harness.load_case, ..., harness.check_candidate, ...)。
```

公开检查只通过现有 `CaseInput` 交给 Agent。私有元数据和 G0 日志保留在评测侧。`functional_checks` 是受信任评测配置，命令仅在容器内执行；未配置时返回 `missing_observation`，不假装功能测试通过。

## 运行检查

离线测试：Windows Python 3.12.10 与 Linux Python 3.13.15（WSL，uv 管理）均通过全部 **72 项测试**；`git diff --check` 通过。Docker hello-world 与真实 SEC-Bench 镜像均已实际运行。单测不替代真实 G0 结果。

```powershell
& E:\VulnFixLoop\.venv-win\Scripts\python.exe -m unittest discover -s tests -v
```

```bash
cd /mnt/d/SE/VulnFixLoop
/var/lib/vulnfixloop/venv/bin/python -m unittest discover -s tests -v
```

真实 case-001（njs.cve-2023-27727）完整验收已于 2026-12-13 通过：

- G0：gold 参考补丁 `apply/build/repro` 全 `ok`，`:gold` 镜像 `docker commit` 成功；空补丁 `apply/build` 成功且原 PoC 触发 AddressSanitizer（`sanitizer_triggered`）。
- R0：gold 镜像内 `njs -h` 冒烟通过；最终输入替换接口（variant/functional）复用原 PoC 的冒烟通过（明确不计 held-out 证据）。
- 错误透传：不可应用的 diff → `apply_failed`，注入 `#error` 的 diff → `build_failed`，不存在的镜像 → `infra_error`，均正确传给 Verification 分类。
- 清理：`docker ps -a --filter name=vfl-` 为空，`no_remaining_containers=true`，`acceptance_passed=true`。
- 实测耗时（D 盘 SSD、页缓存已热）：apply 2.0 s、build 7.6 s、repro 0.9 s、gold commit 7.4 s；冷页缓存下首次 commit 约 192 s（USB-HDD 上超过 400 s 未完成）。因此 `commit_timeout_s` 默认 900 s，命令行可用 `--commit-timeout-s` 覆盖。

```bash
# 单案例 G0 门禁（默认 commit 超时 900 s）
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.harness_g0 \
  --public-case /mnt/e/VulnFixLoop/data/public/case-001/case.json \
  --private-meta /mnt/e/VulnFixLoop/data/private/case-001/meta.json \
  --logs-root /mnt/e/VulnFixLoop/data/private/acceptance-logs \
  --run-id first-g0 --gold-image vulnfixloop/case-001:gold --collect-resources
```

G0 的 gold 必须 `apply/build/repro` 全部通过，空补丁必须应用、构建成功且原 PoC 触发 sanitizer。若失败，检查对应的完整日志后排查，不计为通过。

公开视图静态审计（评测侧隔离红线，可在冻结数据前对整份数据根批量执行）：

```bash
PYTHONPATH=. /var/lib/vulnfixloop/venv/bin/python scripts/audit-public-view.py \
  --data-root /mnt/d/VulnFixLoopData/data-primary \
  --output /mnt/d/VulnFixLoopData/audit-public-view-primary.json
```

审计内容：`case.json` 只含白名单公开字段、生成工件（case.json/observations）无 CVE 编号或修复提交链接、public 目录树无 `.git`/`gold.diff`/`oracles`、`snapshot_ref` 与全部 `observation_refs` 不越出公开案例目录。本机 3 案例审计结果：`ok=true`，0 issue（见 `D:\VulnFixLoopData\audit-public-view-*.json`）。

**镜像完整性注意**：第三方 registry 镜像在下载被中断后重试时，可能出现镜像快照“文件存在但内容为 0 字节”的坏镜像（本次 njs 镜像曾出现 `/usr/local/bin/secb` 与 `/testcase/poc.js` 为 0 字节）。真实执行前必须校验关键文件非空；本次通过旧 ext4 数据盘导出的官方镜像 tar（`docker save` / `docker load`）恢复。拉取镜像后建议先做一次 `secb` 与 `/testcase` 内容检查，再运行 G0。

## 尚未验收的工作

三条 dev 试跑案例（case-001 njs、case-002 mruby、case-003 faad2）已全部通过真实 Harness 验收：G0 通过、R0 冒烟通过、gold/empty 验证正确、无残留容器；汇总见 [acceptance-report.md](acceptance-report.md)，候选清单中这三条的 `g0_status` 与 `harness_acceptance_status` 已更新为 `passed`。`evaluation_frozen` 仍为 `false`：当前只有 dev 试跑案例通过验收，正式 30 条评测集尚未冻结。

试跑中遇到并已在代码/配置侧处理的三条数据集差异：

1. **mruby 的官方 `patch` 字段是空的 merge 提交信息**（224 字节，只有 commit 头没有 diff），直接 `git apply` 必然 `unrecognized input`。已从镜像内 Git 历史按 `git diff <base_commit> <fix_merge_commit>` 重建参考补丁，仍只保存在 `private/case-002/gold.diff`，并做过 `git apply --check` 验证。
2. **faad2 的 helper `repro()` 同时出现真实 PoC 与占位符** `/testcase/poc_file`。`secbench_pilot` 现在对候选路径逐个执行 `test -f`，只接受镜像内实际存在的 PoC。
3. **部分 CLI 的 `-h` 以退出码 1 结束**（faad2）。私有 meta 增加 `functional_exit_ok`（如 `{"smoke-help": [0, 1]}`），Harness 在功能检查中仅把声明的退出码归一为通过；sanitizer 与崩溃退出码仍按原逻辑判定。

新增 `secbench_data` 从 HF 下载固定 revision 的官方 JSONL，`secbench_sample` 生成固定种子的 50 条候选池（5 项目各 10 条，计划 30 条评测、20 条备用），`secbench_pilot` 负责真实勘察、核实 HEAD、导出 Git 快照、G0 与错误透传验收，`harness_report` 汇总真实记录。候选只有逐案验收后才可进入最终冻结集，当前清单仍明确 `evaluation_frozen=false`。

三条试跑入口：`wsl -d Ubuntu-22.04 -u root -- bash /mnt/d/SE/VulnFixLoop/scripts/run-harness-acceptance-wsl.sh`。详细日志在 `E:\VulnFixLoop\data\private\acceptance-logs`；运行期间不要重复启动该脚本。

实验续跑（数据盘恢复后）：真实案例数据、gold、完整日志与 `runs/` 都在 E 盘数据盘，若该盘未挂载，验收与 Agent 实验会直接失败。重新连接后执行：

```bash
bash /mnt/d/SE/VulnFixLoop/scripts/run-agent-experiments-wsl.sh          # B3 全 Agent + oracle 根因注入，三案例
bash /mnt/d/SE/VulnFixLoop/scripts/run-agent-experiments-wsl.sh b3       # 只跑 B3（自动根因）
bash /mnt/d/SE/VulnFixLoop/scripts/run-agent-experiments-wsl.sh oracle   # 只跑 oracle 根因注入（补丁+验证闭环）
```

脚本会先检查数据目录、Docker、三个官方镜像与离线单测，再串行运行各案例，最后自动刷新 `runs/experiment-summary.md` 与 `docs/acceptance-report.md`。

实验也可以脱离移动硬盘运行在 D 盘数据副本上（推荐，避免 USB 盘再次掉线打断长实验）：

```bash
# 1) 备份（E 盘挂载后立即执行一次）
bash /mnt/d/SE/VulnFixLoop/scripts/backup-data-disk-wsl.sh

# 2) 用 D 盘副本作为数据根，日志/运行工件也写 D 盘
VFL_DATA_ROOT=/mnt/d/VulnFixLoopData/data-primary \
VFL_LOGS_ROOT=/mnt/d/VulnFixLoopData/experiment-logs \
VFL_RUNS_ROOT=/mnt/d/VulnFixLoopData/runs-b3 \
VFL_ORACLE_ROOT=/mnt/d/VulnFixLoopData/data-primary/private/oracle-root-causes \
bash /mnt/d/SE/VulnFixLoop/scripts/run-agent-experiments-wsl.sh b3
```

若案例数据丢失，可从官方镜像离线重建公开/私有目录（快照、基线 sanitizer 观测、gold），不依赖原数据盘：

```bash
PYTHONPATH=. /var/lib/vulnfixloop/venv/bin/python scripts/rebuild-case-data.py
```

重建参数（私有元数据、gold 补丁）放在 `D:\VulnFixLoopData\recovery-specs`，脚本通过 `--specs/--data-root/--work-root` 指定；重建后同样要跑 G0/验收再用于实验。

实验完成后冻结本次实际评测子集并合并汇总（避免把不同协议混成一个成功率）：

```bash
# 冻结 dev-pilot 3 案例（公开/私有目录树、gold、镜像 ID、验收状态哈希锁定）
PYTHONPATH=. /var/lib/vulnfixloop/venv/bin/python scripts/freeze-evaluation-set.py \
  --data-root /mnt/d/VulnFixLoopData/data-primary \
  --cases case-001 case-002 case-003 \
  --dataset-manifest /mnt/d/VulnFixLoopData/data-primary/private/dataset/11422e774857272b8f5460c699dca7a64046308b/manifest.json \
  --output /mnt/d/VulnFixLoopData/experiment-sets/dev-pilot-3-frozen.json

# 合并多个 runs 根目录后统一复算表格（experiment_report 读取 experiment-log.jsonl）
/var/lib/vulnfixloop/venv/bin/python -m vulnfixloop.experiment_report \
  --runs-root /mnt/d/VulnFixLoopData/runs-combined
```

注意：`scripts/run-agent-experiments-wsl.sh` 末尾只从 `$ACCEPT`（默认 `$DATA/private/acceptance-logs`，可用 `VFL_ACCEPTANCE_LOGS` 覆盖）刷新验收报告，不会用实验日志覆盖它。

资源采样由 `collect_resources=True` 开启，保存 `memory.peak / memory.events` 及 `docker inspect --size`；内存是新候选容器截至该阶段的累计峰值。底层最终输入替换接口的冒烟使用原 PoC，明确不计为 held-out 变体或 R1 差分实验。

编译超时默认 1200 秒，但公共案例预算默认 600000 毫秒，两者需要按真实 G0 耗时与组内口径校准；本分支未擅自修改公共预算。
