# 甲：本机 Docker / Harness 真实验收

运行环境：WSL Ubuntu 22.04，Python 3.13.15，Docker Engine；Docker/containerd 数据盘与 Linux 虚拟环境位于 D 盘 SSD 的 ext4 稀疏文件（挂载到 `/var/lib/vulnfixloop`），公开/私有数据与完整日志位于 E 盘数据盘。

> 说明：本文件由 `python -m vulnfixloop.harness_report` 在 2026-12-13 数据盘断开前生成；原始验收日志与 `report.json` 位于 `E:\VulnFixLoop\data\private\acceptance-logs`，数据盘重新连接后可直接回溯。

原始元数据、PoC、gold 和完整日志仅保存在 `E:\VulnFixLoop\data\private`。本文仅汇总实测状态，不含私有输入。

| 案例 | 项目 | G0 | R0 | 错误透传 | 清理 |
|---|---|---|---|---|---|
| case-001 | njs | 通过 | ok | 通过 | 通过 |
| case-002 | mruby | 通过 | ok | 未执行 | 通过 |
| case-003 | faad2 | 通过 | ok | 未执行 | 通过 |

G0 通过要求：参考补丁 apply/build/repro 全通过，空补丁编译成功且原 PoC 触发 sanitizer。错误透传检查包括 apply 失败、编译失败和不存在的镜像，并实际交给 Verification 分类。

| 案例 | 对照 | 构建秒数 | 构建后容器内存峰值 MiB | 构建可写层增量 MiB |
|---|---|---:|---:|---:|
| case-001 | gold | 7.65 | 877.0 | 43.0 |
| case-001 | empty | 8.10 | 878.0 | 43.0 |
| case-002 | gold | 29.44 | 741.8 | 116.8 |
| case-002 | empty | 21.54 | 626.3 | 116.8 |
| case-003 | gold | 11.69 | 388.6 | 32.6 |
| case-003 | empty | 7.46 | 268.7 | 32.6 |

内存来自容器 cgroup 的 `memory.peak`，是截至构建结束的容器累计峰值，包含准备阶段；磁盘增量来自 build 前后 `docker inspect --size` 的 `SizeRw` 差值。N/A 表示没有测得，不用估计值填充。

候选池 50 条，计划评测 30 条；当前冻结状态为 `False`。尚未验收的候选不计为可评测，3 条试跑也不代表 30 条正式实验完成。

本报告验收甲的确定性执行层；B0–B3 模型实验、私有变体生成/配对过滤与 R1 差分裁判属于其他流水线模块，不用本报告替代。

安装和存储配置参考：[Docker Ubuntu 安装](https://docs.docker.com/engine/install/ubuntu/)、[Docker/containerd 数据目录](https://docs.docker.com/engine/daemon/#daemon-data-directory)。
