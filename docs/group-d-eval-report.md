# 组员 D 实验记录：SEC-Bench 两案例 × 三组 Agent

> **上游规范更新（2026-12-14 13:26，main `1b4ea2c`）**：`EXPERIMENT.md` 重新预筛后，组员 D 的主测案例调整为
> `case-gpac-01`（`gpac.cve-2021-40566`）与 `case-qpdf-01`；`case-libplist-01` 因修复后期望 `exit_code != 0` 被移出主清单，
> 原替补池整体更换（`case-liblouis-01` 不再使用）。本文 §2–§3 是旧清单下的实测记录；`qpdf-01` 的三组结果在新清单下仍然有效。
> 新清单下 `gpac-01` 的进展见 §7。

> 本文件只记录公开可复现信息；`gold.diff`、`meta.json`、`oracles/`、`runs/` 等私有评测素材不进入 Git。
> 实验日期：2026-12-13 ~ 2026-12-14。模型与网关：magpie（`http://127.0.0.1:3425/v1`）+ Command Code Go 计划。

## 1. 案例与三组配置

| 项 | 值 |
| --- | --- |
| 主案例 | `qpdf.cve-2021-36978`（qpdf，Heap-Use-After-Free，ASan） |
| 替补案例 | `liblouis.cve-2023-26768`（liblouis，Buffer Overflow，ASan） |
| 组 1 | `vfl-b3-reg`：B3 + Regression Test Agent |
| 组 2 | `vfl-b3-noreg`：B3 去掉 Regression Test Agent（保留相同静态 R0） |
| 组 3 | `agenticrepair`：AgenticRepair 多 Agent 基线（Static + Dynamic + History → Fixer/Verifier） |
| 模型 | `commandcode-plan/deepseek/deepseek-v4.1-flash`（temperature=0，reasoning_effort=high） |
| 预算 | `--max-loops 30`（VulnFixLoop）；AgenticRepair `max_steps=75` |

## 2. G0 准入与替补决策

- `qpdf.cve-2021-36978`：G0 通过（空补丁触发 sanitizer，gold 修复后 PoC 阻断且退出 0）。
- `libplist.cve-2017-5545`（D 原主案例）：**不可用** —— 官方 gold 补丁对 3 字节 PoC 直接 `return -1`（进程退出 255、无 sanitizer），
  而团队 G0 判据要求 gold 修复后退出 0，因此该实例在本判据下无法通过。
- 替补池逐项实测：`faad2.cve-2018-20194`（附带的镜像构建存在 autotools 时间戳竞态，重试可通过但无可用正常音频输入做 R0）、
  `openjpeg.cve-2016-10507`（gold 退出 1）、`njs.cve-2022-28049`（gold 退出 1）均未通过；
  最终采用 **`liblouis.cve-2023-26768`**（空补丁触发 sanitizer、gold 阻断通过）。

## 3. 结果（`pipeline_cli eval-final`，同一私有基线）

| 组 | 案例 | dev 运行状态 | 轮次 | 最终安全 | PoC 阻断 | 变体阻断 | resolved_clean | R1 良性 | 输入 tokens | 输出 tokens | 耗时 s |
| --- | --- | --- | ---: | --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| vfl-b3-reg | qpdf-01 | inconclusive（安全已阻断） | 1 | blocked | ✅ | ✅ | **True** | 2 | 130,350 | 39,430 | 501 |
| vfl-b3-reg | liblouis-01 | passed | 1 | blocked | ✅ | n/a | False | 0 | 21,690 | 7,268 | 116 |
| vfl-b3-noreg | qpdf-01 | passed | 1 | blocked | ✅ | ✅ | **True** | 2 | 180,837 | 28,399 | 361 |
| vfl-b3-noreg | liblouis-01 | passed | 2 | blocked | ✅ | n/a | False | 0 | 71,478 | 54,397 | 599 |
| agenticrepair | qpdf-01 | 自报 success | 1 | blocked | ✅ | ✅ | **True** | 2 | 4,995,913 | 105,769 | 2,860 |
| agenticrepair | liblouis-01 | 自报 failed（补丁仍阻断 PoC） | 1 | blocked | ✅ | n/a | False | 0 | 4,987,051 | 156,320 | 2,295 |

汇总（`pipeline_cli report`）：三组 `resolved` 均 100%（2/2）、`resolved_clean` 均 50%（1/2，qpdf=True、liblouis=False）、
`poc_block` 100%（2/2）、`variant_block` 100%（1/1 可评案例）、`silent_fix` 0/1、`regression` 0/1（可评案例无回归）、
`variant_na` 50%（1/2）、`regression_evaluable` 50%（1/2）。

说明：

- qpdf 阶段 0：8 条有效变体（漏洞版均崩溃、gold 均干净）+ **2 条 R1 良性语料**（仓库正常 PDF fixture），V1–V4 全部通过。
- liblouis 阶段 0：`variant_na=true`（结构变异未产出有效变体）、R1 为 0，因此 `variant_block=None`、`regression=None`，
  `resolved_clean` 恒为 False。
- `resolved_clean = poc_block ∧ variant_block is True ∧ regression is False`（缺项不伪造通过）。qpdf 三组在补齐 R1 后
  `regression=false`，故全部为 True；该指标只看最终基线，与 dev 阶段 `vfl-b3-reg` 的回归判据 `inconclusive` 相互独立。
- **R1 此前为 0 的原因与修复**：`qpdf_fuzzer` 每次运行都会打印随机 `INFO: Seed: <N>` 与 `Executed ... in X ms`，
  两次 gold 运行快照不一致 → 被稳定性校验判为 `unstable_inputs`，`benign_count=0`。在 `oracle.normalize_output`
  增加 Seed 与耗时归一化（并补单测）后，2 条正常 PDF fixture 稳定收录，`benign_count=2`、V4 通过。
- `vfl-b3-reg` 的 qpdf 运行：安全已阻断，但公开回归规则只覆盖版本行为，根因 `preserve` 中 ASCII85 语义缺少公开断言，
  dev 回归判定为 `inconclusive`。这属于公开回归规则设计不足，不是补丁安全问题。

## 4. 运行环境问题与修复（建议合入 main / 记录在案）

1. **`docker commit` 超时硬编码 120s**：qpdf/liblouis 镜像约 4GB，冷缓存提交需数分钟，`prepare-oracles` 会直接失败。
   本 PR 将 `SecBenchDockerHarness.commit_image` 的超时改为可配置 `commit_timeout_s`（默认 900s）。
2. **liblouis 镜像 autotools 时间戳竞态**：`/src/build.sh` 在 `autogen.sh` 后立即 `./configure` 时偶发
   `configure: error: newly created file is older than distributed files!`。
   本地派生镜像 `secb-fixed:case-liblouis-01`（仅 `./configure` 前加 `sleep 2`，不改源码）后通过；该问题在 faad2 镜像也会出现，重试可过。
3. **PoC 路径解析**：main 的 `parse_repro_from_secb_sh` 会把 repro 命令里第一个 `/testcase/` 路径（构建产物 driver）当成 PoC；
   真实 PoC 是第二个路径 `/testcase/poc-API-6223f21-lou_logFile-BO`，本地已修正 `poc_path_in_image`。
4. **AgenticRepair 网络**：容器内 CodeQL 下载改 `https://ghproxy.net/...` 镜像；容器 pip 使用清华镜像
   （通过 `docker.run_kwargs.environment` 传入 `PIP_INDEX_URL`），HF 数据集经 `HF_ENDPOINT=https://hf-mirror.com` 加载。
5. **libFuzzer 输出噪声导致 R1 良性语料无法稳定收录**：`qpdf_fuzzer` 每次运行输出随机 `INFO: Seed: <N>` 与
   `Executed ... in X ms`，使 2 次 gold 运行快照不一致而被判 `unstable_inputs`（`benign_count=0`、`regression_evaluable=false`）。
   本 PR 在 `oracle.normalize_output` 增加 Seed 与耗时归一化（并补单测）；配合仓库正常 PDF fixture 后 qpdf 的
   `benign_count=2`、V4 通过，`resolved_clean` 才可计算。

## 5. 复现命令（单案例）

```bash
# 环境：WSL2 Ubuntu 22.04 + Docker；仓库放在 WSL 原生路径（如 ~/vulnfixloop）
.venv/bin/python -m vulnfixloop.pipeline_cli g0 \
  --case-dir data/public/<case_id> --private-dir data/private/<case_id> --output runs/g0/<case_id>
.venv/bin/python -m vulnfixloop.pipeline_cli prepare-oracles \
  --case-dir data/public/<case_id> --private-dir data/private/<case_id> --no-llm-fallback

# 组 1（regression）
.venv/bin/python -m vulnfixloop --mode live \
  --case-dir data/public/<case_id> --private-dir data/private/<case_id> \
  --profile b3 --max-loops 30 \
  --dev-smoke-cmd 'version=./qpdf/build/qpdf --version' \
  --regression-adapter 'qpdf-version=bash -c "exec ./qpdf/build/qpdf --version"' \
  --output runs/raw/vfl-b3-reg/<case_id>

# 组 2（无 regression，使用 data/public_noreg/<case_id>）
.venv/bin/python -m vulnfixloop --mode live \
  --case-dir data/public_noreg/<case_id> --private-dir data/private/<case_id> \
  --profile b3 --max-loops 30 \
  --dev-smoke-cmd 'version=./qpdf/build/qpdf --version' --output runs/raw/vfl-b3-noreg/<case_id>

# 组 3（AgenticRepair，详见 EXPERIMENT.md §3.3）
cd ~/agenticrepair && HF_ENDPOINT=https://hf-mirror.com .venv/bin/smolagent secb-run --config config_<case>.toml

# 统一最终评测
.venv/bin/python -m vulnfixloop.pipeline_cli eval-final \
  --run-dir runs/eval/<group>/<case_id> \
  --case-dir data/public/<case_id> --private-dir data/private/<case_id> \
  --variant-repeats 3 --benign-repeats 2
```

## 6. 交付物位置

- 私有评测工件（`runs/eval/`、`oracles/`、`data/private/`、AgenticRepair 轨迹与补丁）仅保存在评测机本地，
  不进入 Git；组员 D 已打包到评测机 `D:\VulnFixLoopData\delivery-D-*` 供组长合并。

## 7. 上游规范更新后（2026-12-14）的 D 任务进展

- 主案例改为 `case-gpac-01`（`gpac.cve-2021-40566`）+ `case-qpdf-01`；`qpdf-01` 三组结果见 §3，可直接复用。
- `gpac-01` 零 LLM 准入：镜像已拉取，公开/私有双视图已生成并通过 `verify_public_view_isolation`（返回 `[]`），
  **G0 已通过**（空补丁 `sanitizer_triggered`，`gold.diff` 判 `blocked`）；**阶段 0 oracle 已完成**：
  8 条有效变体 + 1 条 R1 良性语料（`mut_v005`），`variant_na=false`、`regression_evaluable=true`，V1–V4 全部通过；
  公开 R0（正常 MP4）与 smoke（`./bin/gcc/MP4Box -h`）已配置并实测通过。**三组 Agent 实验待跑**（受模型额度限制）。
- 上游另有未合并分支 `fix/expected-repro-exit`（为 `exit_code != 0` 的实例放宽 repro 判据），与 gpac/qpdf 的 `exit_code=0` 无冲突。
- 模型额度：Command Code Go 计划周窗口已用约 93%（约 46 小时后重置），三组完整实验（尤其 AgenticRepair）需组长确认额度或等待重置。
- 说明：`case-liblouis-01` 的三组结果（§3 后半）属于旧清单；`resolved_clean=False` 的原因为 `variant_na=true` 且无 R1。
