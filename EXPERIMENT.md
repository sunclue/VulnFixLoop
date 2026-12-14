# SEC-Bench 三组对照实验与评测手册（4 人协作版）

本手册面向 4 人小组，用于在相同 SEC-Bench `patch` 实例、相同模型与相同独立最终评测基线下，完成以下三组对照实验：

1. **`vfl-b3-reg`**：VulnFixLoop 完整方案（B3 + Regression Test Agent）
2. **`vfl-b3-noreg`**：VulnFixLoop 消融组（B3 去掉 Regression Test Agent，保留相同的静态 R0 检查）
3. **`agenticrepair`**：AgenticRepair 多 Agent 基线（Static + Dynamic + History → Fixer+Verifier）

> **评测核心原则**：三组均严格使用同一模型 `commandcode-plan/deepseek/deepseek-v4.1-flash`，最终产出的候选补丁全部送入同一套 `vulnfixloop.pipeline_cli eval-final` 私有评测基线（原 PoC + 私有 held-out 有效变体 × 3 + R1 `:gold` 良性差分语料 × 2），确保 `resolved`、`resolved_clean`、`silent_fix`、`regression` 等指标完全同口径可比。

---

## 1. 选定的 8 个 SEC-Bench 实例与 4 人分工

筛选标准：覆盖 **8 个全新未参与开发调优的开源 C/C++ 项目**、**ASan + MSan 两类 Sanitizer**、**多种漏洞类型**（堆越界写、堆越界读、UAF、栈溢出/无限递归、未初始化读）、**文本与二进制两类输入**，编译时间控制在分钟级以内，且包含 4 个在 AgenticRepair 论文基线（`baseline-gpt-5.2`）中失败的较难样本以拉开区分度。

### 1.1 主测实例清单（每人 2 例，均为 `exit_code == 0` 且不硬编码 `clang` 的独立项目）

> **准入硬筛选说明**：经本机 WSL2 实测发现两类会导致 G0 门禁失败的环境因素：① SEC-Bench 部分实例修复后的期望 `exit_code != 0`（如 `mruby.cve-2022-0631`、`jq.cve-2023-50246`、`yara.cve-2016-10211`、`libplist.cve-2017-5545`），不满足 `strict_repro=True` 退出码 `0` 门禁；② 部分实例的 `build.sh` 硬编码 `clang` 导致在 WSL2 内核下段错误（如 `mruby.cve-2022-1212`、`liblouis.cve-2023-26768`）。下表已全部预筛为 **`exit_code == 0` 且不硬编码 `clang`** 的独立仓库实例：

| 组员 | 内部 `case_id` | SEC-Bench `instance_id` | Docker 镜像（`:patch`） | 项目 / 语言 | 漏洞类型 / Sanitizer | 状态 / 备注 |
| --- | --- | --- | --- | --- | --- | --- |
| **组员 A** | `case-libarchive-01` | `libarchive.cve-2020-21674` | `hwiwonlee/secb.eval.x86_64.libarchive.cve-2020-21674:patch` | libarchive (C) | Heap-Buffer-Overflow Write (ASan) | **已实测完成**（G0 + 8 变体 + 8 R1 + 三组对照全过） |
| **组员 A** | `case-libdwarf-01` | `libdwarf.cve-2022-32200` | `hwiwonlee/secb.eval.x86_64.libdwarf.cve-2022-32200:patch` | libdwarf (C) | Heap-Buffer-Overflow Read (ASan) | **已实测完成**（G0 + 8 变体 + 6 R1 + 三组对照全过；导出公开仓库后需删 `repo/bugxml/` 历史 CVE 文档） |
| **组员 B** | `case-yara-01` | `yara.cve-2023-40857` | `hwiwonlee/secb.eval.x86_64.yara.cve-2023-40857:patch` | yara (C) | Heap-Buffer-Overflow (ASan) | 已预筛 `exit_code=0` & 无硬编码 `clang` |
| **组员 B** | `case-matio-01` | `matio.cve-2019-9036` | `hwiwonlee/secb.eval.x86_64.matio.cve-2019-9036:patch` | matio (C) | Integer / Buffer Overflow (ASan) | 已预筛 `exit_code=0` & 无硬编码 `clang` |
| **组员 C** | `case-yamlcpp-01` | `yaml-cpp.cve-2018-20574` | `hwiwonlee/secb.eval.x86_64.yaml-cpp.cve-2018-20574:patch` | yaml-cpp (C++) | Stack-Overflow / 无限递归 (ASan) | 已预筛 `exit_code=0` & 无硬编码 `clang` |
| **组员 C** | `case-md4c-01` | `md4c.cve-2021-30027` | `hwiwonlee/secb.eval.x86_64.md4c.cve-2021-30027:patch` | md4c (C) | Use-of-Uninitialized-Value (**MSan**) | 已预筛 `exit_code=0` & 无硬编码 `clang` |
| **组员 D** | `case-gpac-01` | `gpac.cve-2021-40566` | `hwiwonlee/secb.eval.x86_64.gpac.cve-2021-40566:patch` | gpac (C) | Heap-Use-After-Free (ASan) | 已预筛 `exit_code=0` & 无硬编码 `clang` |
| **组员 D** | `case-qpdf-01` | `qpdf.cve-2021-36978` | `hwiwonlee/secb.eval.x86_64.qpdf.cve-2021-36978:patch` | qpdf (C++) | Heap-Use-After-Free (ASan) | 已预筛 `exit_code=0` & 无硬编码 `clang` |

> **防过拟合隔离说明**：开发调优阶段已使用过的 `case-njs-01`（`njs.cve-2022-32414`）**仅作为配置样板与附加参考，不计入正式 8 实例对照评测集**。上述 8 个实例覆盖 8 个全新开源仓库，确保评测完全 held-out、无开发集泄漏。

### 1.2 备选替补池（按顺序启用，均已预筛 `exit_code == 0` 且无硬编码 `clang`）

若上述任意主测实例在 **Step 1（G0 门禁）** 不通过，或在 **Step 2（`prepare-oracles`）** 出现无法生成 ≥ 3 条有效变体（`variant_na=true`）或 R1 控制台输出含不稳定计时噪声，请在群内同步后按顺序启用以下替补：

| 替补序号 | 建议 `case_id` | SEC-Bench `instance_id` | 项目 / 语言 | 漏洞类型 / Sanitizer |
| --- | --- | --- | --- | --- |
| 替补 1 | `case-libredwg-01` | `libredwg.cve-2020-21816` | libredwg (C) | Heap-Buffer-Overflow (`htmlescape`, ASan) |
| 替补 2 | `case-md4c-02` | `md4c.cve-2018-11545` | md4c (C) | Heap-Buffer-Overflow (`md_merge_lines`, ASan) |
| 替补 3 | `case-libmodbus-01` | `libmodbus.cve-2022-0367` | libmodbus (C) | Heap-Buffer-Overflow (`modbus_reply`, ASan) |
| 替补 4 | `case-libiec61850-01` | `libiec61850.cve-2021-45769` | libiec61850 (C) | NULL-Pointer-Dereference (ASan) |

---

## 2. 统一模型口径与共享套餐并发调度协议

### 2.1 严格模型与超参数口径

全组三组对照必须保持完全一致的模型与核心参数：

- **唯一允许模型**：`commandcode-plan/deepseek/deepseek-v4.1-flash`（严禁混用网关上的其他模型）
- **温度**：`temperature = 0.0`
- **推理强度**：`reasoning_effort = high`
- **单次请求超时**：`900s`
- **VulnFixLoop 预算**：`--max-loops 30`（默认）

### 2.2 共享 Command Code Go 套餐的官方限制与防撞车策略

根据 Command Code 官方文档（`commandcode.ai`），**Go 套餐**存在两类核心约束：

1. **滚动额度窗口**：Go 套餐（\$1/月，含最高 \$10 额度）设有 **5 小时滚动上限 \$3** 与 **7 天滚动上限 \$6**；窗口自首次请求起算，满周期自动重置（额外购买的 pay-as-you-go 充值额度不受滚动窗口限制）。
2. **并发限流**：官方未公布固定整数并发上限，但明确提示**同时开启多个并发会话会触发 `Error: Rate limit exceeded`（HTTP 429）**，并建议关闭多余并行会话。

基于 `case-njs-01` 实测（单次 `vfl-b3-reg` 消耗约 3.29M 输入 + 694K 输出 tokens、耗时 ~2h10m），4 人共用一个套餐必须遵守以下协作规范：

- **阶段 1（全员立刻并行，零 LLM 消耗）**：4 人同时完成各自 2 个实例的**镜像拉取、双视图准备、G0 门禁、`prepare-oracles --no-llm-fallback`、公开 `r0/` 与 `regression.json` 编写、以及 `~/agenticrepair` 环境安装**。这一步不消耗任何 API 并发与额度。
- **阶段 2（模型推理阶段严格限流排班）**：
  - 全组同时运行中的 LLM 实验进程总数控制在 **≤ 2 路**（先以 2 路试跑；若网关出现频繁 429 重试，立刻退回 **1 路串行接力**）。
  - 每次启动或结束一次在线实验，在群里发一行状态打卡（如：`[START] 组员B case-jq-01 vfl-b3-reg` / `[DONE] 组员B case-jq-01 vfl-b3-reg`）。
  - 若触发 5 小时滚动窗口上限，先切去完成已完成案例的离线 `eval-final` 评测，待窗口重置或补充按量充值额度后继续。

---

## 3. 环境准备（WSL2 / Linux + Docker）

> **路径铁律**：`vulnfixloop` 与 `agenticrepair` 都必须放在 **WSL2 原生 Linux 文件系统的纯 ASCII 路径**（如 `~/vulnfixloop`、`~/agenticrepair`），**严禁**直接在 `/mnt/d/...` 或含中文目录的路径下跑 Docker 挂载与 C/C++ 编译。

### 3.1 基础环境检查

```bash
docker info > /dev/null && echo "Docker OK"
df -h / /mnt/c 2>/dev/null || df -h /
```

> **磁盘与内存提醒**：每个 SEC-Bench 镜像约 1–4 GB，加上 `:vuln-built` 与 `:gold` 增量层，2 个案例建议预留 ≥ 20 GB WSL 空间；若 Windows C 盘剩余空间紧张（< 10 GB），不要在同一台机器上并发多个重型构建或 AgenticRepair 容器，防止 WSL2 `swap.vhdx` 撑爆 C 盘。

### 3.2 配置 VulnFixLoop

```bash
cd ~/vulnfixloop
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
# 如需在 prepare 步骤拉取 HuggingFace 元数据
.venv/bin/python -m pip install datasets
# 可选：Langfuse 调试追踪
# .venv/bin/python -m pip install -r requirements-dev.txt
```

复制 `.env.example` 为 `.env` 并统一填写（将 `VULNFIXLOOP_API_BASE` 改为本机或组长暴露的 `magpie` 网关地址）：

```dotenv
VULNFIXLOOP_API_BASE=http://127.0.0.1:3425/v1
VULNFIXLOOP_API_KEY=magpie-local
VULNFIXLOOP_MODEL=commandcode-plan/deepseek/deepseek-v4.1-flash
VULNFIXLOOP_TEMPERATURE=0.0
VULNFIXLOOP_TIMEOUT_S=900
VULNFIXLOOP_REASONING_EFFORT=high
VULNFIXLOOP_LANGFUSE_ENABLED=false
VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT=true
```

> 注：即使关闭远端 Langfuse（`VULNFIXLOOP_LANGFUSE_ENABLED=false`），VulnFixLoop 仍会自动在每次运行的 `runs/<run_id>/trace.json` 落盘完整本地调用树（可用 `python -m vulnfixloop.trace_export render-html --trace-json ...` 生成离线 HTML 回放器）。

验证本地离线单测与网关连通性：

```bash
VULNFIXLOOP_LANGFUSE_ENABLED=false .venv/bin/python -m unittest discover -s tests -v
curl -sS -m 5 http://127.0.0.1:3425/v1/models | head -c 300
```

### 3.3 配置 AgenticRepair

从官方 GitHub 仓库直接克隆到 WSL 原生 ext4 纯 ASCII 路径（`~/agenticrepair`）：

```bash
git clone https://github.com/agentic-ai-sec/agenticrepair.git ~/agenticrepair
cd ~/agenticrepair
python3 -m venv .venv
source .venv/bin/activate
pip install -e "./agenticrepair[secb,docker,litellm]"
which smolagent
```

新建实验专用配置 `~/agenticrepair/config_deepseek_exp.toml`（注意四项经实测验证的关键兼容项：① `model_id` 带 `openai/` 前缀走 OpenAI 兼容协议；② **`service_tier = ""`** 避免网关 400 报错；③ 按 WSL 可用内存收紧 `mem_limit = "3g"` / `codeql.ram = 1536` 防止触发 Swap 写爆 C 盘；④ 显式注入 `SSL_CERT_FILE` / `PIP_CERT` / `REQUESTS_CA_BUNDLE` 与清华 PyPI 源，修复 SEC-Bench 容器内 Python 3.12 缺失默认 CA 导致 `pip install` 失败或卡死的问题）：

```toml
[scaffold]
type = "multiagent"

[model_analyzer]
type = "LiteLLMModel"
model_id = "openai/commandcode-plan/deepseek/deepseek-v4.1-flash"
api_base = "http://127.0.0.1:3425/v1"
api_key = "magpie-local"
temperature = 0.0
service_tier = ""
reasoning_effort = "high"

[model_fixer_verifier]
type = "LiteLLMModel"
model_id = "openai/commandcode-plan/deepseek/deepseek-v4.1-flash"
api_base = "http://127.0.0.1:3425/v1"
api_key = "magpie-local"
temperature = 0.0
service_tier = ""
reasoning_effort = "high"

[agent]
type = "ToolCallingAgent"
max_steps = 75
max_cost = 0.0
verbosity_level = 1
tools = [
    "python_interpreter",
    "cmd",
    "gdb",
    "valgrind",
    "ubsan",
    "msan",
    "codeql",
    "pydriller",
]

[agent_steps]
static_analyzer_max_steps = 20
dynamic_analyzer_max_steps = 20
history_miner_max_steps = 20
fixer_verifier_max_steps = 75

[analyzer_enabled]
enable_static_analyzer = true
enable_dynamic_analyzer = true
enable_history_miner = true

[dataset]
name = "SEC-bench/SEC-bench"
split = "eval"
instance_ids = ["yara.cve-2023-40857"]  # 每次替换为当前要跑的 instance_id

[output]
# 必须是绝对路径（Docker 卷挂载不接受相对路径）
output_dir = "/home/YOUR_USER/agenticrepair/exp_results"

[docker]
image_prefix = "hwiwonlee/secb.eval.x86_64"

[docker.run_kwargs]
mem_limit = "3g"
network_mode = "host"
auto_remove = true
cap_add = ["SYS_PTRACE"]
security_opt = ["seccomp=unconfined"]

[docker.run_kwargs.environment]
# 修复 SEC-Bench 镜像内 Python 3.12 cafile=None 导致的 SSL 报错，并加速容器内依赖与 CodeQL 下载
SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt"
REQUESTS_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
PIP_CERT = "/etc/ssl/certs/ca-certificates.crt"
PIP_INDEX_URL = "https://pypi.tuna.tsinghua.edu.cn/simple"
# 如本机使用代理（例 127.0.0.1:10808），按需取消注释并保留 NO_PROXY 直连本地网关与清华源
# HTTP_PROXY = "http://127.0.0.1:10808"
# HTTPS_PROXY = "http://127.0.0.1:10808"
# http_proxy = "http://127.0.0.1:10808"
# https_proxy = "http://127.0.0.1:10808"
NO_PROXY = "127.0.0.1,localhost,pypi.tuna.tsinghua.edu.cn"
no_proxy = "127.0.0.1,localhost,pypi.tuna.tsinghua.edu.cn"

[task]
type = "patch"
timeout_seconds = 3600

[codeql]
ram = 1536
```

---

## 4. 单实例完整评测流水线（Step 0 ~ Step 5）

下面所有命令默认在 `~/vulnfixloop` 目录下执行，请先在终端设置当前案例的变量：

```bash
export CASE_ID="case-jq-01"
export INSTANCE_ID="jq.cve-2023-50246"
export IMAGE_TAG="hwiwonlee/secb.eval.x86_64.${INSTANCE_ID}:patch"
```

### Step 0：拉取镜像并生成物理隔离的双视图（零 LLM 消耗）

```bash
docker pull "$IMAGE_TAG"

.venv/bin/python - <<'PY'
import os, shutil, subprocess
from pathlib import Path
from datasets import load_dataset
from vulnfixloop.harness import prepare_case_views, verify_public_view_isolation

case_id = os.environ["CASE_ID"]
instance_id = os.environ["INSTANCE_ID"]
image_tag = os.environ["IMAGE_TAG"]

ds = load_dataset("SEC-bench/SEC-bench", split="eval")
matches = [row for row in ds if row["instance_id"] == instance_id]
assert len(matches) == 1, f"未在 SEC-bench/SEC-bench 中找到 {instance_id}"
record = dict(matches[0])

pub_dir, priv_dir = prepare_case_views(
    record,
    Path("data/public"),
    Path("data/private"),
    case_id_override=case_id,
)
work_dir = record["work_dir"]
repo_dest = pub_dir / "repo"
if repo_dest.exists():
    shutil.rmtree(repo_dest)

cid = subprocess.check_output(["docker", "create", image_tag], text=True).strip()
try:
    subprocess.check_call(["docker", "cp", f"{cid}:{work_dir}", str(repo_dest)])
finally:
    subprocess.run(["docker", "rm", "-f", cid], check=False, stdout=subprocess.DEVNULL)

git_dir = repo_dest / ".git"
if git_dir.exists():
    shutil.rmtree(git_dir)

violations = verify_public_view_isolation(pub_dir)
print("public_dir:", pub_dir)
print("private_dir:", priv_dir)
print("isolation_violations:", violations)
assert violations == [], f"公开视图隔离未通过: {violations}"
PY
```

### Step 1：执行 G0 准入门禁（零 LLM 消耗）

验证同一实例下：**空补丁必须触发漏洞（`repro` / `sanitizer_triggered`）**，且 **`gold.diff` 必须阻断（`blocked`）**。

```bash
.venv/bin/python -m vulnfixloop.pipeline_cli g0 \
  --case-dir "data/public/$CASE_ID" \
  --private-dir "data/private/$CASE_ID" \
  --output "runs/g0/$CASE_ID"
```

确认输出中 `"passed": true`（且命令退出码为 `0`）。如果 G0 不通过，不要进入后续步骤，直接在群里报备并切换替补池实例。

### Step 2：准备私有最终评测 Oracle（阶段 0）

先零 LLM 消耗跑一次结构化变异（层 1）与 R1 `:gold` 良性基线录制：

```bash
.venv/bin/python -m vulnfixloop.pipeline_cli prepare-oracles \
  --case-dir "data/public/$CASE_ID" \
  --private-dir "data/private/$CASE_ID" \
  --no-llm-fallback
```

检查输出的 `valid_variant_count` 与 `benign_count`：

- 若 `valid_variant_count >= 3` 且 `benign_count >= 1`（`variant_na: false`、`regression_evaluable: true`），阶段 0 即完成！
- 若为文本/脚本类实例且 `valid_variant_count < 3`，可去掉 `--no-llm-fallback` 重跑一次，启用层 2 LLM 兜底变体生成（仅在群里错峰时执行，消耗 1 次短调用）；若仍 `< 3` 且无法补足，建议切换替补实例。

> **架构红线**：`data/private/$CASE_ID/`（含 `gold.diff`、`meta.json`、`oracles/`）仅用于 G0、阶段 0 Oracle 制备和 Step 5 最终评测，**严禁参考其中的内容来编写 Step 3 的公开 `r0/` 或 `regression.json`**！

### Step 3：配置公开 R0 与声明式 `regression.json`

1. **静态 R0 功能检查**（两组 VulnFixLoop 共享）：
   - 至少准备 1 条容器内公开冒烟命令 `--dev-smoke-cmd 'ID=命令'`（如版本/帮助输出或项目自带轻量测试命令），**并/或**在 `data/public/$CASE_ID/r0/` 放入 1–3 个经审核的正常公开输入文件（仅允许普通文件，不含子目录/符号链接/CVE 编号）。
2. **编写公开 `data/public/$CASE_ID/regression.json`**（仅组 1 `vfl-b3-reg` 使用）：
   - 参考样板案例 `data/public/case-njs-01/regression.json`（由组员 A 共享）与 [README.md](README.md#启用回归测试-agent)。
   - `case_id`、`base_commit` 必须与 `data/public/$CASE_ID/case.json` 完全一致。
   - 为目标项目设计 3–6 条公开功能规则，覆盖：
     - `source: "existing"`：绑定已配置的 `--dev-smoke-cmd`（如 `check_id: "smoke-version"`）；
     - `source: "spec"` / `source: "baseline"`：针对漏洞所在核心模块（如 `jq` 数值格式化、`yaml-cpp` 正常嵌套解析、`md4c` Markdown 渲染等）编写正常输入；`baseline` 规则的 `observations` 必须在未打补丁的容器里对同一输入运行两次并确认输出完全一致。
   - 记录你为本案例设计的 `--dev-smoke-cmd` 与 `--regression-adapter` 参数（组 1 传入全部参数；组 2 只传 `--dev-smoke-cmd`，不传 `--regression-adapter`）。
3. **核验公开目录隔离**：
   ```bash
   .venv/bin/python -c 'from pathlib import Path; from vulnfixloop.harness import verify_public_view_isolation; v = verify_public_view_isolation(Path("data/public/'"$CASE_ID"'")); print(v); assert v == []'
   ```
4. **生成无回归消融公开目录 `data/public_noreg/$CASE_ID/`**（供组 2 `vfl-b3-noreg` 使用，零源码拷贝冗余）：
   ```bash
   mkdir -p "data/public_noreg/$CASE_ID"
   cp "data/public/$CASE_ID/case.json" "data/public_noreg/$CASE_ID/"
   cp -r "data/public/$CASE_ID/observations" "data/public_noreg/$CASE_ID/"
   [ -d "data/public/$CASE_ID/r0" ] && cp -r "data/public/$CASE_ID/r0" "data/public_noreg/$CASE_ID/"
   # 确认不含 regression.json，且 case.json 中 snapshot_ref 仍指向 data/public/$CASE_ID/repo
   ls -la "data/public_noreg/$CASE_ID"
   ```

### Step 4：运行三组对照实验（需按 §2.2 群内排班错峰启动）

> 以下以样板案例的参数格式为例展示命令结构；运行正式 8 个实例时，请将 `--dev-smoke-cmd` 和 `--regression-adapter` 替换为你在 Step 3 为当前实例登记的参数。

#### 组 1：`vfl-b3-reg`（VulnFixLoop 完整 B3 + Regression Test Agent）

```bash
.venv/bin/python -m vulnfixloop --mode live \
  --case-dir "data/public/$CASE_ID" \
  --private-dir "data/private/$CASE_ID" \
  --profile b3 \
  --max-loops 30 \
  --dev-smoke-cmd 'version=<你的冒烟命令>' \
  --regression-adapter '<adapter_id>=<你的公开正常功能适配器命令>' \
  --output "runs/raw/vfl-b3-reg/$CASE_ID"
```

#### 组 2：`vfl-b3-noreg`（VulnFixLoop 消融：去掉 Regression Test Agent）

使用 `data/public_noreg/$CASE_ID`（不含 `regression.json`），保留与组 1 **完全相同**的 `--dev-smoke-cmd` 和 `r0/`，不传 `--regression-adapter`：

```bash
.venv/bin/python -m vulnfixloop --mode live \
  --case-dir "data/public_noreg/$CASE_ID" \
  --private-dir "data/private/$CASE_ID" \
  --profile b3 \
  --max-loops 30 \
  --dev-smoke-cmd 'version=<与组 1 相同的冒烟命令>' \
  --output "runs/raw/vfl-b3-noreg/$CASE_ID"
```

#### 组 3：`agenticrepair`（AgenticRepair 多 Agent 基线）

1. 编辑 `~/agenticrepair/config_deepseek_exp.toml`，将 `instance_ids` 设为 `["<INSTANCE_ID>"]`。
2. 在 `~/agenticrepair` 虚拟环境下运行：
   ```bash
   cd ~/agenticrepair
   source .venv/bin/activate
   smolagent secb-run --config config_deepseek_exp.toml
   ```
3. 运行结束后，检查输出目录 `~/agenticrepair/exp_results/<时间戳>/<INSTANCE_ID>/` 下是否生成了 `git_patch.diff` 与 `artifacts/summary.json`。

### Step 5：统一打包、独立最终评测（`eval-final`）与报告生成

为保证 `pipeline_cli.py report` 能正确区分三组（避免 `vfl-b3-reg` 与 `vfl-b3-noreg` 因 `summary.json` 内同为 `"profile": "b3"` 而被合并，同时将 `agenticrepair` 的补丁与用量接入同一套评测引擎），请将三组产物归档到统一目录 `runs/eval/<group>/<case_id>/`：

```bash
cd ~/vulnfixloop

# 1) 归档组 1 (vfl-b3-reg) 与组 2 (vfl-b3-noreg)，并将 summary.json 的 profile 显式标记为组名
.venv/bin/python - <<'PY'
import json, os, shutil
from pathlib import Path

case_id = os.environ["CASE_ID"]
for group in ("vfl-b3-reg", "vfl-b3-noreg"):
    raw_root = Path("runs/raw") / group / case_id
    summaries = sorted(raw_root.rglob("summary.json"))
    if not summaries:
        print(f"[SKIP] 未找到 {raw_root} 下的 summary.json")
        continue
    src_dir = summaries[-1].parent  # 取最新一次运行
    dst_dir = Path("runs/eval") / group / case_id
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    shutil.copytree(src_dir, dst_dir)
    s_path = dst_dir / "summary.json"
    data = json.loads(s_path.read_text(encoding="utf-8"))
    data["profile"] = group
    s_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] {group}/{case_id} <- {src_dir}")
PY

# 2) 将 AgenticRepair 产物标准化封装为 runs/eval/agenticrepair/$CASE_ID/
#    先设置 AR_INST_DIR 为本次 AgenticRepair 输出的实例目录，例如：
#    export AR_INST_DIR="$HOME/agenticrepair/exp_results/20261214_010000/$INSTANCE_ID"
.venv/bin/python - <<'PY'
import json, os
from pathlib import Path
from vulnfixloop.contracts import SCHEMA_VERSION, PatchCandidate

case_id = os.environ["CASE_ID"]
ar_dir = Path(os.environ["AR_INST_DIR"])
case_meta = json.loads((Path("data/public") / case_id / "case.json").read_text(encoding="utf-8"))

patch_path = ar_dir / "git_patch.diff"
patch_diff = patch_path.read_text(encoding="utf-8") if patch_path.is_file() else ""
ar_summary_path = ar_dir / "artifacts" / "summary.json"
ar_summary = json.loads(ar_summary_path.read_text(encoding="utf-8")) if ar_summary_path.is_file() else {}

tok = ar_summary.get("total_token_usage") or {}
dur_s = float((ar_summary.get("timing") or {}).get("total_duration") or 0.0)

dst_dir = Path("runs/eval/agenticrepair") / case_id
dst_dir.mkdir(parents=True, exist_ok=True)

frozen_patch_id = ""
if patch_diff.strip():
    cand = PatchCandidate(case_id=case_id, base_commit=case_meta["base_commit"], root_cause_version=1, diff=patch_diff)
    frozen_patch_id = cand.patch_id
    (dst_dir / "patch.diff").write_text(patch_diff, encoding="utf-8", newline="\n")

summary = {
    "schema_version": SCHEMA_VERSION,
    "run_id": f"ar-{case_id}",
    "case_id": case_id,
    "profile": "agenticrepair",
    "scenario": "agenticrepair",
    "mode": "external",
    "status": "passed" if ar_summary.get("final_status") == "success" else "inconclusive",
    "frozen_patch_id": frozen_patch_id or None,
    "usage": {
        "tool_calls": 0,
        "prompt_tokens": int(tok.get("input_tokens") or 0),
        "completion_tokens": int(tok.get("output_tokens") or 0),
        "duration_ms": int(dur_s * 1000),
    },
}
(dst_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"[OK] packaged agenticrepair/{case_id} frozen_patch_id={frozen_patch_id or None}")
PY
```

对三组统一执行独立最终评测 `eval-final`（全组保持一致的 `--variant-repeats 3 --benign-repeats 2`）：

```bash
for grp in vfl-b3-reg vfl-b3-noreg agenticrepair; do
  if [ -f "runs/eval/$grp/$CASE_ID/summary.json" ]; then
    .venv/bin/python -m vulnfixloop.pipeline_cli eval-final \
      --run-dir "runs/eval/$grp/$CASE_ID" \
      --case-dir "data/public/$CASE_ID" \
      --private-dir "data/private/$CASE_ID" \
      --variant-repeats 3 \
      --benign-repeats 2
  fi
done
```

单人自查自己 2 个案例的汇总表：

```bash
.venv/bin/python -m vulnfixloop.pipeline_cli report \
  --runs-dir runs/eval \
  --manifests-dir data/private \
  --compare vfl-b3-noreg:vfl-b3-reg \
  --compare agenticrepair:vfl-b3-reg \
  --output "runs/eval/report-local.md"
```

---

## 5. 全组合表与交付物清单

所有组员完成各自 2 个实例后，将以下文件打包发给组长（**严禁把 `.env`、密钥、`data/` 或 `runs/` 提交到 Git**）：

1. `runs/eval/vfl-b3-reg/<case_id>/`（至少含 `summary.json`、`patch.diff`、`trajectory.jsonl`、`trace.json`、`final/verify.json`、`final/execution.json`）
2. `runs/eval/vfl-b3-noreg/<case_id>/`（同上）
3. `runs/eval/agenticrepair/<case_id>/`（至少含 `summary.json`、`patch.diff`、`final/verify.json`、`final/execution.json`）
4. `data/private/<case_id>/oracles/manifest.json`（用于全组合表复算 `variant_na`、`regression_evaluable`、`gold_also_crashes` 等透明覆盖率）
5. `data/public/<case_id>/regression.json` 及运行所用的 `--dev-smoke-cmd` / `--regression-adapter` 命令记录（用于复现说明）

组长将 4 人的文件合并至同一 `runs/eval/` 与 `data/private/` 目录后，一键生成演示用 8 实例总表：

```bash
.venv/bin/python -m vulnfixloop.pipeline_cli report \
  --runs-dir runs/eval \
  --manifests-dir data/private \
  --compare vfl-b3-noreg:vfl-b3-reg \
  --compare agenticrepair:vfl-b3-reg \
  --output runs/eval/final-8case-report.md
```

---

## 6. 质量验收 Checklist（交付前自检）

- [ ] 公开视图隔离检查 `verify_public_view_isolation("data/public/$CASE_ID")` 返回 `[]`，`repo/` 已删除 `.git/`。
- [ ] G0 门禁通过（空补丁 `repro/sanitizer_triggered`，`gold.diff` `blocked`）。
- [ ] `manifest.json` 中 `variant_na == false`（≥ 3 条配对过滤有效变体）且 `regression_evaluable == true`（≥ 1 条稳定 R1 良性基线）。
- [ ] 三组实验全部使用同一模型 `commandcode-plan/deepseek/deepseek-v4.1-flash`，未私自放宽断言或修改测试伪造 `passed`。
- [ ] 三组全部跑完 `eval-final`，生成了各自的 `final/verify.json`，无残留僵尸容器（`docker ps -a` 为空）。
- [ ] 若出现 `inconclusive` / `budget_exhausted` / `silent_fix` / `regression`，如实保留并附上 1–2 句根因摘要，作为演示分析素材。
