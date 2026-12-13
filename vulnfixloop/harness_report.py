"""Summarize measured Harness acceptance artifacts without exposing gold or PoCs."""
import argparse
import json
import platform
from pathlib import Path


def collect(logs_root: Path) -> list[dict]:
    latest = {}
    for path in sorted(logs_root.glob("acceptance-case-*/report.json"), key=lambda p: p.stat().st_mtime):
        report = json.loads(path.read_text(encoding="utf-8"))
        latest[report["case_id"]] = (path, report)
    rows = []
    for case_id, (path, report) in sorted(latest.items()):
        g0_path = Path(report["g0_path"])
        g0 = json.loads(g0_path.read_text(encoding="utf-8")) if g0_path.exists() else {"records": {}}
        metrics = []
        for name, records in g0["records"].items():
            for record in records:
                if record["stage"] != "build" or record["check_id"] != "secb-build":
                    continue
                parent = (logs_root / record["log_ref"]).parent
                memory = parent / "resource-build-secb-build-memory.log"
                peak = None
                if memory.exists():
                    values = memory.read_text(encoding="utf-8").splitlines()
                    if values and values[0].isdigit():
                        peak = int(values[0])
                sizes = []
                for stage, check in (("apply", "git-apply"), ("build", "secb-build")):
                    target = parent / f"resource-{stage}-{check}-inspect.json"
                    if target.exists():
                        try:
                            sizes.append(json.loads(target.read_text(encoding="utf-8"))[0].get("SizeRw"))
                        except (ValueError, IndexError, TypeError):
                            sizes.append(None)
                delta = sizes[1] - sizes[0] if len(sizes) == 2 and all(x is not None for x in sizes) else None
                metrics.append({"control": name, "duration_ms": record["duration_ms"],
                                "container_peak_memory_bytes_at_build": peak,
                                "writable_layer_delta_bytes": delta, "record_log": record["log_ref"]})
        rows.append({"case_id": case_id, "g0_passed": report["g0_passed"],
                     "r0_status": report.get("r0", {}).get("status", "not_run"),
                     "negative_checks_passed": report.get("negative_checks", {}).get("passed"),
                     "no_remaining_containers": report["no_remaining_containers"],
                     "acceptance_passed": report["acceptance_passed"], "metrics": metrics,
                     "report_path": str(path)})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs-root", type=Path, required=True)
    parser.add_argument("--selection", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = collect(args.logs_root)
    selection = json.loads(args.selection.read_text(encoding="utf-8"))
    projects = {entry["case_id"]: entry["project"] for entry in selection["entries"]}
    by_id = {row["case_id"]: row for row in rows}
    for entry in selection["entries"]:
        if entry["case_id"] in by_id:
            row = by_id[entry["case_id"]]
            entry["g0_status"] = "passed" if row["g0_passed"] else "failed"
            entry["harness_acceptance_status"] = "passed" if row["acceptance_passed"] else "failed"
    args.selection.write_text(json.dumps(selection, indent=2), encoding="utf-8")
    summary = {"python": platform.python_version(), "cases": rows,
               "candidate_count": selection["candidate_count"], "evaluation_frozen": selection["evaluation_frozen"]}
    (args.logs_root / "acceptance-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = ["# 甲：本机 Docker / Harness 真实验收", "",
             f"运行环境：WSL Ubuntu 22.04，Python {platform.python_version()}，Docker Engine；Docker/containerd 数据盘与 Linux 虚拟环境位于 D 盘 SSD 的 ext4 稀疏文件（挂载到 /var/lib/vulnfixloop），公开/私有数据与完整日志位于 E 盘。", "",
             "原始元数据、PoC、gold 和完整日志仅保存在 `E:\\VulnFixLoop\\data\\private`。本文仅汇总实测状态，不含私有输入。", "",
             "| 案例 | 项目 | G0 | R0 | 错误透传 | 清理 |", "|---|---|---|---|---|---|"]
    for row in rows:
        negative = row["negative_checks_passed"]
        lines.append(f"| {row['case_id']} | {projects[row['case_id']]} | {'通过' if row['g0_passed'] else '失败'} | {row['r0_status']} | {'通过' if negative else '失败' if negative is False else '未执行'} | {'通过' if row['no_remaining_containers'] else '失败'} |")
    lines += ["", "G0 通过要求：参考补丁 apply/build/repro 全通过，空补丁编译成功且原 PoC 触发 sanitizer。错误透传检查包括 apply 失败、编译失败和不存在的镜像，并实际交给 Verification 分类。", "",
              "| 案例 | 对照 | 构建秒数 | 构建后容器内存峰值 MiB | 构建可写层增量 MiB |", "|---|---|---:|---:|---:|"]
    for row in rows:
        for metric in row["metrics"]:
            peak = metric["container_peak_memory_bytes_at_build"]
            delta = metric["writable_layer_delta_bytes"]
            memory_text = f"{peak / 2**20:.1f}" if peak is not None else "N/A"
            delta_text = f"{delta / 2**20:.1f}" if delta is not None else "N/A"
            lines.append(f"| {row['case_id']} | {metric['control']} | {metric['duration_ms']/1000:.2f} | {memory_text} | {delta_text} |")
    lines += ["", "内存来自容器 cgroup 的 `memory.peak`，是截至构建结束的容器累计峰值，包含准备阶段；磁盘增量来自 build 前后 `docker inspect --size` 的 `SizeRw` 差值。N/A 表示没有测得，不用估计值填充。", "",
              f"候选池 {selection['candidate_count']} 条，计划评测 30 条；当前冻结状态为 `{selection['evaluation_frozen']}`。尚未验收的候选不计为可评测，3 条试跑也不代表 30 条正式实验完成。", "",
              "本报告验收甲的确定性执行层；B0–B3 模型实验、私有变体生成/配对过滤与 R1 差分裁判属于其他流水线模块，不用本报告替代。", "",
              "安装和存储配置参考：[Docker Ubuntu 安装](https://docs.docker.com/engine/install/ubuntu/)、[Docker/containerd 数据目录](https://docs.docker.com/engine/daemon/#daemon-data-directory)。", ""]
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"output": str(args.output), "cases": len(rows),
                      "passed": sum(row["acceptance_passed"] for row in rows)}))


if __name__ == "__main__":
    main()
