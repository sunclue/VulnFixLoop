from hashlib import sha256
import json
from pathlib import Path
import re

from .contracts import CaseInput, EvidenceRef, PublicRule, RegressionTestCase
from .harness import CVE_PATTERN, FORBIDDEN_PUBLIC_DIRNAMES, FORBIDDEN_PUBLIC_FILENAMES


def declare_test(rule: PublicRule, value: str, requirements: tuple[str, ...]) -> RegressionTestCase:
    if rule.unavailable:
        raise ValueError(rule.unavailable)
    if value != rule.input_value and not (
        rule.allow_padding and value.strip(" ") == rule.input_value
        and len(value) - len(rule.input_value) <= 8
    ):
        raise ValueError("unapproved_input")
    test_id = rule.check_id
    if rule.adapter:
        digest = sha256(f"{rule.adapter}\0{value}".encode()).hexdigest()
        test_id = f"reg-{digest[:24]}"
    evidence = EvidenceRef(
        f"rule-{rule.rule_id}", "observation" if rule.source == "baseline" else "spec",
        rule.ref, f"regression.json#{rule.rule_id}", rule.behavior,
    )
    return RegressionTestCase(
        test_id, tuple(sorted(set(requirements))), (evidence,), rule.adapter, value, rule.expected
    )


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 1024


def _parse_rule(raw: dict, static_ids: tuple[str, ...], adapters: tuple[str, ...]) -> PublicRule:
    common = {"id", "behavior", "paths", "source", "ref"}
    if not isinstance(raw, dict) or not common <= raw.keys():
        raise ValueError("公开行为规则字段不完整")
    if not all(_text(raw[key]) for key in common - {"paths"}):
        raise ValueError("公开行为规则需要非空文本")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", raw["id"]):
        raise ValueError("无效的公开行为 ID")
    if not isinstance(raw["paths"], list) or not all(_text(path) for path in raw["paths"]):
        raise ValueError("paths 必须是路径列表")
    forbidden = FORBIDDEN_PUBLIC_DIRNAMES | FORBIDDEN_PUBLIC_FILENAMES | {"..", "private", "exit_code"}
    for value in (*raw["paths"], raw["ref"]):
        path = Path(value.lower().replace("\\", "/").split("#", 1)[0])
        if path.is_absolute() or forbidden.intersection(path.parts):
            raise ValueError("回归规则仅允许公开相对路径和引用")
    fields = (raw["id"], raw["behavior"], tuple(raw["paths"]), raw["source"], raw["ref"])
    if raw["source"] == "existing":
        if raw.keys() != common | {"check_id"} or not _text(raw["check_id"]):
            raise ValueError("已有测试只能通过 check_id 引用")
        reason = "" if raw["check_id"] in static_ids else "missing_static_test"
        return PublicRule(*fields, check_id=raw["check_id"], unavailable=reason)

    allowed = common | {"adapter", "input"}
    value = raw.get("input")
    if not _text(raw.get("adapter")) or not isinstance(value, str) or not re.fullmatch(
        r"(?:[A-Za-z0-9_][A-Za-z0-9_ ]{0,79})?", value
    ) or value != value.strip():
        raise ValueError("适配器需要已审核的普通文本位置参数")
    reason = "" if raw["adapter"] in adapters else "missing_adapter"
    if raw["source"] == "spec":
        allowed |= {"stdout", "allow_padding"}
        expected = raw.get("stdout")
        if not isinstance(expected, str) or not isinstance(raw.get("allow_padding", False), bool):
            raise ValueError("公开规格必须声明 stdout，可选布尔值 allow_padding")
    elif raw["source"] == "baseline":
        allowed |= {"observations"}
        samples = raw.get("observations", [])
        if not isinstance(samples, list) or not all(isinstance(item, str) for item in samples):
            raise ValueError("正常基线必须是公开标准输出列表")
        expected = samples[0] if samples else None
        if len(samples) < 2 or len(set(samples)) != 1:
            reason = "unstable_baseline"
    else:
        raise ValueError("未知的公开证据类型")
    if raw.keys() - allowed:
        raise ValueError("公开规则含有未允许的字段")
    return PublicRule(
        *fields, adapter=raw["adapter"], input_value=value, expected=expected,
        allow_padding=raw.get("allow_padding", False), unavailable=reason,
    )


def load_public_rules(
    public_dir: Path, case: CaseInput, static_ids: tuple[str, ...], adapters: tuple[str, ...]
) -> tuple[PublicRule, ...] | None:
    path = public_dir / "regression.json"
    if path.is_symlink():
        raise ValueError("回归目录和文件不能是符号链接")
    if not path.exists():
        return None
    if public_dir.is_symlink():
        raise ValueError("回归目录不能是符号链接")
    if not path.is_file() or path.stat().st_size > 128 * 1024:
        raise ValueError("regression.json 必须是 128 KiB 以内的普通文件")
    data = json.loads(path.read_text(encoding="utf-8"))
    if CVE_PATTERN.search(json.dumps(data, ensure_ascii=False)):
        raise ValueError("公开回归目录未脱敏")
    if not isinstance(data, dict) or data.keys() != {"case_id", "base_commit", "rules"}:
        raise ValueError("公开回归目录格式错误")
    if (data["case_id"], data["base_commit"]) != (case.case_id, case.base_commit):
        raise ValueError("回归目录与案例基线不匹配")
    if not isinstance(data["rules"], list):
        raise ValueError("rules 必须是列表")
    rules = tuple(_parse_rule(item, static_ids, adapters) for item in data["rules"])
    if len({item.rule_id for item in rules}) != len(rules):
        raise ValueError("公开行为 ID 重复")
    expected_by_input = {}
    for item in rules:
        if item.adapter and not item.unavailable:
            key = (item.adapter, item.input_value)
            if expected_by_input.setdefault(key, item.expected) != item.expected:
                raise ValueError("相同输入的公开断言冲突")
    return rules
