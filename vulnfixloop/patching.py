from difflib import unified_diff

from .contracts import Budget, CaseInput, PatchCandidate, RootCauseReport, Usage, VerifyReport


def propose_patch(
    case: CaseInput,
    root_cause: RootCauseReport,
    feedback: tuple[VerifyReport, ...],
    budget: Budget,
) -> PatchCandidate:
    del budget
    original = "    return value or 'system'\n"
    if original not in case.source:
        raise ValueError("模拟案例的源文件基线不匹配")

    replacement = "    return (value or 'system').strip()\n"
    if feedback:
        replacement = "    return (value or '').strip() or 'system'\n"
    revised = case.source.replace(original, replacement, 1)
    diff = "".join(
        unified_diff(
            case.source.splitlines(keepends=True),
            revised.splitlines(keepends=True),
            fromfile="a/settings.py",
            tofile="b/settings.py",
        )
    )
    return PatchCandidate(
        case_id=case.case_id,
        base_commit=case.base_commit,
        root_cause_version=root_cause.version,
        diff=diff,
        usage=Usage(tool_calls=1, duration_ms=20),
    )
