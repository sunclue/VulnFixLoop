"""可选的 Langfuse 调试追踪与零依赖 .env 读取。

设计原则：
- 未配置密钥或未安装 langfuse 时静默降级为 NoopTracer，不阻塞离线单测与无网批跑；
- 外部追踪异常绝不中断主修复循环；
- 本地 runs/<run_id>/trajectory.jsonl 始终是离线权威数据源。
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
import logging
import os
from pathlib import Path
from typing import Any

from .contracts import Usage

logger = logging.getLogger(__name__)


def load_dotenv(env_file: Path | None = None) -> dict[str, str]:
    """轻量读取本地 .env 文件，不覆盖进程内已设置的环境变量。"""
    candidate = env_file or Path.cwd() / ".env"
    loaded: dict[str, str] = {}
    if not candidate.is_file():
        return loaded
    for raw_line in candidate.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
            loaded[key] = value
    return loaded


@dataclass(frozen=True)
class LangfuseSettings:
    enabled_mode: str = "auto"  # auto | true | false
    public_key: str = ""
    secret_key: str = ""
    host: str = "https://cloud.langfuse.com"

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "LangfuseSettings":
        load_dotenv(env_file)
        mode = os.environ.get("VULNFIXLOOP_LANGFUSE_ENABLED", "auto").strip().lower()
        return cls(
            enabled_mode=mode or "auto",
            public_key=os.environ.get("LANGFUSE_PUBLIC_KEY", "").strip(),
            secret_key=os.environ.get("LANGFUSE_SECRET_KEY", "").strip(),
            host=os.environ.get("LANGFUSE_HOST", "https://cloud.langfuse.com").strip(),
        )

    @property
    def should_enable(self) -> bool:
        if self.enabled_mode in ("0", "false", "no", "off"):
            return False
        has_keys = bool(self.public_key and self.secret_key)
        if self.enabled_mode in ("1", "true", "yes", "on"):
            return has_keys
        return has_keys


@dataclass
class SpanHandle:
    output: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def set_output(self, data: Any) -> None:
        self.output = data


class Tracer:
    """统一追踪接口。"""

    enabled: bool = False

    def langchain_callbacks(self) -> list[Any]:
        return []

    @contextmanager
    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> Iterator[SpanHandle]:
        del name, input_data, metadata
        yield SpanHandle()

    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        output_data: Any,
        usage: Usage,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        del name, model, input_data, output_data, usage, metadata

    def flush(self) -> None:
        return None


class NoopTracer(Tracer):
    """零开销默认追踪器。"""

    enabled: bool = False


class MemoryTracer(Tracer):
    """内存记录追踪器，用于单元测试与本地离线检查事件结构。"""

    enabled: bool = True

    def __init__(self, run_id: str = "", case_id: str = "", metadata: dict[str, Any] | None = None):
        self.run_id = run_id
        self.case_id = case_id
        self.metadata = dict(metadata or {})
        self.events: list[dict[str, Any]] = []
        self.flushed = False

    @contextmanager
    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> Iterator[SpanHandle]:
        handle = SpanHandle(metadata=dict(metadata or {}))
        try:
            yield handle
        finally:
            self.events.append(
                {
                    "type": "span",
                    "name": name,
                    "input": input_data,
                    "output": handle.output,
                    "metadata": handle.metadata,
                }
            )

    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        output_data: Any,
        usage: Usage,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.events.append(
            {
                "type": "generation",
                "name": name,
                "model": model,
                "input": input_data,
                "output": output_data,
                "usage": asdict(usage),
                "metadata": dict(metadata or {}),
            }
        )

    def flush(self) -> None:
        self.flushed = True


class LangfuseTracer(Tracer):
    """对接 Langfuse SDK（兼容 v2 / v3），所有外部异常安全降级。"""

    enabled: bool = True

    def __init__(
        self,
        client: Any,
        callback_handler: Any | None,
        run_id: str,
        case_id: str,
        metadata: dict[str, Any] | None = None,
    ):
        self._client = client
        self._callback_handler = callback_handler
        self._run_id = run_id
        self._case_id = case_id
        self._metadata = dict(metadata or {})
        self._trace = self._start_trace()

    def _start_trace(self) -> Any | None:
        try:
            if hasattr(self._client, "trace"):
                return self._client.trace(
                    id=self._run_id or None,
                    name="vulnfixloop-run",
                    session_id=self._case_id or None,
                    metadata={"case_id": self._case_id, **self._metadata},
                )
        except Exception as exc:  # pragma: no cover - 仅外部 SDK 运行时触发
            logger.warning("Langfuse trace 创建失败，已降级: %s", exc)
        return None

    def langchain_callbacks(self) -> list[Any]:
        return [self._callback_handler] if self._callback_handler is not None else []

    @contextmanager
    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> Iterator[SpanHandle]:
        handle = SpanHandle(metadata=dict(metadata or {}))
        lf_span = None
        try:
            if self._trace is not None and hasattr(self._trace, "span"):
                lf_span = self._trace.span(
                    name=name, input=input_data, metadata=handle.metadata
                )
            elif hasattr(self._client, "start_span"):
                lf_span = self._client.start_span(
                    name=name, input=input_data, metadata=handle.metadata
                )
        except Exception as exc:  # pragma: no cover
            logger.warning("Langfuse span 创建失败: %s", exc)
        try:
            yield handle
        finally:
            if lf_span is not None:
                try:
                    if hasattr(lf_span, "end"):
                        lf_span.end(output=handle.output, metadata=handle.metadata)
                except Exception as exc:  # pragma: no cover
                    logger.warning("Langfuse span 结束失败: %s", exc)

    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        output_data: Any,
        usage: Usage,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        usage_payload = {
            "input": usage.prompt_tokens,
            "output": usage.completion_tokens,
            "total": usage.prompt_tokens + usage.completion_tokens,
        }
        try:
            if self._trace is not None and hasattr(self._trace, "generation"):
                self._trace.generation(
                    name=name,
                    model=model,
                    input=input_data,
                    output=output_data,
                    usage=usage_payload,
                    metadata={"duration_ms": usage.duration_ms, **(metadata or {})},
                )
            elif hasattr(self._client, "start_generation"):
                gen = self._client.start_generation(
                    name=name,
                    model=model,
                    input=input_data,
                    metadata={"duration_ms": usage.duration_ms, **(metadata or {})},
                )
                gen.end(output=output_data, usage_details=usage_payload)
        except Exception as exc:  # pragma: no cover
            logger.warning("Langfuse generation 上报失败: %s", exc)

    def flush(self) -> None:
        try:
            if hasattr(self._client, "flush"):
                self._client.flush()
        except Exception as exc:  # pragma: no cover
            logger.warning("Langfuse flush 失败: %s", exc)


def create_tracer(
    run_id: str = "",
    case_id: str = "",
    metadata: dict[str, Any] | None = None,
    env_file: Path | None = None,
) -> Tracer:
    """根据环境变量创建 LangfuseTracer；未配置或未安装依赖时自动降级为 NoopTracer。"""
    settings = LangfuseSettings.from_env(env_file)
    if not settings.should_enable:
        return NoopTracer()

    try:
        from langfuse import Langfuse  # type: ignore[import-not-found]
    except ImportError:
        logger.warning(
            "检测到 Langfuse 环境变量，但未安装 langfuse 包（可执行 pip install -r requirements-dev.txt），已降级为 NoopTracer。"
        )
        return NoopTracer()

    callback_handler = None
    try:
        client = Langfuse(
            public_key=settings.public_key,
            secret_key=settings.secret_key,
            host=settings.host,
        )
        try:
            from langfuse.langchain import CallbackHandler  # type: ignore[import-not-found]

            callback_handler = CallbackHandler()
        except ImportError:
            try:
                from langfuse.callback import CallbackHandler  # type: ignore[import-not-found]

                callback_handler = CallbackHandler(
                    public_key=settings.public_key,
                    secret_key=settings.secret_key,
                    host=settings.host,
                    session_id=case_id or None,
                    trace_name="vulnfixloop-run",
                )
            except Exception:
                callback_handler = None
        return LangfuseTracer(
            client=client,
            callback_handler=callback_handler,
            run_id=run_id,
            case_id=case_id,
            metadata=metadata,
        )
    except Exception as exc:  # pragma: no cover
        logger.warning("Langfuse 初始化失败，已降级为 NoopTracer: %s", exc)
        return NoopTracer()
