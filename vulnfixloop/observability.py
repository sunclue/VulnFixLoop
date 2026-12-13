"""可选的 Langfuse 调试追踪与零依赖 .env 读取。

设计原则：
- 未配置密钥或未安装 langfuse 时静默降级为 NoopTracer，不阻塞离线单测与无网批跑；
- 外部追踪异常绝不中断主修复循环；
- 本地 runs/<run_id>/trajectory.jsonl 始终是离线权威数据源。
"""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import logging
import os
from pathlib import Path
from typing import Any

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


def _parse_bool_env(raw: str, *, default: bool = False) -> bool:
    normalized = raw.strip().lower()
    if not normalized:
        return default
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    return default


@dataclass(frozen=True)
class LangfuseSettings:
    enabled_mode: str = "auto"  # auto | true | false
    public_key: str = ""
    secret_key: str = ""
    host: str = "https://cloud.langfuse.com"
    capture_content: bool = False

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "LangfuseSettings":
        load_dotenv(env_file)
        mode = os.environ.get("VULNFIXLOOP_LANGFUSE_ENABLED", "auto").strip().lower()
        return cls(
            enabled_mode=mode or "auto",
            public_key=os.environ.get("LANGFUSE_PUBLIC_KEY", "").strip(),
            secret_key=os.environ.get("LANGFUSE_SECRET_KEY", "").strip(),
            host=(
                os.environ.get("LANGFUSE_BASE_URL", "").strip()
                or os.environ.get("LANGFUSE_HOST", "").strip()
                or cls.host
            ),
            capture_content=_parse_bool_env(
                os.environ.get("VULNFIXLOOP_LANGFUSE_CAPTURE_CONTENT", ""),
                default=False,
            ),
        )

    @property
    def should_enable(self) -> bool:
        if self.enabled_mode in ("0", "false", "no", "off"):
            return False
        return bool(self.public_key and self.secret_key)


@dataclass
class SpanHandle:
    output: Any = None

    def set_output(self, data: Any) -> None:
        self.output = data


@dataclass
class GenerationHandle(SpanHandle):
    model: str | None = None
    usage_details: dict[str, int] | None = None


class Tracer:
    """统一追踪接口。默认仅上报结构化摘要，开启 capture_content 时可附加正文。"""

    enabled: bool = False
    capture_content: bool = False

    def run(self, input_data: dict[str, Any]):
        return self.span("vulnfixloop-run", input_data, as_type="agent")

    @contextmanager
    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
        *,
        as_type: str = "span",
    ) -> Iterator[SpanHandle]:
        yield SpanHandle()

    @contextmanager
    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        metadata: dict[str, Any] | None = None,
        *,
        model_parameters: dict[str, Any] | None = None,
    ) -> Iterator[GenerationHandle]:
        yield GenerationHandle(model=model)

    def flush(self) -> None:
        pass


class NoopTracer(Tracer):
    """缺省追踪器。"""


class MemoryTracer(Tracer):
    """内存记录追踪器，用于单元测试与本地离线检查事件结构。"""

    enabled: bool = True

    def __init__(
        self,
        run_id: str = "",
        case_id: str = "",
        metadata: dict[str, Any] | None = None,
        *,
        capture_content: bool = False,
    ):
        self.run_id = run_id
        self.case_id = case_id
        self.metadata = dict(metadata or {})
        self.capture_content = capture_content
        self.events: list[dict[str, Any]] = []
        self.flushed = False

    @contextmanager
    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
        *,
        as_type: str = "span",
    ) -> Iterator[SpanHandle]:
        handle = SpanHandle()
        try:
            yield handle
        finally:
            self.events.append(
                {
                    "type": "span",
                    "as_type": as_type,
                    "name": name,
                    "input": input_data,
                    "output": handle.output,
                    "metadata": dict(metadata or {}),
                }
            )

    @contextmanager
    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        metadata: dict[str, Any] | None = None,
        *,
        model_parameters: dict[str, Any] | None = None,
    ) -> Iterator[GenerationHandle]:
        handle = GenerationHandle(model=model)
        try:
            yield handle
        finally:
            self.events.append(
                {
                    "type": "generation",
                    "name": name,
                    "model": handle.model,
                    "input": input_data,
                    "output": handle.output,
                    "usage": handle.usage_details,
                    "metadata": dict(metadata or {}),
                }
            )

    def flush(self) -> None:
        self.flushed = True


class LangfuseTracer(Tracer):
    """通过 Langfuse SDK 的当前 observation 上下文嵌套追踪。"""

    enabled: bool = True

    def __init__(
        self,
        client: Any,
        propagate_attributes: Any,
        run_id: str = "",
        case_id: str = "",
        metadata: dict[str, Any] | None = None,
        *,
        capture_content: bool = False,
    ):
        self._client = client
        self._propagate_attributes = propagate_attributes
        self._run_id = run_id
        self._case_id = case_id
        self._metadata = {"run_id": run_id, "case_id": case_id, **(metadata or {})}
        self.capture_content = capture_content

    @contextmanager
    def _observation(
        self,
        handle: SpanHandle,
        *,
        root: bool = False,
        **options: Any,
    ) -> Iterator[None]:
        stack = ExitStack()
        observation = None
        error_type = None
        try:
            try:
                if root and self._run_id:
                    options["trace_context"] = {
                        "trace_id": self._client.create_trace_id(seed=self._run_id),
                    }
                observation = stack.enter_context(
                    self._client.start_as_current_observation(**options)
                )
                if root:
                    tag = self._metadata.get("mode")
                    stack.enter_context(
                        self._propagate_attributes(
                            session_id=self._case_id or None,
                            metadata=self._metadata,
                            tags=[tag] if tag else None,
                        )
                    )
            except Exception:
                logger.debug("Langfuse observation 初始化失败")
            try:
                yield
            except BaseException as exc:
                error_type = type(exc).__name__
                raise
        finally:
            if observation is not None:
                try:
                    update: dict[str, Any] = {"output": handle.output}
                    if isinstance(handle, GenerationHandle):
                        update.update(model=handle.model, usage_details=handle.usage_details)
                    if error_type:
                        update.update(level="ERROR", status_message=error_type)
                    observation.update(**update)
                except Exception:
                    logger.debug("Langfuse observation 更新失败")
            try:
                # 不将应用异常交给 SDK，避免自动记录异常正文及栈。
                stack.close()
            except Exception:
                logger.debug("Langfuse observation 关闭失败")

    @contextmanager
    def run(self, input_data: dict[str, Any]) -> Iterator[SpanHandle]:
        handle = SpanHandle()
        with self._observation(
            handle,
            root=True,
            name="vulnfixloop-run",
            as_type="agent",
            input={**self._metadata, **input_data},
        ):
            yield handle

    @contextmanager
    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
        *,
        as_type: str = "span",
    ) -> Iterator[SpanHandle]:
        handle = SpanHandle()
        with self._observation(
            handle, name=name, as_type=as_type, input=input_data, metadata=metadata
        ):
            yield handle

    @contextmanager
    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        metadata: dict[str, Any] | None = None,
        *,
        model_parameters: dict[str, Any] | None = None,
    ) -> Iterator[GenerationHandle]:
        handle = GenerationHandle(model=model)
        with self._observation(
            handle,
            name=name,
            as_type="generation",
            input=input_data,
            model=model,
            metadata=metadata,
            model_parameters=model_parameters,
        ):
            yield handle

    def flush(self) -> None:
        try:
            self._client.flush()
        except Exception:
            logger.debug("Langfuse flush 失败")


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
        from langfuse import Langfuse, propagate_attributes
        from opentelemetry.sdk.trace import TracerProvider

        client = Langfuse(
            public_key=settings.public_key,
            secret_key=settings.secret_key,
            base_url=settings.host,
            tracer_provider=TracerProvider(shutdown_on_exit=False),
        )
        return LangfuseTracer(
            client,
            propagate_attributes,
            run_id,
            case_id,
            metadata,
            capture_content=settings.capture_content,
        )
    except ImportError:
        return NoopTracer()
    except Exception:
        logger.debug("Langfuse 初始化失败，已降级为 NoopTracer")
        return NoopTracer()
