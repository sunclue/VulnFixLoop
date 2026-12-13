"""可选的 Langfuse 调试追踪与零依赖 .env 读取。

设计原则：
- 未配置密钥或未安装 langfuse 时静默降级为 NoopTracer，不阻塞离线单测与无网批跑；
- 外部追踪异常绝不中断主修复循环；
- 本地 runs/<run_id>/trajectory.jsonl 始终是离线权威数据源。
"""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
import hashlib
import logging
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any
from uuid import uuid4

logger = logging.getLogger(__name__)


def derive_trace_id(run_id: str) -> str:
    """与 Langfuse.create_trace_id(seed=run_id) 一致的 32 位十六进制 trace_id。"""
    return hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:32]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return _json_safe(asdict(value))
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return str(value)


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


class LocalTraceTracer(Tracer):
    """本地结构化 Trace 记录器：按与 Langfuse v2 兼容的嵌套 schema 记录全部 observation。

    可在运行结束后通过 ``export_trace()`` 持久化到 ``runs/<run_id>/trace.json``，
    不受 Langfuse Cloud 留存期限或网络连通性影响。
    """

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
        self.trace_id = derive_trace_id(run_id) if run_id else uuid4().hex
        self.metadata = {"run_id": run_id, "case_id": case_id, **(metadata or {})}
        self.capture_content = capture_content
        self._lock = threading.Lock()
        self._local = threading.local()
        self._observations: list[tuple[int, dict[str, Any]]] = []
        self._seq = 0

    def _stack(self) -> list[str]:
        stack = getattr(self._local, "stack", None)
        if stack is None:
            stack = []
            self._local.stack = stack
        return stack

    @contextmanager
    def _record(
        self,
        handle: SpanHandle,
        *,
        name: str,
        as_type: str,
        input_data: Any,
        metadata: dict[str, Any] | None = None,
        model_parameters: dict[str, Any] | None = None,
        root: bool = False,
    ) -> Iterator[None]:
        stack = self._stack()
        parent_id = stack[-1] if stack else None
        obs_id = uuid4().hex[:16]
        is_root = root or parent_id is None
        start_iso = _utc_now_iso()
        start_mono = time.monotonic()
        with self._lock:
            self._seq += 1
            seq = self._seq

        stack.append(obs_id)
        error_type: str | None = None
        try:
            yield
        except BaseException as exc:
            error_type = type(exc).__name__
            raise
        finally:
            if stack and stack[-1] == obs_id:
                stack.pop()
            elif obs_id in stack:
                stack.remove(obs_id)
            end_iso = _utc_now_iso()
            duration_ms = max(0, int(round((time.monotonic() - start_mono) * 1000)))
            obs_metadata = _json_safe(dict(metadata or {}))
            if root:
                obs_metadata = {**_json_safe(self.metadata), **obs_metadata}
            record: dict[str, Any] = {
                "id": obs_id,
                "parentObservationId": parent_id,
                "traceId": self.trace_id,
                "name": name,
                "type": str(as_type or "span").upper(),
                "isRootObservation": is_root,
                "startTime": start_iso,
                "endTime": end_iso,
                "durationMs": duration_ms,
                "input": _json_safe(input_data),
                "output": _json_safe(handle.output),
                "model": handle.model if isinstance(handle, GenerationHandle) else None,
                "modelParameters": (
                    _json_safe(model_parameters)
                    if isinstance(handle, GenerationHandle) and model_parameters is not None
                    else None
                ),
                "usageDetails": (
                    _json_safe(dict(handle.usage_details))
                    if isinstance(handle, GenerationHandle) and handle.usage_details
                    else None
                ),
                "metadata": obs_metadata,
                "level": "ERROR" if error_type else "DEFAULT",
                "statusMessage": error_type,
                "sessionId": self.case_id or None,
            }
            with self._lock:
                self._observations.append((seq, record))

    @contextmanager
    def run(self, input_data: dict[str, Any]) -> Iterator[SpanHandle]:
        handle = SpanHandle()
        with self._record(
            handle,
            name="vulnfixloop-run",
            as_type="agent",
            input_data={**self.metadata, **input_data},
            root=True,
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
        with self._record(
            handle,
            name=name,
            as_type=as_type,
            input_data=input_data,
            metadata=metadata,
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
        with self._record(
            handle,
            name=name,
            as_type="generation",
            input_data=input_data,
            metadata=metadata,
            model_parameters=model_parameters,
        ):
            yield handle

    def export_trace(self) -> dict[str, Any]:
        with self._lock:
            ordered = [rec for _, rec in sorted(self._observations, key=lambda item: item[0])]
        return {
            "schema_version": 1,
            "source": "local",
            "trace_id": self.trace_id,
            "run_id": self.run_id,
            "case_id": self.case_id,
            "exported_at": _utc_now_iso(),
            "observation_count": len(ordered),
            "observations": ordered,
        }


class TeeTracer(Tracer):
    """将追踪事件同时分发给主追踪器（如 Langfuse）与副追踪器（如本地持久化）。

    主追踪器异常会被吞掉并降级，不影响副追踪器记录与主业务执行。
    """

    def __init__(self, primary: Tracer, secondary: Tracer):
        self._primary = primary
        self._secondary = secondary
        self.enabled = bool(primary.enabled or secondary.enabled)
        # 严格遵循 primary.capture_content，防止开启本地记录时向未授权远端泄漏正文。
        self.capture_content = bool(primary.capture_content)

    @contextmanager
    def _dispatch(
        self,
        primary_cm_fn,
        secondary_cm_fn,
        *,
        is_generation: bool = False,
        model: str | None = None,
    ):
        p_stack = ExitStack()
        p_handle: SpanHandle | None = None
        try:
            p_handle = p_stack.enter_context(primary_cm_fn())
        except Exception:
            logger.debug("TeeTracer primary 初始化失败，继续使用 secondary")
            p_stack.close()
            p_stack = ExitStack()

        with secondary_cm_fn() as s_handle:
            wrapper: SpanHandle = (
                GenerationHandle(model=model) if is_generation else SpanHandle()
            )
            exc_info: tuple[Any, Any, Any] = (None, None, None)
            try:
                yield wrapper
            except BaseException:
                exc_info = sys.exc_info()
                raise
            finally:
                s_handle.output = wrapper.output
                if is_generation and isinstance(s_handle, GenerationHandle) and isinstance(wrapper, GenerationHandle):
                    s_handle.model = wrapper.model
                    s_handle.usage_details = wrapper.usage_details
                if p_handle is not None:
                    try:
                        p_handle.output = wrapper.output
                        if is_generation and isinstance(p_handle, GenerationHandle) and isinstance(wrapper, GenerationHandle):
                            p_handle.model = wrapper.model
                            p_handle.usage_details = wrapper.usage_details
                    except Exception:
                        logger.debug("TeeTracer primary 更新失败")
                try:
                    p_stack.__exit__(*exc_info)
                except Exception:
                    logger.debug("TeeTracer primary 关闭失败")

    def run(self, input_data: dict[str, Any]):
        return self._dispatch(
            lambda: self._primary.run(input_data),
            lambda: self._secondary.run(input_data),
        )

    def span(
        self,
        name: str,
        input_data: Any = None,
        metadata: dict[str, Any] | None = None,
        *,
        as_type: str = "span",
    ):
        return self._dispatch(
            lambda: self._primary.span(name, input_data, metadata, as_type=as_type),
            lambda: self._secondary.span(name, input_data, metadata, as_type=as_type),
        )

    def generation(
        self,
        name: str,
        model: str,
        input_data: Any,
        metadata: dict[str, Any] | None = None,
        *,
        model_parameters: dict[str, Any] | None = None,
    ):
        return self._dispatch(
            lambda: self._primary.generation(
                name, model, input_data, metadata, model_parameters=model_parameters
            ),
            lambda: self._secondary.generation(
                name, model, input_data, metadata, model_parameters=model_parameters
            ),
            is_generation=True,
            model=model,
        )

    def flush(self) -> None:
        try:
            self._primary.flush()
        except Exception:
            logger.debug("TeeTracer primary flush 失败")
        self._secondary.flush()


def attach_local_trace(
    tracer: Tracer,
    *,
    run_id: str = "",
    case_id: str = "",
    metadata: dict[str, Any] | None = None,
    capture_content: bool | None = None,
) -> tuple[Tracer, LocalTraceTracer]:
    """为任意 Tracer 挂载本地结构化记录器，返回 (组合 Tracer, LocalTraceTracer)。"""
    if isinstance(tracer, LocalTraceTracer):
        return tracer, tracer
    if isinstance(tracer, NoopTracer):
        resolved_capture = bool(capture_content) if capture_content is not None else False
        local = LocalTraceTracer(
            run_id=run_id,
            case_id=case_id,
            metadata=metadata,
            capture_content=resolved_capture,
        )
        return local, local
    local = LocalTraceTracer(
        run_id=run_id,
        case_id=case_id,
        metadata=metadata,
        capture_content=bool(tracer.capture_content),
    )
    return TeeTracer(tracer, local), local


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
