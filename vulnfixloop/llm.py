"""统一 OpenAI 兼容模型客户端（供 Diagnosis、Patcher、Reviewer 复用）。"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import time
from typing import Any

import httpx

from .contracts import Usage
from .observability import NoopTracer, Tracer, load_dotenv


@dataclass(frozen=True)
class LLMConfig:
    api_base: str
    api_key: str
    model: str
    temperature: float = 0.0
    timeout_s: float = 60.0
    reasoning_effort: str | None = None

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "LLMConfig":
        load_dotenv(env_file)
        api_base = os.environ.get("VULNFIXLOOP_API_BASE", "https://api.openai.com/v1").strip()
        api_key = os.environ.get("VULNFIXLOOP_API_KEY", "").strip()
        model = os.environ.get("VULNFIXLOOP_MODEL", "gpt-4o-mini").strip()
        temperature = float(os.environ.get("VULNFIXLOOP_TEMPERATURE", "0.0"))
        timeout_s = float(os.environ.get("VULNFIXLOOP_TIMEOUT_S", "60"))
        raw_effort = os.environ.get("VULNFIXLOOP_REASONING_EFFORT", "").strip()
        return cls(
            api_base=api_base.rstrip("/"),
            api_key=api_key,
            model=model,
            temperature=temperature,
            timeout_s=timeout_s,
            reasoning_effort=raw_effort or None,
        )


@dataclass(frozen=True)
class LLMResponse:
    content: str
    model: str
    usage: Usage
    raw: dict[str, Any]


class OpenAICompatibleClient:
    """基于 httpx 的轻量 OpenAI 兼容 /chat/completions 客户端，自动上报 Langfuse。"""

    def __init__(
        self,
        config: LLMConfig,
        *,
        tracer: Tracer | None = None,
        post_fn: Callable[[str, dict[str, str], dict[str, Any], float], dict[str, Any]]
        | None = None,
    ):
        self.config = config
        self.tracer = tracer or NoopTracer()
        self._post_fn = post_fn or self._default_post

    @staticmethod
    def _default_post(
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        with httpx.Client(timeout=timeout_s) as client:
            response = client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            return response.json()

    def chat(
        self,
        messages: Sequence[dict[str, str]],
        *,
        name: str = "llm.chat",
        model: str | None = None,
        temperature: float | None = None,
        response_format: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> LLMResponse:
        if not self.config.api_key:
            raise ValueError("缺少 VULNFIXLOOP_API_KEY，请在本地 .env 或环境变量中配置")
        target_model = model or self.config.model
        payload: dict[str, Any] = {
            "model": target_model,
            "messages": list(messages),
            "temperature": self.config.temperature if temperature is None else temperature,
        }
        if response_format is not None:
            payload["response_format"] = response_format
        if self.config.reasoning_effort:
            payload["reasoning_effort"] = self.config.reasoning_effort

        url = f"{self.config.api_base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }

        generation_input: Any = (
            list(messages)
            if self.tracer.capture_content
            else {
                "message_count": len(payload["messages"]),
                "structured_response_requested": response_format is not None,
            }
        )
        with self.tracer.generation(
            name=name,
            model=target_model,
            input_data=generation_input,
            metadata=metadata,
            model_parameters={
                key: payload[key]
                for key in ("temperature", "reasoning_effort")
                if key in payload
            },
        ) as generation:
            started = time.perf_counter()
            raw = self._post_fn(url, headers, payload, self.config.timeout_s)
            duration_ms = max(1, int((time.perf_counter() - started) * 1000))

            choices = raw.get("choices") or []
            if not choices or "message" not in choices[0]:
                raise ValueError("模型返回格式异常：缺少 choices[0].message")
            content = choices[0]["message"].get("content") or ""
            raw_usage = raw.get("usage") or {}
            usage = Usage(
                tool_calls=0,
                prompt_tokens=int(raw_usage.get("prompt_tokens", 0) or 0),
                completion_tokens=int(raw_usage.get("completion_tokens", 0) or 0),
                duration_ms=duration_ms,
            )
            resolved_model = str(raw.get("model") or target_model)
            generation.model = resolved_model
            usage_details = {}
            if raw_usage.get("prompt_tokens") is not None:
                usage_details["input"] = usage.prompt_tokens
            if raw_usage.get("completion_tokens") is not None:
                usage_details["output"] = usage.completion_tokens
            reported_total = raw_usage.get("total_tokens")
            if isinstance(reported_total, int):
                usage_details["total"] = reported_total
            elif len(usage_details) == 2:
                usage_details["total"] = usage.prompt_tokens + usage.completion_tokens
            generation.usage_details = usage_details or None
            generation.set_output(
                content
                if self.tracer.capture_content
                else {"response_chars": len(content) if isinstance(content, str) else None}
            )
        return LLMResponse(content=content, model=resolved_model, usage=usage, raw=raw)
