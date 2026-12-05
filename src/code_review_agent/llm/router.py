"""
多 Provider 异构模型路由层（ModelRouter）

核心职责：
1. 解耦单例 AsyncOpenAI 客户端，按角色路由到不同模型家族（兼容 OpenAI-compatible / OpenRouter / LiteLLM）：
   - hunter_primary   : 主审查猎手（Mode A / Mode B）
   - hunter_secondary : 第二异构猎手（预留 Phase 2 双猎手并发 + hunter_primary 故障热备）
   - critic_primary   : 主异构证伪 Critic（Mode A 默认 + Mode B 席位 1）
   - critic_secondary : 第二异构证伪 Critic（Mode B 席位 2）
   - tie_breaker      : 高阶辩论终裁模型（Mode B 1:1 分歧时介入）
2. 启动时校验审-验异构约束（hunter_primary.provider != critic_primary.provider）：
   - 若仅配置单一 API Key / 同源家族，不阻塞 CI，自动降级并记入 degraded_models；
3. 运行时超时 / 429 限流 / 5xx 异常自动降级：
   - 单点调用支持按角色 Fallback 链自动切换备用 Provider；
   - 并发调用通过 asyncio.gather(..., return_exceptions=True) 隔离单路故障并统计 fallback 指标。
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    BadRequestError,
    InternalServerError,
    RateLimitError,
)

from code_review_agent.config import RoleModelSpec, Settings
from code_review_agent.observability.tracer import ReviewTracer

ROLES: tuple[str, ...] = (
    "hunter_primary",
    "hunter_secondary",
    "critic_primary",
    "critic_secondary",
    "tie_breaker",
    "incremental_recheck",
)

ROLE_FALLBACK_ORDER: dict[str, tuple[str, ...]] = {
    "hunter_primary": ("hunter_secondary", "critic_primary", "tie_breaker"),
    "hunter_secondary": ("hunter_primary", "critic_primary"),
    "critic_primary": ("critic_secondary", "tie_breaker", "hunter_primary"),
    "critic_secondary": ("critic_primary", "tie_breaker", "hunter_primary"),
    "tie_breaker": ("critic_primary", "critic_secondary", "hunter_primary"),
    "incremental_recheck": ("critic_primary", "critic_secondary", "hunter_primary"),
}

_NO_CUSTOM_TEMPERATURE_MODELS: set[str] = set()
_NO_JSON_OBJECT_MODELS: set[str] = set()


class ModelRouterError(RuntimeError):
    """所有候选与降级模型均调用失败时抛出。"""


@dataclass(frozen=True)
class ModelEndpoint:
    role: str
    model: str
    provider: str
    api_key: str | None
    base_url: str | None
    timeout_seconds: float = 45.0

    @property
    def is_available(self) -> bool:
        return bool(self.api_key) or self.provider.startswith("mock")


@dataclass
class ChatCallResult:
    role: str
    model: str
    provider: str
    response: Any
    prompt_tokens: int
    completion_tokens: int
    degraded_from: str | None = None


def infer_provider_family(
    model: str | None,
    base_url: str | None = None,
    explicit_provider: str | None = None,
) -> str:
    """
    根据显式声明、模型前缀/名称（含 OpenRouter vendor/model 格式）与 Base URL 推断模型家族，
    用于异构审-验分离校验（避免同源模型自证偏见）。
    """
    if explicit_provider and explicit_provider.strip():
        return explicit_provider.strip().lower()

    m = (model or "").strip().lower()
    if m.startswith("mock"):
        return m.split(":", 1)[0].replace("-", "_")

    if "/" in m:
        vendor = m.split("/", 1)[0]
        vendor_map = {
            "anthropic": "anthropic",
            "openai": "openai",
            "google": "google",
            "deepseek": "deepseek",
            "qwen": "qwen",
            "alibaba": "qwen",
            "meta-llama": "meta",
            "mistralai": "mistral",
            "x-ai": "xai",
            "z-ai": "zhipu",
            "moonshotai": "kimi",
            "moonshot": "kimi",
            "kimi": "kimi",
        }
        if vendor in vendor_map:
            return vendor_map[vendor]

    if "claude" in m or "anthropic" in m:
        return "anthropic"
    if "gemini" in m:
        return "google"
    if "deepseek" in m:
        return "deepseek"
    if "qwen" in m or "qwq" in m:
        return "qwen"
    if "kimi" in m or "moonshot" in m or m.startswith(("k1", "k2", "k3")):
        return "kimi"
    if m.startswith(("gpt-", "chatgpt-", "o1", "o3", "o4")):
        return "openai"
    if "llama" in m:
        return "meta"
    if "mistral" in m or "codestral" in m:
        return "mistral"
    if "glm" in m:
        return "zhipu"
    if "grok" in m:
        return "xai"

    url = (base_url or "").strip().lower()
    if "deepseek" in url:
        return "deepseek"
    if "anthropic" in url:
        return "anthropic"
    if "googleapis" in url or "generativelanguage" in url:
        return "google"
    if "dashscope" in url or "aliyuncs" in url:
        return "qwen"
    if "kimi.com" in url or "moonshot.cn" in url:
        return "kimi"
    if "bigmodel.cn" in url:
        return "zhipu"
    if "openai.com" in url:
        return "openai"

    return "openai_compatible"


def _extract_usage(resp: Any) -> tuple[int, int]:
    usage = getattr(resp, "usage", None)
    if usage is None:
        return 0, 0
    return (
        int(getattr(usage, "prompt_tokens", 0) or 0),
        int(getattr(usage, "completion_tokens", 0) or 0),
    )


def _is_retryable_provider_error(exc: BaseException) -> bool:
    if isinstance(
        exc,
        (
            TimeoutError,
            asyncio.TimeoutError,
            APITimeoutError,
            RateLimitError,
            APIConnectionError,
            InternalServerError,
        ),
    ):
        return True
    if isinstance(exc, APIStatusError):
        return exc.status_code in (408, 409, 429, 500, 502, 503, 504)
    return False


def load_model_acceptance_stats(feedback_dir: str | Path | None) -> dict[str, dict[str, Any]]:
    """
    Phase 4：加载由数据飞轮持久化的各模型线上真实采纳率/误报率统计（`feedback/model_performance.json`）。
    文件不存在时返回空字典（零侵入无副作用）。
    """
    if not feedback_dir:
        return {}
    p = Path(feedback_dir) / "model_performance.json"
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


class ModelRouter:
    """按角色管理多 Provider LLM 客户端、异构约束校验、按采纳率动态调优与故障优雅降级。"""

    def __init__(
        self,
        settings: Settings,
        client_factory: Callable[[ModelEndpoint], Any] | None = None,
        same_endpoint_retries: int = 1,
        retry_backoff_seconds: float = 1.0,
        *,
        model_stats: dict[str, dict[str, Any]] | None = None,
        min_tuning_samples: int = 5,
    ) -> None:
        self.settings = settings
        self.same_endpoint_retries = max(0, same_endpoint_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        self.use_mock = settings.use_mock
        self._client_factory = client_factory
        self._clients: dict[tuple[str | None, str | None, float], Any] = {}
        self._degraded_models: list[str] = []
        self.adaptive_adjustments: list[str] = []
        self.provider_fallback_count: int = 0
        self.endpoints: dict[str, ModelEndpoint] = self._build_endpoints(settings)
        if settings.enable_adaptive_routing:
            effective_stats = (
                model_stats
                if model_stats is not None
                else load_model_acceptance_stats(settings.feedback_dir)
            )
            if effective_stats:
                self._apply_adaptive_acceptance_tuning(effective_stats, min_samples=max(1, min_tuning_samples))
        self.is_heterogeneous: bool = self._validate_heterogeneity()

    def _resolve_role_endpoint(
        self,
        role: str,
        spec: RoleModelSpec,
        default_model: str,
        settings: Settings,
        mock_provider: str,
    ) -> ModelEndpoint:
        if settings.use_mock:
            model_name = spec.model or f"mock-{role}"
            provider = mock_provider if settings.enable_cross_model else "mock"
            return ModelEndpoint(
                role=role,
                model=model_name,
                provider=provider,
                api_key=None,
                base_url=None,
                timeout_seconds=settings.llm_timeout_seconds,
            )

        # 若角色自定义了 model 且未显式给 api_key，当其与默认 base_url 兼容（如 OpenRouter/LiteLLM）时复用主 key
        api_key = spec.api_key or settings.openai_api_key
        base_url = spec.base_url or settings.openai_base_url
        model = spec.model or default_model
        provider = infer_provider_family(model, base_url, spec.provider)
        return ModelEndpoint(
            role=role,
            model=model,
            provider=provider,
            api_key=api_key,
            base_url=base_url,
            timeout_seconds=settings.llm_timeout_seconds,
        )

    def _build_endpoints(self, settings: Settings) -> dict[str, ModelEndpoint]:
        fast_or_main = settings.fast_llm_model or settings.llm_model
        hp = self._resolve_role_endpoint(
            "hunter_primary",
            settings.hunter_primary,
            settings.llm_model,
            settings,
            mock_provider="mock_alpha",
        )
        cp = self._resolve_role_endpoint(
            "critic_primary",
            settings.critic_primary,
            fast_or_main,
            settings,
            mock_provider="mock_beta",
        )
        # Phase 2 Mode C：若未显式单独配置 hunter_secondary，但环境中已存在异构的 critic_primary，
        # 自动将其复用为第二异构猎手端点，使双 Provider 配置开箱即具备跨家族 Dual-Hunter 能力。
        hs_unconfigured = not any(
            (
                settings.hunter_secondary.model,
                settings.hunter_secondary.api_key,
                settings.hunter_secondary.base_url,
                settings.hunter_secondary.provider,
            )
        )
        if not settings.use_mock and hs_unconfigured and cp.provider != hp.provider and cp.is_available:
            hs = ModelEndpoint(
                role="hunter_secondary",
                model=cp.model,
                provider=cp.provider,
                api_key=cp.api_key,
                base_url=cp.base_url,
                timeout_seconds=settings.llm_timeout_seconds,
            )
        else:
            hs = self._resolve_role_endpoint(
                "hunter_secondary",
                settings.hunter_secondary,
                hp.model,
                settings,
                mock_provider="mock_beta",
            )
        cs = self._resolve_role_endpoint(
            "critic_secondary",
            settings.critic_secondary,
            cp.model,
            settings,
            mock_provider="mock_gamma",
        )
        tb = self._resolve_role_endpoint(
            "tie_breaker",
            settings.tie_breaker,
            settings.llm_model,
            settings,
            mock_provider="mock_omega",
        )
        # Phase 3.2：增量提交遗留告警轻量复核路由（优先独立 INCREMENTAL_RECHECK，否则复用轻量异构 critic_primary / fast_llm_model）
        ir_unconfigured = not any(
            (
                settings.incremental_recheck.model,
                settings.incremental_recheck.api_key,
                settings.incremental_recheck.base_url,
                settings.incremental_recheck.provider,
            )
        )
        if not settings.use_mock and ir_unconfigured and cp.is_available:
            ir = ModelEndpoint(
                role="incremental_recheck",
                model=settings.fast_llm_model or cp.model,
                provider=infer_provider_family(settings.fast_llm_model or cp.model, cp.base_url, cp.provider),
                api_key=cp.api_key,
                base_url=cp.base_url,
                timeout_seconds=settings.llm_timeout_seconds,
            )
        else:
            ir = self._resolve_role_endpoint(
                "incremental_recheck",
                settings.incremental_recheck,
                fast_or_main,
                settings,
                mock_provider="mock_light",
            )
        return {
            "hunter_primary": hp,
            "hunter_secondary": hs,
            "critic_primary": cp,
            "critic_secondary": cs,
            "tie_breaker": tb,
            "incremental_recheck": ir,
        }

    def _apply_adaptive_acceptance_tuning(
        self,
        model_stats: dict[str, dict[str, Any]],
        *,
        min_samples: int = 5,
        min_score_gain: float = 0.08,
    ) -> None:
        """
        Phase 4（按模型采纳率动态调优组合）：
        依据线上 PR 终态反馈计算的 `quality_score = finding_acceptance_rate - 0.5 * fp_dismiss_rate`，
        在不破坏 `hunter_primary.provider != critic_primary.provider` 异构审验边界的前提下，
        自动将高采纳/低误报模型晋升为主力角色。
        """
        def _lookup_stat(model_name: str) -> dict[str, Any] | None:
            st = model_stats.get(model_name)
            if not isinstance(st, dict):
                short = model_name.split("/", 1)[-1]
                st = next((v for k, v in model_stats.items() if k.split("/", 1)[-1] == short and isinstance(v, dict)), None)
            return st if isinstance(st, dict) else None

        def _score_of(model_name: str) -> tuple[int, float] | None:
            st = _lookup_stat(model_name)
            if not st:
                return None
            tot = int(st.get("total", 0) or 0)
            if tot < min_samples:
                return None
            if "quality_score" in st:
                return tot, float(st["quality_score"])
            acc_r = float(st.get("finding_acceptance_rate", 0.0) or 0.0)
            fp_r = float(st.get("fp_dismiss_rate", 0.0) or 0.0)
            return tot, round(acc_r - 0.5 * fp_r, 4)

        def _critic_score_of(model_name: str) -> tuple[int, float] | None:
            st = _lookup_stat(model_name)
            if not st or "critic_quality_score" not in st:
                return None
            c_tot = int(st.get("critic_total", 0) or 0)
            if c_tot < min_samples:
                return None
            return c_tot, float(st["critic_quality_score"])

        hp = self.endpoints["hunter_primary"]
        hs = self.endpoints["hunter_secondary"]
        cp = self.endpoints["critic_primary"]
        cs = self.endpoints["critic_secondary"]

        hp_sc = _score_of(hp.model)
        hs_sc = _score_of(hs.model)
        if (
            hp_sc is not None
            and hs_sc is not None
            and hs.is_available
            and (hs.model != hp.model or hs.provider != hp.provider)
            and (hs_sc[1] - hp_sc[1]) >= min_score_gain
        ):
            # 确认晋升 hs 为 hunter_primary 后仍能维持异构 Critic
            if hs.provider != cp.provider:
                self.endpoints["hunter_primary"] = replace(hs, role="hunter_primary")
                self.endpoints["hunter_secondary"] = replace(hp, role="hunter_secondary")
                self.adaptive_adjustments.append(
                    f"hunter_primary:{hp.model}({hp_sc[1]:+.2f})->{hs.model}({hs_sc[1]:+.2f})"
                )
            elif cs.is_available and cs.provider != hs.provider:
                # 同步将异构的 critic_secondary 旋转至 critic_primary，严格守住异构审验红线
                self.endpoints["hunter_primary"] = replace(hs, role="hunter_primary")
                self.endpoints["hunter_secondary"] = replace(hp, role="hunter_secondary")
                self.endpoints["critic_primary"] = replace(cs, role="critic_primary")
                self.endpoints["critic_secondary"] = replace(cp, role="critic_secondary")
                self.adaptive_adjustments.append(
                    f"paired_swap:hunter={hp.model}->{hs.model},critic={cp.model}->{cs.model}"
                )

        # 独立检查 critic_primary <-> critic_secondary 调优（仅当显式具备 Critic 维度独立核验质量指标时启用，避免误用 Hunter 采纳率替换 Critic）
        cur_hp = self.endpoints["hunter_primary"]
        cur_cp = self.endpoints["critic_primary"]
        cur_cs = self.endpoints["critic_secondary"]
        cp_sc = _critic_score_of(cur_cp.model)
        cs_sc = _critic_score_of(cur_cs.model)
        if (
            cp_sc is not None
            and cs_sc is not None
            and cur_cs.is_available
            and (cur_cs.model != cur_cp.model or cur_cs.provider != cur_cp.provider)
            and cur_cs.provider != cur_hp.provider
            and (cs_sc[1] - cp_sc[1]) >= min_score_gain
        ):
            self.endpoints["critic_primary"] = replace(cur_cs, role="critic_primary")
            self.endpoints["critic_secondary"] = replace(cur_cp, role="critic_secondary")
            self.adaptive_adjustments.append(
                f"critic_primary:{cur_cp.model}({cp_sc[1]:+.2f})->{cur_cs.model}({cs_sc[1]:+.2f})"
            )

    def _validate_heterogeneity(self) -> bool:
        """
        校验审-验异构约束：hunter_primary.provider != critic_primary.provider。
        若仅配置单一同源 Provider，记录优雅降级标记而不抛异常阻断流水线。
        """
        if not self.settings.enable_cross_model:
            return False

        hp = self.endpoints["hunter_primary"]
        cp = self.endpoints["critic_primary"]
        cs = self.endpoints["critic_secondary"]

        heterogeneous = True
        if hp.provider == cp.provider:
            heterogeneous = False
            self._record_degraded(
                f"critic_primary:homogenous_fallback({hp.provider}->{cp.model})"
            )
        if cp.provider == cs.provider and cp.model == cs.model:
            self._record_degraded(
                f"critic_secondary:homogenous_fallback({cs.provider}->{cs.model})"
            )
        return heterogeneous

    def _record_degraded(self, entry: str) -> None:
        if entry not in self._degraded_models:
            self._degraded_models.append(entry)

    @property
    def degraded_models(self) -> list[str]:
        return list(self._degraded_models)

    def get_endpoint(self, role: str) -> ModelEndpoint:
        if role not in self.endpoints:
            return self.endpoints["hunter_primary"]
        return self.endpoints[role]

    def _get_client(self, endpoint: ModelEndpoint) -> Any:
        if self._client_factory is not None:
            return self._client_factory(endpoint)
        key = (endpoint.api_key, endpoint.base_url, endpoint.timeout_seconds)
        if key not in self._clients:
            self._clients[key] = AsyncOpenAI(
                api_key=endpoint.api_key,
                base_url=endpoint.base_url,
                timeout=endpoint.timeout_seconds,
                max_retries=1,
            )
        return self._clients[key]

    def _candidate_chain(self, role: str) -> list[ModelEndpoint]:
        primary = self.get_endpoint(role)
        chain: list[ModelEndpoint] = [primary]
        seen = {(primary.provider, primary.model, primary.base_url, primary.api_key)}
        for fb_role in ROLE_FALLBACK_ORDER.get(role, ()):
            ep = self.endpoints[fb_role]
            sig = (ep.provider, ep.model, ep.base_url, ep.api_key)
            if sig not in seen and ep.is_available:
                seen.add(sig)
                chain.append(ep)
        if len(chain) == 1:
            # 单一 Provider 时没有可降级的备用端点：对同一端点做有限次退避重试，避免一次瞬时超时直接失败
            chain.extend([primary] * self.same_endpoint_retries)
        return chain

    async def chat(
        self,
        role: str,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | None = None,
        response_format: dict[str, Any] | None = None,
        temperature: float = 0.0,
        span_name: str | None = None,
        span_kind: str = "llm",
        span_meta: dict[str, Any] | None = None,
        tracer: ReviewTracer | None = None,
    ) -> ChatCallResult:
        """
        按角色发起 LLM 调用；若主 Provider 超时 / 429 限流 / 5xx 不可用，自动按降级链无缝切换。
        """
        if self.use_mock and self._client_factory is None:
            raise RuntimeError("Mock 模式下不应直接调用真实网络 chat()")

        candidates = self._candidate_chain(role)
        primary_ep = candidates[0]
        last_exc: BaseException | None = None

        for idx, ep in enumerate(candidates):
            if not ep.is_available and self._client_factory is None:
                last_exc = RuntimeError(f"角色 {ep.role} ({ep.model}) 未配置可用 API Key")
                continue

            if idx > 0 and ep is candidates[idx - 1] and self.retry_backoff_seconds:
                await asyncio.sleep(self.retry_backoff_seconds * idx)
            client = self._get_client(ep)
            kwargs: dict[str, Any] = {
                "model": ep.model,
                "messages": messages,
            }
            if ep.model not in _NO_CUSTOM_TEMPERATURE_MODELS:
                kwargs["temperature"] = temperature
            if tools:
                kwargs["tools"] = tools
                if tool_choice is not None:
                    kwargs["tool_choice"] = tool_choice
            if response_format is not None and not tools and ep.model not in _NO_JSON_OBJECT_MODELS:
                kwargs["response_format"] = response_format

            t0 = time.perf_counter()
            try:
                while True:
                    try:
                        resp = await asyncio.wait_for(
                            client.chat.completions.create(**kwargs),
                            timeout=ep.timeout_seconds,
                        )
                        break
                    except BadRequestError as exc:
                        # 兼容部分推理/编码模型（如 Kimi k3 / o1 / o3）不支持自定义 temperature 或 json_object
                        err_lower = str(exc).lower()
                        if "temperature" in kwargs and "temperature" in err_lower:
                            _NO_CUSTOM_TEMPERATURE_MODELS.add(ep.model)
                            kwargs.pop("temperature", None)
                            continue
                        if "response_format" in kwargs:
                            _NO_JSON_OBJECT_MODELS.add(ep.model)
                            kwargs.pop("response_format", None)
                            continue
                        raise
            except BaseException as exc:
                last_exc = exc
                if not _is_retryable_provider_error(exc):
                    raise
                self._handle_provider_failure(role, ep, candidates, idx, exc, tracer)
                continue

            p_tok, c_tok = _extract_usage(resp)
            degraded_from = primary_ep.model if idx > 0 else None
            if tracer:
                meta = {
                    **(span_meta or {}),
                    "role": role,
                    "model": ep.model,
                    "provider": ep.provider,
                }
                if degraded_from:
                    meta["degraded_from"] = degraded_from
                tracer.record_span(
                    span_name or f"{role}:chat",
                    span_kind,
                    t0,
                    meta,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                )
            return ChatCallResult(
                role=role,
                model=ep.model,
                provider=ep.provider,
                response=resp,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                degraded_from=degraded_from,
            )

        raise ModelRouterError(
            f"角色 {role} 所有候选模型均调用失败（共尝试 {len(candidates)} 个端点）: {last_exc}"
        ) from last_exc

    def _handle_provider_failure(
        self,
        role: str,
        failed_ep: ModelEndpoint,
        candidates: list[ModelEndpoint],
        idx: int,
        exc: BaseException,
        tracer: ReviewTracer | None,
    ) -> None:
        self.provider_fallback_count += 1
        next_model = candidates[idx + 1].model if idx + 1 < len(candidates) else "none"
        reason = f"{type(exc).__name__}"
        self._record_degraded(
            f"{role}:runtime_fallback({failed_ep.model}->{next_model}:{reason})"
        )
        if tracer is not None:
            tracer.record_provider_fallback(
                role=role,
                failed_model=failed_ep.model,
                fallback_model=next_model,
                reason=reason,
            )

    async def parallel_chat(
        self,
        calls: list[dict[str, Any]],
        *,
        tracer: ReviewTracer | None = None,
    ) -> list[ChatCallResult | BaseException]:
        """
        并发派发多个异构角色的 LLM 请求（用于 Mode B 双 Critic 投票或 Phase 2 双 Hunter），
        使用 asyncio.gather(..., return_exceptions=True) 确保单 Provider 故障不拖垮整体流程。
        """
        coros = [
            self.chat(
                role=spec["role"],
                messages=spec["messages"],
                tools=spec.get("tools"),
                tool_choice=spec.get("tool_choice"),
                response_format=spec.get("response_format"),
                temperature=spec.get("temperature", 0.0),
                span_name=spec.get("span_name"),
                span_kind=spec.get("span_kind", "critic"),
                span_meta=spec.get("span_meta"),
                tracer=tracer,
            )
            for spec in calls
        ]
        results = await asyncio.gather(*coros, return_exceptions=True)
        for spec, res in zip(calls, results):
            if isinstance(res, BaseException):
                role = spec["role"]
                ep = self.get_endpoint(role)
                self._record_degraded(
                    f"{role}:parallel_degraded({ep.model}:{type(res).__name__})"
                )
        return list(results)

    def role_summary(self) -> dict[str, str]:
        return {
            role: f"{ep.model} ({ep.provider})"
            for role, ep in self.endpoints.items()
        }

    def has_distinct_dual_hunters(self, record_if_homogenous: bool = False) -> bool:
        """检查 hunter_primary 与 hunter_secondary 是否具备差异化模型/家族以执行 Mode C 双猎手并行审查。"""
        hp = self.endpoints["hunter_primary"]
        hs = self.endpoints["hunter_secondary"]
        distinct = (hp.provider != hs.provider) or (hp.model != hs.model)
        if not distinct and record_if_homogenous:
            self._record_degraded(
                f"hunter_secondary:homogenous_fallback({hp.provider}->{hs.model})"
            )
        return distinct

    def select_heterogeneous_critic_role(
        self,
        hunter_provider: str | None,
        hunter_model: str | None = None,
        exclude_roles: set[str] | None = None,
    ) -> str:
        """为单模型独报告警或同源双席位挑选与原 Hunter 不同家族（次选不同模型）的异构 Critic 角色。"""
        excluded = exclude_roles or set()
        search_order = (
            "critic_primary",
            "critic_secondary",
            "tie_breaker",
            "hunter_primary",
            "hunter_secondary",
        )
        if hunter_provider:
            for cand_role in search_order:
                if cand_role in excluded:
                    continue
                ep = self.endpoints[cand_role]
                if ep.provider != hunter_provider and ep.is_available:
                    return cand_role
        if hunter_model:
            for cand_role in search_order:
                if cand_role in excluded:
                    continue
                ep = self.endpoints[cand_role]
                if ep.model != hunter_model and ep.is_available:
                    return cand_role
        for cand_role in ("critic_primary", "critic_secondary", "tie_breaker"):
            if cand_role not in excluded and self.endpoints[cand_role].is_available:
                return cand_role
        return "critic_primary"
