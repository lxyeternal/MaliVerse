"""Unified LLM and embedding client used across PkgGuard.

Routes chat completions and embeddings to one of four providers
(`openai`, `azure`, `ollama`, `custom`) configured via the DB `settings` collection (admin console).
The LLM provider and the embedding provider are configured independently.
"""

import json
import logging
import os
import re
import time
from itertools import islice
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
import openai
import requests
import tiktoken
from openai import AzureOpenAI
from tenacity import (
    retry,
    retry_if_not_exception_type,
    stop_after_attempt,
    wait_random_exponential,
)


SUPPORTED_PROVIDERS = ("openai", "azure", "ollama", "custom")

DEFAULT_TOKEN_COUNTING_MODEL = "gpt-3.5-turbo-16k-0613"
DEFAULT_EMBEDDING_ENCODING = "cl100k_base"

KNOWN_TOKEN_MODELS = frozenset({
    "gpt-3.5-turbo-0613",
    "gpt-3.5-turbo-16k-0613",
    "gpt-4-0314",
    "gpt-4-32k-0314",
    "gpt-4-0613",
    "gpt-4-32k-0613",
})



# --- quota / auth circuit breaker, one per credential (endpoint + key) in the process.
# Keyed by credential because platforms can have their own keys: pyguard exhausting
# its key must not stop a userdetect call in the same process that uses another key.
_NON_RETRYABLE_MARKERS = ("quota exceeded", "permission_error", "insufficient_quota",
                          "invalid api key", "incorrect api key", "authentication",
                          "error code: 401", "error code: 403", "error code: 400")
_BREAKERS: Dict[str, Dict] = {}
_BREAKER_SECONDS = int(os.getenv("LLM_BREAKER_SECONDS", "120"))


def _is_non_retryable(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(m in msg for m in _NON_RETRYABLE_MARKERS)


def _credential_key(client) -> str:
    import hashlib
    raw = f"{getattr(client, 'base_url', '')}|{getattr(client, 'api_key', '')}"
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def _open_breaker(key: str, reason: str) -> None:
    b = _BREAKERS.setdefault(key, {"until": 0.0, "reason": "", "last_log": 0.0})
    b["until"] = time.time() + _BREAKER_SECONDS
    b["reason"] = reason[:200]


def _breaker_open(key: str) -> bool:
    b = _BREAKERS.get(key)
    now = time.time()
    if not b or now >= b["until"]:
        return False
    if now - b["last_log"] > 60:
        b["last_log"] = now
        logging.warning(f"[llm] breaker open for {int(b['until'] - now)}s more "
                        f"(last error: {b['reason'][:120]})")
    return True


class LLMAgent:
    # ------------------------------------------------------------------ #
    # Construction & configuration
    # ------------------------------------------------------------------ #

    def __init__(self) -> None:
        current_file = Path(__file__).resolve()
        self.config_path = current_file.parent.parent / "configs" / "llm_config.json"
        self.config = self._load_config()

        self.query_type = self.config.get("query_type", "openai")
        self.embedding_backend = self.config.get("embedding_backend", "openai")
        self._validate_provider("query_type", self.query_type)
        self._validate_provider("embedding_backend", self.embedding_backend)

        self.max_attempts = self.config.get("max_attempts", 5)
        self.max_token_length = self.config.get("max_token_length", 16000)
        self.embedding_max_tokens = self.config.get("embedding_max_tokens", 8191)
        self.embedding_retries = self.config.get("embedding_retries", 5)
        self.embedding_wait_time = self.config.get("embedding_wait_time", 3)

        self._init_llm_client()
        self._init_embedding_client()

        self.json_patterns = [
            r"```json\s*(\{.*?\})\s*```",
            r"```\s*(\{.*?\})\s*```",
            r"(\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})",
            r"Answer:\s*(\{.*?\})",
            r"Result:\s*(\{.*?\})",
            r"Final answer:\s*(\{.*?\})",
        ]
        self.reasoning_end_indicators = [
            "final answer:", "answer:", "result:", "conclusion:",
            "final result:", "output:", "response:", "solution:",
        ]

    def _load_config(self) -> Dict:
        # Config now lives in the `settings` collection, not llm_config.json (deleted).
        # The file is optional; the DB overlay MUST run even when it is absent, so
        # always start from the file (if any) and overlay settings on top.
        config: Dict = {}
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "r", errors="ignore") as f:
                    config = json.load(f)
            except Exception as e:
                logging.error(f"Error loading config from {self.config_path}: {e}")
                config = {}
        else:
            logging.info(f"No file config at {self.config_path}; using DB settings only")
        return self._apply_settings_overlay(config)

    @staticmethod
    def _apply_settings_overlay(config: Dict) -> Dict:
        """Overlay platform `settings` onto the file config so providers, models,
        credentials and the embedding backend can all be changed from the admin
        console WITHOUT a rebuild. Three independent overlays, each a no-op when its
        setting is absent / Mongo is unreachable, so default behavior == the file's:

          1. settings.secrets.providers — relay {base_url,api_key} → the `custom`
             provider blocks (LLM + embedding); openai {api_key} → the `openai`
             blocks. Resolved per platform (providers.by_platform.<platform>, else
             the shared keys) so one platform draining its quota leaves the others up.
          2. settings.llm.embedding {provider,model} — selects embedding_backend.
          3. settings.llm.<LLM_CONTEXT or LLM_SERVICE_NAME> — per-service provider/
             model/reasoning (LLM_CONTEXT lets UserDetect pick its own model).
        """
        try:
            from runtime_config import get_section, provider_credentials, platform_of
        except Exception:
            return config
        try:
            llmp = config.setdefault("llm_providers", {})
            embp = config.setdefault("embedding_providers", {})
            service = os.getenv("LLM_CONTEXT") or os.getenv("LLM_SERVICE_NAME", "")

            # 1) Provider credentials (relay → custom, official → openai)
            provs = provider_credentials(platform_of(service))
            relay = provs.get("relay") or {}
            if relay.get("base_url") or relay.get("api_key"):
                for block in (llmp.setdefault("custom", {}), embp.setdefault("custom", {})):
                    if relay.get("base_url"):
                        block["api_base"] = relay["base_url"]
                    if relay.get("api_key"):
                        block["api_key"] = relay["api_key"]
            openai_p = provs.get("openai") or {}
            if openai_p.get("api_key"):
                llmp.setdefault("openai", {})["api_key"] = openai_p["api_key"]
                embp.setdefault("openai", {})["api_key"] = openai_p["api_key"]

            # 2) Embedding backend / model selection
            emb = (get_section("llm", {}) or {}).get("embedding") or {}
            if emb.get("provider"):
                config["embedding_backend"] = emb["provider"]
            if emb.get("model") and emb.get("provider") in embp:
                embp[emb["provider"]]["model"] = emb["model"]

            # 3) Per-service LLM provider/model
            svc =(get_section("llm", {}) or {}).get(service) if service else None
            if svc:
                provider = svc.get("provider")
                if provider and provider in llmp:
                    config["query_type"] = provider
                    if svc.get("model"):
                        llmp[provider]["model"] = svc["model"]
                    if "reasoning_mode" in svc:
                        llmp[provider]["reasoning_mode"] = bool(svc["reasoning_mode"])
                    if svc.get("reasoning_effort"):          # e.g. "low" for gpt-5.x on the relay
                        llmp[provider]["reasoning_effort"] = svc["reasoning_effort"]
                    logging.info(f"LLM overlay [{service}]: provider={provider}, model={llmp[provider].get('model')}")
                # Per-context embedding override. Only a service block that explicitly sets
                # `embedding_provider` gets one; every other context keeps the platform-wide
                # settings.llm.embedding. This exists so offline work (knowledge-base rebuild,
                # evaluation) can run on a different provider than the live pipeline without
                # touching the pipeline's configuration.
                if svc.get("embedding_provider"):
                    ep = svc["embedding_provider"]
                    config["embedding_backend"] = ep
                    if svc.get("embedding_model"):
                        embp.setdefault(ep, {})["model"] = svc["embedding_model"]
                    if svc.get("embedding_dimension"):
                        embp.setdefault(ep, {})["dimension"] = svc["embedding_dimension"]
                    logging.info(f"Embedding overlay [{service}]: provider={ep}, model={embp.get(ep, {}).get('model')}")
        except Exception as e:
            logging.warning(f"LLM settings overlay skipped: {e}")
        return config

    @staticmethod
    def loads_lenient(response):
        """Parse a model's JSON reply tolerantly.

        Models disagree on framing for the same prompt: some wrap the JSON in a
        ```json fence, some prepend reasoning prose (gpt-5.x/o-series), some emit
        a bare object/array. A raw json.loads on those returns/raises and callers
        that default to "benign"/empty on failure then silently drop real
        findings. Strip fences, then json.loads, then fall back to the first
        balanced {...} or [...] found in the text. Returns the parsed value or
        None (never raises)."""
        if response is None:
            return None
        if not isinstance(response, str):
            return response
        text = response.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[-1] if "\n" in text else text
            if text.endswith("```"):
                text = text[: text.rfind("```")]
            text = text.strip()
        for candidate in (text,):
            for strict in (True, False):   # strict=False tolerates raw newlines/control chars in strings
                try:
                    return json.loads(candidate, strict=strict)
                except (json.JSONDecodeError, ValueError):
                    pass
        m = re.search(r"[{\[].*[}\]]", text, re.DOTALL)
        if m:
            for strict in (True, False):
                try:
                    return json.loads(m.group(0), strict=strict)
                except (json.JSONDecodeError, ValueError):
                    pass
        return None

    @staticmethod
    def _needs_completion_tokens(model: str) -> bool:
        """Newer OpenAI reasoning models (gpt-5.x, o1/o3/o4 series) reject the
        legacy `max_tokens` + sampling params and require `max_completion_tokens`.
        Detect them so the correct request shape is sent even when an admin
        selects such a model without toggling reasoning_mode."""
        if not model:
            return False
        m = str(model).lower()
        if m.startswith(("o1", "o3", "o4")):
            return True
        # gpt-5, gpt-5.5, gpt-5-mini, ... (but not gpt-4.x / gpt-3.5)
        if re.match(r"^gpt-[5-9]", m):
            return True
        return False

    @staticmethod
    def _validate_provider(field: str, value: str) -> None:
        if value not in SUPPORTED_PROVIDERS:
            raise ValueError(
                f"Unsupported {field} '{value}'. Choose one of {SUPPORTED_PROVIDERS}."
            )

    def _provider_cfg(self, section: str, provider: str) -> Dict:
        section_cfg = self.config.get(section, {}) or {}
        cfg = section_cfg.get(provider)
        if not cfg:
            raise ValueError(
                f"Missing config block: {section}.{provider}. Set provider credentials in settings.secrets.providers (admin console)."
            )
        return cfg

    @staticmethod
    def _require(cfg: Dict, key: str, where: str):
        value = cfg.get(key)
        if value in (None, ""):
            raise ValueError(f"{where} requires '{key}' (set it in the admin console / settings)")
        return value

    # ------------------------------------------------------------------ #
    # Client initialization
    # ------------------------------------------------------------------ #

    def _init_llm_client(self) -> None:
        provider = self.query_type
        cfg = self._provider_cfg("llm_providers", provider)
        where = f"llm_providers.{provider}"

        self.reasoning_mode = bool(
            cfg.get("reasoning_mode", self.config.get("reasoning_mode", False))
        )
        self.reasoning_effort = cfg.get(
            "reasoning_effort",
            self.config.get("default_reasoning_effort"),
        )

        if provider == "openai":
            self.llm_client = openai.OpenAI(api_key=self._require(cfg, "api_key", where))
            self.llm_model = self._require(cfg, "model", where)
        elif provider == "azure":
            self.llm_client = AzureOpenAI(
                api_key=self._require(cfg, "api_key", where),
                api_version=self._require(cfg, "api_version", where),
                azure_endpoint=self._require(cfg, "api_base", where),
            )
            self.llm_model = self._require(cfg, "model", where)
        elif provider == "custom":
            self.llm_client = openai.OpenAI(
                api_key=self._require(cfg, "api_key", where),
                base_url=self._require(cfg, "api_base", where),
            )
            self.llm_model = self._require(cfg, "model", where)
        elif provider == "ollama":
            self.llm_client = None
            self.llm_model = self._require(cfg, "model", where)
            self.ollama_llm_host = cfg.get("host", "127.0.0.1")
            self.ollama_llm_port = cfg.get("port", 11434)
            self.ollama_llm_context = cfg.get("context_size", 65536)

    def _init_embedding_client(self) -> None:
        provider = self.embedding_backend
        cfg = self._provider_cfg("embedding_providers", provider)
        where = f"embedding_providers.{provider}"

        self.embedding_model = self._require(cfg, "model", where)
        self.dimension = int(
            cfg.get("dimension", self.config.get("embedding_dimension", 3072))
        )

        if provider == "openai":
            self.embedding_client = openai.OpenAI(
                api_key=self._require(cfg, "api_key", where)
            )
        elif provider == "azure":
            self.embedding_client = AzureOpenAI(
                api_key=self._require(cfg, "api_key", where),
                api_version=self._require(cfg, "api_version", where),
                azure_endpoint=self._require(cfg, "api_base", where),
            )
        elif provider == "custom":
            self.embedding_client = openai.OpenAI(
                api_key=self._require(cfg, "api_key", where),
                base_url=self._require(cfg, "api_base", where),
            )
        elif provider == "ollama":
            self.embedding_client = None
            self.ollama_embed_host = cfg.get("host", "127.0.0.1")
            self.ollama_embed_port = cfg.get("port", 11434)

    # ------------------------------------------------------------------ #
    # Token utilities
    # ------------------------------------------------------------------ #

    @staticmethod
    def num_tokens_from_messages(content, model: str = DEFAULT_TOKEN_COUNTING_MODEL) -> int:
        """Token count for arbitrary content (str/list/dict) using a tiktoken model."""
        if isinstance(content, (list, dict)):
            content = json.dumps(content, ensure_ascii=False)
        else:
            content = str(content)

        try:
            encoding = tiktoken.encoding_for_model(model)
        except KeyError:
            encoding = tiktoken.get_encoding(DEFAULT_EMBEDDING_ENCODING)

        if model in KNOWN_TOKEN_MODELS or model == "gpt-3.5-turbo-0301":
            return len(encoding.encode(content))
        if "gpt-3.5-turbo" in model:
            return LLMAgent.num_tokens_from_messages(content, model="gpt-3.5-turbo-0613")
        if "gpt-4" in model:
            return LLMAgent.num_tokens_from_messages(content, model="gpt-4-0613")
        return len(encoding.encode(content))

    def count_tokens(self, content: str, model: Optional[str] = None) -> int:
        if model is None:
            model = self.config.get("token_counting_model", DEFAULT_TOKEN_COUNTING_MODEL)
        content = str(content)
        try:
            encoding = tiktoken.encoding_for_model(model)
        except KeyError:
            logging.warning(f"Model {model} not found. Using cl100k_base encoding.")
            encoding = tiktoken.get_encoding(DEFAULT_EMBEDDING_ENCODING)
        return len(encoding.encode(content))

    def token_slice(self, content: str, token_limit: Optional[int] = None) -> List[str]:
        if token_limit is None:
            token_limit = self.config.get("token_slice_limit", 14000)

        encoding_model = self.config.get("token_counting_model", DEFAULT_TOKEN_COUNTING_MODEL)
        try:
            encoding = tiktoken.encoding_for_model(encoding_model)
        except KeyError:
            encoding = tiktoken.get_encoding(DEFAULT_EMBEDDING_ENCODING)

        tokens = encoding.encode(content)
        segments: List[str] = []
        cur: List[int] = []
        for tok in tokens:
            if len(cur) + 1 > token_limit:
                segments.append(encoding.decode(cur))
                cur = [tok]
            else:
                cur.append(tok)
        if cur:
            segments.append(encoding.decode(cur))
        return segments

    # ------------------------------------------------------------------ #
    # Reasoning-output post-processing
    # ------------------------------------------------------------------ #

    def _strip_thinking_tags(self, text: str) -> str:
        """Remove <think>...</think> blocks from reasoning-model outputs."""
        if not text or not isinstance(text, str):
            return text
        cleaned = re.sub(r"<think>.*?</think>\s*", "", text, flags=re.DOTALL | re.IGNORECASE)
        lower = cleaned.lower()
        if "</think>" in lower:
            idx = lower.rfind("</think>")
            cleaned = cleaned[idx + len("</think>"):]
        return cleaned.strip()

    def extract_json_from_reasoning_output(self, text: str) -> str:
        """Best-effort extraction of a JSON object embedded in reasoning prose."""
        if not text or not isinstance(text, str):
            return text

        # JSON-mode replies (and most gpt-5.x replies) are already the complete object.
        # Check that first: the regex patterns below match the innermost object and would
        # return one nested slice instead of the {"slices": [...]} wrapper.
        whole = text.strip()
        if whole.startswith("```"):
            whole = whole.split("\n", 1)[-1] if "\n" in whole else whole
            if whole.endswith("```"):
                whole = whole[: whole.rfind("```")]
            whole = whole.strip()
        if whole.startswith(("{", "[")):
            try:
                json.loads(whole)
                return whole
            except json.JSONDecodeError:
                pass

        for pattern in self.json_patterns:
            matches = re.findall(pattern, text, re.DOTALL | re.IGNORECASE)
            if matches:
                candidate = matches[-1].strip()
                try:
                    json.loads(candidate)
                    logging.info("Extracted JSON via regex pattern")
                    return candidate
                except json.JSONDecodeError:
                    continue

        text_lower = text.lower()
        best_start = -1
        for indicator in self.reasoning_end_indicators:
            pos = text_lower.rfind(indicator)
            if pos > best_start:
                best_start = pos + len(indicator)

        if best_start > 0:
            tail = text[best_start:].strip()
            for pattern in self.json_patterns:
                matches = re.findall(pattern, tail, re.DOTALL)
                if matches:
                    candidate = matches[0].strip()
                    try:
                        json.loads(candidate)
                        logging.info("Extracted JSON after reasoning indicator")
                        return candidate
                    except json.JSONDecodeError:
                        continue

        try:
            objects: List[str] = []
            depth = 0
            start = -1
            for i, ch in enumerate(text):
                if ch == "{":
                    if depth == 0:
                        start = i
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0 and start >= 0:
                        candidate = text[start:i + 1]
                        try:
                            json.loads(candidate)
                            objects.append(candidate)
                        except json.JSONDecodeError:
                            pass
                        start = -1
            if objects:
                logging.info("Extracted JSON via brace matching")
                return objects[-1]
        except Exception as e:
            logging.warning(f"JSON extraction error: {e}")

        logging.warning("Could not extract JSON from reasoning output, returning original text")
        return text

    def enhance_prompt_for_reasoning_model(
        self,
        messages: List[Dict[str, str]],
        require_json: bool = True,
    ) -> List[Dict[str, str]]:
        if not require_json:
            return messages
        enhanced = messages.copy()
        instruction = (
            "\n\nIMPORTANT: After your reasoning process, you must provide your final "
            "answer in valid JSON format. End your response with:\n\n"
            "Final Answer: {your_json_here}\n\n"
            "Make sure the JSON is properly formatted and valid."
        )
        if enhanced and enhanced[-1]["role"] == "user":
            enhanced[-1]["content"] = enhanced[-1]["content"] + instruction
        return enhanced

    # ------------------------------------------------------------------ #
    # Chat completion (public)
    # ------------------------------------------------------------------ #

    def perform_query(
        self,
        messages: List[Dict[str, str]],
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
        frequency_penalty: Optional[float] = None,
        presence_penalty: Optional[float] = None,
        response_format: Optional[Dict] = None,
        seed: Optional[int] = None,
        reasoning_effort: Optional[str] = None,
        extract_json: Optional[bool] = None,
    ) -> str:
        max_tokens = max_tokens or self.config.get("default_max_tokens", 16000)
        temperature = (
            temperature if temperature is not None
            else self.config.get("default_temperature", 0)
        )
        top_p = top_p if top_p is not None else self.config.get("default_top_p", 0.3)
        frequency_penalty = (
            frequency_penalty if frequency_penalty is not None
            else self.config.get("default_frequency_penalty", 0)
        )
        presence_penalty = (
            presence_penalty if presence_penalty is not None
            else self.config.get("default_presence_penalty", 0)
        )
        seed = seed if seed is not None else self.config.get("default_seed", 42)
        reasoning_effort = (
            reasoning_effort if reasoning_effort is not None
            else self.reasoning_effort
        )
        extract_json = (
            extract_json if extract_json is not None
            else self.config.get("default_extract_json", True)
        )

        is_reasoning = self.reasoning_mode or self._needs_completion_tokens(self.llm_model)

        if is_reasoning and extract_json:
            messages = self.enhance_prompt_for_reasoning_model(messages, True)

        if not is_reasoning and response_format is None:
            if self.config.get("auto_json_response", True):
                response_format = {"type": "json_object"}

        if self.query_type == "ollama":
            raw = self._ollama_query(
                messages, max_tokens, temperature, top_p,
                frequency_penalty, presence_penalty, response_format, seed,
            )
        else:
            raw = self._openai_compatible_query(
                messages, max_tokens, temperature, top_p,
                frequency_penalty, presence_penalty, response_format, seed,
                reasoning_effort,
            )

        if is_reasoning and isinstance(raw, str):
            raw = self._strip_thinking_tags(raw)
            if extract_json:
                raw = self.extract_json_from_reasoning_output(raw)

        return raw

    def _get_current_model(self) -> str:
        return getattr(self, "llm_model", "")

    # ------------------------------------------------------------------ #
    # Chat completion (transports)
    # ------------------------------------------------------------------ #

    def _build_chat_completion_params(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        top_p: float,
        frequency_penalty: float,
        presence_penalty: float,
        response_format: Optional[Dict],
        seed: int,
        reasoning_effort: Optional[str],
    ) -> Dict:
        params: Dict = {
            "model": self.llm_model,
            "messages": messages,
            "stream": False,
        }
        if self.reasoning_mode or self._needs_completion_tokens(self.llm_model):
            params["max_completion_tokens"] = max_tokens
            if reasoning_effort:
                params["reasoning_effort"] = reasoning_effort
            # gpt-5.x accepts JSON mode alongside max_completion_tokens (verified on the
            # relay with gpt-5.6-luna); without it the wrapper object is often dropped.
            if response_format:
                params["response_format"] = response_format
        else:
            params.update({
                "temperature": temperature,
                "top_p": top_p,
                "frequency_penalty": frequency_penalty,
                "presence_penalty": presence_penalty,
                "max_tokens": max_tokens,
                "seed": seed,
                "stop": None,
            })
            if response_format:
                params["response_format"] = response_format
            # Relay-hosted hybrid models (deepseek-v4-*, glm-5.*) think before answering
            # and the thinking shares max_tokens with the answer. With reasoning_mode off
            # we want answers only: on large inputs the thinking alone exhausted the 16k
            # budget (finish_reason=length, empty content). The relay honours the GLM/
            # DeepSeek `thinking` switch, which cut a 330 s empty reply to an 87 s valid one.
            if self.query_type == "custom" and self.config.get("disable_thinking", True):
                params["extra_body"] = {"thinking": {"type": "disabled"}}
        return params

    def _openai_compatible_query(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        top_p: float,
        frequency_penalty: float,
        presence_penalty: float,
        response_format: Optional[Dict],
        seed: int,
        reasoning_effort: Optional[str],
    ) -> str:
        wait_time = self.config.get("retry_wait_time", 10)
        wait_increment = self.config.get("retry_wait_increment", 5)

        cred = _credential_key(self.llm_client)
        if _breaker_open(cred):
            return ""

        for attempt in range(self.max_attempts):
            try:
                params = self._build_chat_completion_params(
                    messages, max_tokens, temperature, top_p,
                    frequency_penalty, presence_penalty, response_format, seed,
                    reasoning_effort,
                )
                completion = self.llm_client.chat.completions.create(**params)
                # Best-effort token-usage logging for the admin usage dashboard.
                try:
                    from runtime_config import log_llm_usage
                    u = getattr(completion, "usage", None)
                    if u is not None:
                        # cached (prompt) tokens — usage.prompt_tokens_details.cached_tokens;
                        # present on both the relay and official OpenAI. 0 when absent.
                        _ptd = getattr(u, "prompt_tokens_details", None)
                        _cached = ((_ptd.get("cached_tokens") if isinstance(_ptd, dict)
                                    else getattr(_ptd, "cached_tokens", 0)) or 0) if _ptd else 0
                        log_llm_usage(
                            os.getenv("LLM_CONTEXT") or os.getenv("LLM_SERVICE_NAME", ""),
                            self.query_type, self.llm_model,
                            getattr(u, "prompt_tokens", 0), getattr(u, "completion_tokens", 0),
                            int(_cached or 0),
                        )
                except Exception:
                    pass
                msg = completion.choices[0].message
                return getattr(msg, "content", None) or ""
            except Exception as e:
                # A quota / auth refusal will not change on retry. Retrying it anyway cost
                # 10+15+20+25 s of sleeps per LLM call, ~25 calls per analysed package —
                # every PkgMonitor worker blocked ~30 min per package and throughput
                # collapsed to zero when the relay's daily limit ran out (2026-09-21 04:50).
                # Fail immediately and open a short breaker so the next calls skip the
                # network entirely; the package is recorded as error and rescanned later.
                if _is_non_retryable(e):
                    _open_breaker(cred, str(e))
                    logging.warning(f"[{self.query_type}] non-retryable LLM error, failing fast: {str(e)[:160]}")
                    return ""
                logging.warning(f"[{self.query_type}] attempt {attempt + 1} failed: {e}")
                time.sleep(wait_time)
                wait_time += wait_increment
        return ""

    def _ollama_query(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float,
        top_p: float,
        frequency_penalty: float,
        presence_penalty: float,
        response_format: Optional[Dict],
        seed: int,
    ) -> str:
        wait_time = self.config.get("retry_wait_time", 10)
        wait_increment = self.config.get("retry_wait_increment", 5)

        url = f"http://{self.ollama_llm_host}:{self.ollama_llm_port}/api/chat"
        headers = {"Content-Type": "application/json"}

        payload: Dict = {
            "model": self.llm_model,
            "stream": False,
            "messages": messages,
        }
        options: Dict = {"num_ctx": self.ollama_llm_context}
        if self.reasoning_mode:
            options["num_predict"] = max_tokens
        else:
            options["temperature"] = temperature
            options["top_p"] = top_p
            options["seed"] = seed
            options["num_predict"] = max_tokens
            if response_format:
                payload["format"] = "json"
        payload["options"] = options

        for attempt in range(self.max_attempts):
            try:
                response = requests.post(
                    url, headers=headers, data=json.dumps(payload), timeout=600
                )
                response.raise_for_status()
                data = response.json()
                return data.get("message", {}).get("content", "") or ""
            except Exception as e:
                logging.warning(f"[ollama] attempt {attempt + 1} failed: {e}")
                time.sleep(wait_time)
                wait_time += wait_increment
        return ""

    # ------------------------------------------------------------------ #
    # Embedding (public + transports)
    # ------------------------------------------------------------------ #

    def generate_embedding(self, text: str) -> np.ndarray:
        if not text or not isinstance(text, str) or text.strip() == "":
            logging.warning("Invalid input text, returning zero vector")
            return np.zeros(self.dimension)

        provider = self.embedding_backend
        max_tokens = self.embedding_max_tokens
        encoding_name = DEFAULT_EMBEDDING_ENCODING

        def batched(iterable, n):
            it = iter(iterable)
            while (batch := tuple(islice(it, n))):
                yield batch

        def chunked_tokens(s, enc_name, chunk_length):
            encoding = tiktoken.get_encoding(enc_name)
            tokens = encoding.encode(s)
            yield from batched(tokens, chunk_length)

        @retry(
            wait=wait_random_exponential(min=1, max=20),
            stop=stop_after_attempt(6),
            retry=retry_if_not_exception_type(Exception),
        )
        def get_single_embedding(tokens_list, raw_chunk_text: str) -> List[float]:
            try:
                if provider in ("openai", "azure", "custom"):
                    if not getattr(self, "embedding_client", None):
                        raise ValueError(f"{provider} embedding client not initialized")
                    kwargs = {"input": tokens_list, "model": self.embedding_model}
                    if provider in ("openai", "azure"):
                        kwargs["dimensions"] = self.dimension
                    response = self.embedding_client.embeddings.create(**kwargs)
                    return response.data[0].embedding
                if provider == "ollama":
                    return self._ollama_embed_one(raw_chunk_text)
                raise ValueError(f"Unsupported embedding provider: {provider}")
            except Exception as e:
                logging.error(f"Embedding API call failed ({provider}): {e}")
                raise

        try:
            chunk_embeddings: List[List[float]] = []
            chunk_lens: List[int] = []
            encoding = tiktoken.get_encoding(encoding_name)

            for chunk_tokens in chunked_tokens(text, encoding_name, max_tokens):
                tokens_list = list(chunk_tokens)
                raw_chunk = encoding.decode(tokens_list)
                emb = get_single_embedding(tokens_list, raw_chunk)
                chunk_embeddings.append(emb)
                chunk_lens.append(len(tokens_list))

            if not chunk_embeddings:
                logging.error("Failed to generate any embeddings")
                return np.zeros(self.dimension)

            arr = np.array(chunk_embeddings, dtype=np.float32)
            if arr.shape[1] != self.dimension:
                logging.warning(
                    f"Embedding dim mismatch: got {arr.shape[1]}, expected {self.dimension}. "
                    f"Updating self.dimension to actual."
                )
                self.dimension = arr.shape[1]

            if len(arr) == 1:
                vec = arr[0]
                norm = np.linalg.norm(vec)
                return vec / norm if norm > 0 else vec

            weights = np.array(chunk_lens, dtype=np.float32)
            final = np.average(arr, axis=0, weights=weights)
            norm = np.linalg.norm(final)
            return final / norm if norm > 0 else final
        except Exception as e:
            logging.error(f"Failed to generate embedding: {e}")
            return np.zeros(self.dimension)

    def _ollama_embed_one(self, text_chunk: str) -> List[float]:
        url = f"http://{self.ollama_embed_host}:{self.ollama_embed_port}/api/embed"
        payload = {"model": self.embedding_model, "input": text_chunk}
        response = requests.post(url, json=payload, timeout=120)
        response.raise_for_status()
        data = response.json()
        if "embeddings" in data and data["embeddings"]:
            return data["embeddings"][0]
        if "embedding" in data and data["embedding"]:
            return data["embedding"]
        raise ValueError(f"Ollama embed response missing embeddings: {data}")


# ---------------------------------------------------------------------- #
# Self-test entry point
# ---------------------------------------------------------------------- #

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    agent = LLMAgent()

    print("=== Configuration ===")
    print(f"LLM provider:        {agent.query_type}")
    print(f"LLM model:           {agent._get_current_model()}")
    print(f"Reasoning mode:      {agent.reasoning_mode}")
    print(f"Reasoning effort:    {agent.reasoning_effort}")
    print(f"Embedding backend:   {agent.embedding_backend}")
    print(f"Embedding model:     {agent.embedding_model}")
    print(f"Embedding dimension: {agent.dimension}")

    print("\n=== Token Count ===")
    sample = "Python is a high-level, interpreted programming language with dynamic semantics."
    print(f"Text: {sample}")
    print(f"count_tokens     -> {agent.count_tokens(sample)}")
    print(f"static counter   -> {LLMAgent.num_tokens_from_messages(sample)}")

    print("\n=== Embedding ===")
    vec = agent.generate_embedding(sample)
    print(f"shape={vec.shape}, norm={np.linalg.norm(vec):.6f}")

    print("\n=== Chat Completion ===")
    test_messages = [
        {"role": "system", "content": "You are a useful assistant."},
        {"role": "user", "content": "Briefly introduce Python. Respond as JSON with keys 'name' and 'summary'."},
    ]
    response = agent.perform_query(test_messages)
    print("Raw response:")
    print(response)
    try:
        parsed = json.loads(response)
        print("Parsed JSON keys:", list(parsed.keys()))
    except Exception as e:
        print(f"(Response was not valid JSON: {e})")
