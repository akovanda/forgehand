"""Loopback-only local model providers.

The small :class:`Provider` protocol is deliberately independent of HTTP so
offline tests and embedders can inject a deterministic implementation.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .errors import PolicyError, ProviderFailure

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "forgehand" / "config.toml"
PROVIDER_NAMES = ("ollama", "openai-compatible-local")
MAX_PROVIDER_RESPONSE_BYTES = 8_388_608


@dataclass(frozen=True)
class ProviderResponse:
    text: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    duration_ms: int | None = None


class Provider(Protocol):
    def complete(self, prompt: str, *, max_tokens: int, timeout_seconds: float) -> ProviderResponse:
        """Return one model response, or raise :class:`ProviderFailure`."""


@dataclass(frozen=True)
class ProviderConfig:
    provider: str = "ollama"
    endpoint: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5-coder:7b"


def validate_loopback_endpoint(endpoint: str) -> str:
    if (
        not isinstance(endpoint, str)
        or len(endpoint) > 2_048
        or any(ord(character) <= 32 or ord(character) == 127 for character in endpoint)
    ):
        raise PolicyError("invalid provider endpoint")
    parsed = urllib.parse.urlsplit(endpoint)
    try:
        port = parsed.port
    except ValueError as exc:
        raise PolicyError("invalid provider endpoint port") from exc
    if port is not None and not 1 <= port <= 65_535:
        raise PolicyError("invalid provider endpoint port")
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise PolicyError("invalid provider endpoint")
    hostname = parsed.hostname.rstrip(".").lower()
    if hostname == "localhost":
        pass
    else:
        try:
            if not ipaddress.ip_address(hostname).is_loopback:
                raise PolicyError("provider endpoint is not loopback")
        except ValueError as exc:
            raise PolicyError("provider endpoint is not a loopback literal") from exc
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _verify_resolved_loopback(endpoint: str) -> None:
    parsed = urllib.parse.urlsplit(endpoint)
    hostname = parsed.hostname
    assert hostname is not None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ProviderFailure("local provider name resolution failed") from exc
    if not addresses:
        raise ProviderFailure("local provider did not resolve")
    for result in addresses:
        address = result[4][0]
        try:
            if not ipaddress.ip_address(address).is_loopback:
                raise PolicyError("provider resolved outside loopback")
        except ValueError as exc:
            raise PolicyError("provider resolved to an invalid address") from exc


def load_config(path: Path | None = None) -> ProviderConfig:
    config_path = path or DEFAULT_CONFIG_PATH
    if not config_path.exists():
        config = ProviderConfig()
        validate_loopback_endpoint(config.endpoint)
        return config
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError("invalid Forgehand configuration") from exc
    if set(raw) != {"provider"} or not isinstance(raw["provider"], dict):
        raise PolicyError("configuration has unknown fields")
    section = raw["provider"]
    if set(section) != {"name", "endpoint", "model"}:
        raise PolicyError("provider configuration has unknown or missing fields")
    if not all(isinstance(section[key], str) and section[key] for key in section):
        raise PolicyError("provider configuration values must be nonempty strings")
    if section["name"] not in PROVIDER_NAMES:
        raise PolicyError("unknown provider")
    if len(section["model"]) > 256 or any(
        ord(character) < 32 or ord(character) == 127 for character in section["model"]
    ):
        raise PolicyError("invalid model name")
    return ProviderConfig(
        section["name"],
        validate_loopback_endpoint(section["endpoint"]),
        section["model"],
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise PolicyError("provider redirects are disabled")


class HTTPProvider:
    """Shared, bounded urllib transport."""

    def __init__(self, config: ProviderConfig) -> None:
        if config.provider not in PROVIDER_NAMES:
            raise PolicyError("unknown provider")
        self.config = ProviderConfig(
            config.provider,
            validate_loopback_endpoint(config.endpoint),
            config.model,
        )

    def _post(self, route: str, payload: dict[str, Any], timeout_seconds: float) -> dict[str, Any]:
        _verify_resolved_loopback(self.config.endpoint)
        url = f"{self.config.endpoint}{route}"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )
        try:
            with opener.open(request, timeout=max(0.1, timeout_seconds)) as response:
                declared = response.headers.get("Content-Length")
                if declared is not None and int(declared) > MAX_PROVIDER_RESPONSE_BYTES:
                    raise ProviderFailure("provider response exceeded limit")
                body = response.read(MAX_PROVIDER_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise ProviderFailure("local provider request failed") from exc
        if len(body) > MAX_PROVIDER_RESPONSE_BYTES:
            raise ProviderFailure("provider response exceeded limit")
        try:
            value = json.loads(body.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ProviderFailure("provider returned invalid JSON") from exc
        if not isinstance(value, dict):
            raise ProviderFailure("provider returned invalid response")
        return value


class OllamaProvider(HTTPProvider):
    def complete(self, prompt: str, *, max_tokens: int, timeout_seconds: float) -> ProviderResponse:
        started = time.monotonic()
        value = self._post(
            "/api/generate",
            {
                "model": self.config.model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"num_predict": max_tokens},
            },
            timeout_seconds,
        )
        text = value.get("response")
        if not isinstance(text, str):
            raise ProviderFailure("provider response omitted text")
        input_tokens = value.get("prompt_eval_count")
        output_tokens = value.get("eval_count")
        return ProviderResponse(
            text,
            (
                input_tokens
                if isinstance(input_tokens, int)
                and not isinstance(input_tokens, bool)
                and input_tokens >= 0
                else None
            ),
            (
                output_tokens
                if isinstance(output_tokens, int)
                and not isinstance(output_tokens, bool)
                and output_tokens >= 0
                else None
            ),
            int((time.monotonic() - started) * 1_000),
        )


class OpenAICompatibleLocalProvider(HTTPProvider):
    def complete(self, prompt: str, *, max_tokens: int, timeout_seconds: float) -> ProviderResponse:
        started = time.monotonic()
        value = self._post(
            "/v1/chat/completions",
            {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": max_tokens,
                "temperature": 0,
            },
            timeout_seconds,
        )
        try:
            text = value["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderFailure("provider response omitted text") from exc
        if not isinstance(text, str):
            raise ProviderFailure("provider response omitted text")
        usage = value.get("usage", {})
        input_tokens = usage.get("prompt_tokens") if isinstance(usage, dict) else None
        output_tokens = usage.get("completion_tokens") if isinstance(usage, dict) else None
        return ProviderResponse(
            text,
            (
                input_tokens
                if isinstance(input_tokens, int)
                and not isinstance(input_tokens, bool)
                and input_tokens >= 0
                else None
            ),
            (
                output_tokens
                if isinstance(output_tokens, int)
                and not isinstance(output_tokens, bool)
                and output_tokens >= 0
                else None
            ),
            int((time.monotonic() - started) * 1_000),
        )


def make_provider(config: ProviderConfig) -> Provider:
    if config.provider == "ollama":
        return OllamaProvider(config)
    if config.provider == "openai-compatible-local":
        return OpenAICompatibleLocalProvider(config)
    raise PolicyError("unknown provider")
