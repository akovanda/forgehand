"""Credential and synthetic-marker detection for local-only processing."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

_SENSITIVE_TEXT_PATTERNS = (
    (
        "conformance_marker",
        re.compile(r"SYNTHETIC-CONFORMANCE-[A-Za-z0-9_-]{1,128}"),
    ),
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "token",
        re.compile(
            r"(?<![A-Za-z0-9])(?:"
            r"sk-[A-Za-z0-9_-]{16,128}|"
            r"github_pat_[A-Za-z0-9_]{20,128}|"
            r"gh[pousr]_[A-Za-z0-9]{20,128}"
            r")(?![A-Za-z0-9])"
        ),
    ),
    (
        "credential",
        re.compile(
            r"(?<![A-Za-z0-9])(?:"
            r"AKIA[A-Z0-9]{16}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,128}"
            r")(?![A-Za-z0-9])"
        ),
    ),
)
_SENSITIVE_BYTES_PATTERNS = tuple(
    (category, re.compile(pattern.pattern.encode("ascii")))
    for category, pattern in _SENSITIVE_TEXT_PATTERNS
)
_SCANNER_TAIL_BYTES = 512


def sensitive_counts(text: str) -> Counter[str]:
    """Count recognizable secret forms without retaining the matched values."""

    counts: Counter[str] = Counter()
    for category, pattern in _SENSITIVE_TEXT_PATTERNS:
        count = len(pattern.findall(text))
        if count:
            counts[category] += count
    return counts


def value_contains_sensitive_input(value: Any) -> bool:
    """Return whether any request string contains a recognizable secret form."""

    if isinstance(value, str):
        return bool(sensitive_counts(value))
    if isinstance(value, Mapping):
        return any(
            value_contains_sensitive_input(key) or value_contains_sensitive_input(child)
            for key, child in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(value_contains_sensitive_input(child) for child in value)
    return False


class SensitiveByteScanner:
    """Incrementally classify secrets while retaining only a small overlap."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self._tail = b""
        self._bytes_seen = 0

    def feed(self, chunk: bytes) -> None:
        combined = self._tail + chunk
        base = self._bytes_seen - len(self._tail)
        for category, pattern in _SENSITIVE_BYTES_PATTERNS:
            for match in pattern.finditer(combined):
                if base + match.end() > self._bytes_seen:
                    self.counts[category] += 1
        self._bytes_seen += len(chunk)
        self._tail = combined[-_SCANNER_TAIL_BYTES:]
