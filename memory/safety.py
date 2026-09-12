"""Secret detection boundary for memory persistence."""

import re
from typing import Protocol

from memory.contracts import MemoryPayload


class MemorySecretDetector(Protocol):
    def contains_secret(self, payload: MemoryPayload) -> bool:
        ...


class BasicMemorySecretDetector:
    """Conservative detector for common credential material."""

    _patterns = (
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        re.compile(
            r"\b(?:api[_ -]?key|password|passwd|secret|token)"
            r"\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE),
    )

    def contains_secret(self, payload: MemoryPayload) -> bool:
        candidate = payload.content or payload.reference or ""
        return any(pattern.search(candidate) for pattern in self._patterns)
