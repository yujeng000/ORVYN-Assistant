"""Content integrity primitives for PHASE 15 knowledge storage."""

import hashlib
import re
from threading import RLock
from typing import Protocol

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def content_sha256(content: str) -> str:
    """Return the SHA-256 digest of the exact UTF-8 content bytes."""

    if not isinstance(content, str):
        raise TypeError("content must be a string.")
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _require_sha256(content_hash: str) -> None:
    if not isinstance(content_hash, str) or not _SHA256_PATTERN.fullmatch(
        content_hash
    ):
        raise ValueError("content_hash must be a lowercase SHA-256 digest.")


class ContentHashIndex(Protocol):
    """Duplicate-detection boundary for accepted knowledge content."""

    def contains(self, content_hash: str) -> bool:
        ...

    def register(self, content_hash: str) -> bool:
        ...


class InMemoryContentHashIndex:
    """Thread-safe in-memory index of accepted content hashes."""

    def __init__(self) -> None:
        self._hashes: set[str] = set()
        self._lock = RLock()

    def contains(self, content_hash: str) -> bool:
        _require_sha256(content_hash)
        with self._lock:
            return content_hash in self._hashes

    def register(self, content_hash: str) -> bool:
        _require_sha256(content_hash)
        with self._lock:
            if content_hash in self._hashes:
                return False
            self._hashes.add(content_hash)
            return True
