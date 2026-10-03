"""ORVYN model artifact integrity verification."""

import hashlib
import re
from dataclasses import dataclass
from hmac import compare_digest
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote, urlparse

from providers.orvyn.contracts import (
    ORVYNModelIdentity,
)

_SHA256_PATTERN = re.compile(
    r"^[0-9a-f]{64}$"
)


@dataclass(frozen=True, slots=True)
class ORVYNArtifactVerification:
    """Result of verifying one exact ORVYN model artifact."""

    verified: bool
    model_id: str
    model_version: int
    artifact_reference: str
    expected_hash: str
    actual_hash: str | None
    reason: str

    def __post_init__(self) -> None:
        for name, value in (
            ("model_id", self.model_id),
            (
                "artifact_reference",
                self.artifact_reference,
            ),
            ("reason", self.reason),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be normalized."
                )

        if self.model_version <= 0:
            raise ValueError(
                "model_version must be positive."
            )

        if not _SHA256_PATTERN.fullmatch(
            self.expected_hash
        ):
            raise ValueError(
                "expected_hash must be SHA-256."
            )

        if (
            self.actual_hash is not None
            and not _SHA256_PATTERN.fullmatch(
                self.actual_hash
            )
        ):
            raise ValueError(
                "actual_hash must be SHA-256."
            )

        if self.verified and (
            self.actual_hash is None
            or not compare_digest(
                self.actual_hash,
                self.expected_hash,
            )
        ):
            raise ValueError(
                "verified artifact requires matching actual hash."
            )


class ORVYNArtifactVerifier(Protocol):
    """Verify artifact integrity without granting model authority."""

    def verify(
        self,
        model: ORVYNModelIdentity,
    ) -> ORVYNArtifactVerification:
        ...


def verification_matches_model(
    verification: ORVYNArtifactVerification,
    model: ORVYNModelIdentity,
) -> bool:
    """Require one verification to match the complete model identity."""

    return (
        verification.verified
        and verification.model_id
        == model.model_id
        and verification.model_version
        == model.version
        and verification.artifact_reference
        == model.artifact_reference
        and compare_digest(
            verification.expected_hash,
            model.artifact_hash,
        )
        and verification.actual_hash
        is not None
        and compare_digest(
            verification.actual_hash,
            model.artifact_hash,
        )
    )


class LocalFileORVYNArtifactVerifier:
    """Verify SHA-256 for artifacts inside one explicit local root."""

    def __init__(
        self,
        *,
        allowed_root: Path,
    ) -> None:
        try:
            resolved_root = allowed_root.resolve(
                strict=True
            )
        except OSError as exc:
            raise ValueError(
                "allowed artifact root must exist."
            ) from exc

        if not resolved_root.is_dir():
            raise ValueError(
                "allowed artifact root must be a directory."
            )

        self._allowed_root = resolved_root

    def verify(
        self,
        model: ORVYNModelIdentity,
    ) -> ORVYNArtifactVerification:
        path = self._resolve_reference(
            model.artifact_reference
        )

        if path is None:
            return self._result(
                model=model,
                verified=False,
                actual_hash=None,
                reason=(
                    "Artifact reference is not an allowed local file."
                ),
            )

        try:
            actual_hash = self._sha256(
                path
            )
        except OSError:
            return self._result(
                model=model,
                verified=False,
                actual_hash=None,
                reason="Artifact could not be read.",
            )

        verified = compare_digest(
            actual_hash,
            model.artifact_hash,
        )

        return self._result(
            model=model,
            verified=verified,
            actual_hash=actual_hash,
            reason=(
                "Artifact SHA-256 matches production identity."
                if verified
                else "Artifact SHA-256 does not match production identity."
            ),
        )

    def _resolve_reference(
        self,
        artifact_reference: str,
    ) -> Path | None:
        parsed = urlparse(
            artifact_reference
        )

        if parsed.scheme != "file":
            return None

        if parsed.netloc not in {
            "",
            "localhost",
        }:
            return None

        raw_path = unquote(
            parsed.path
        )

        candidate = Path(
            raw_path
        )

        if not candidate.is_absolute():
            return None

        try:
            resolved = candidate.resolve(
                strict=True
            )
        except OSError:
            return None

        if not resolved.is_file():
            return None

        if not resolved.is_relative_to(
            self._allowed_root
        ):
            return None

        return resolved

    @staticmethod
    def _sha256(
        path: Path,
    ) -> str:
        digest = hashlib.sha256()

        with path.open("rb") as artifact:
            while True:
                chunk = artifact.read(
                    1024 * 1024
                )

                if not chunk:
                    break

                digest.update(
                    chunk
                )

        return digest.hexdigest()

    @staticmethod
    def _result(
        *,
        model: ORVYNModelIdentity,
        verified: bool,
        actual_hash: str | None,
        reason: str,
    ) -> ORVYNArtifactVerification:
        return ORVYNArtifactVerification(
            verified=verified,
            model_id=model.model_id,
            model_version=model.version,
            artifact_reference=(
                model.artifact_reference
            ),
            expected_hash=model.artifact_hash,
            actual_hash=actual_hash,
            reason=reason,
        )
