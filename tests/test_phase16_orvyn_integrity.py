"""PHASE 16 ORVYN artifact-integrity tests."""

import hashlib
from pathlib import Path

from interfaces.orchestration import (
    ProviderStatus,
)
from interfaces.provider import (
    AIRequest,
    AIResponse,
)
from interfaces.registry import ProviderRegistry
from providers.orvyn import (
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
    LocalFileORVYNArtifactVerifier,
    ORVYNArtifactVerification,
    ORVYNModelIdentity,
    ORVYNProviderAvailability,
    register_orvyn_provider,
)
from tests.phase16_orvyn_support import (
    RejectingArtifactVerifier,
)


def _hash(
    content: bytes,
) -> str:
    return hashlib.sha256(
        content
    ).hexdigest()


def _model(
    *,
    artifact_reference: str,
    artifact_hash: str,
    version: int = 1,
) -> ORVYNModelIdentity:
    return ORVYNModelIdentity(
        model_id=ORVYN_MODEL_ID,
        version=version,
        artifact_reference=artifact_reference,
        artifact_hash=artifact_hash,
        base_model_reference="foundation:test-base",
    )


def test_local_file_verifier_accepts_exact_sha256(
    tmp_path: Path,
):
    content = b"phase16-orvyn-artifact"

    artifact = tmp_path / "model.bin"
    artifact.write_bytes(
        content
    )

    model = _model(
        artifact_reference=artifact.as_uri(),
        artifact_hash=_hash(content),
    )

    verifier = LocalFileORVYNArtifactVerifier(
        allowed_root=tmp_path,
    )

    result = verifier.verify(
        model
    )

    assert result.verified is True
    assert result.actual_hash == model.artifact_hash
    assert result.model_id == ORVYN_MODEL_ID
    assert result.model_version == 1


def test_local_file_verifier_rejects_hash_mismatch(
    tmp_path: Path,
):
    artifact = tmp_path / "model.bin"

    artifact.write_bytes(
        b"tampered artifact"
    )

    model = _model(
        artifact_reference=artifact.as_uri(),
        artifact_hash="0" * 64,
    )

    result = LocalFileORVYNArtifactVerifier(
        allowed_root=tmp_path,
    ).verify(
        model
    )

    assert result.verified is False
    assert result.actual_hash != model.artifact_hash


def test_local_file_verifier_rejects_non_file_reference(
    tmp_path: Path,
):
    model = _model(
        artifact_reference="artifact://orvyn-0.1/v1",
        artifact_hash="a" * 64,
    )

    result = LocalFileORVYNArtifactVerifier(
        allowed_root=tmp_path,
    ).verify(
        model
    )

    assert result.verified is False
    assert result.actual_hash is None


def test_local_file_verifier_rejects_file_outside_allowed_root(
    tmp_path: Path,
):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"

    allowed.mkdir()
    outside.mkdir()

    artifact = outside / "model.bin"
    content = b"outside"

    artifact.write_bytes(
        content
    )

    model = _model(
        artifact_reference=artifact.as_uri(),
        artifact_hash=_hash(content),
    )

    result = LocalFileORVYNArtifactVerifier(
        allowed_root=allowed,
    ).verify(
        model
    )

    assert result.verified is False


class StaticResolver:
    def __init__(
        self,
        model: ORVYNModelIdentity,
    ) -> None:
        self.model = model

    def resolve(
        self,
        model_id: str = ORVYN_MODEL_ID,
    ) -> ORVYNModelIdentity | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        return self.model


class CapturingProbe:
    def __init__(
        self,
        *,
        ready: bool = True,
    ) -> None:
        self.ready = ready
        self.calls = 0
        self.model: ORVYNModelIdentity | None = None

    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        self.calls += 1
        self.model = model
        return self.ready


class RegistryProvider:
    @property
    def name(self) -> str:
        return ORVYN_PROVIDER_ID

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="test",
            content="test",
        )


def _registry() -> ProviderRegistry:
    registry = ProviderRegistry()

    register_orvyn_provider(
        registry,
        RegistryProvider,
    )

    return registry


def test_failed_artifact_integrity_prevents_runtime_probe():
    model = _model(
        artifact_reference="artifact://orvyn-0.1/v1",
        artifact_hash="b" * 64,
    )

    probe = CapturingProbe()

    result = ORVYNProviderAvailability(
        registry=_registry(),
        resolver=StaticResolver(
            model
        ),
        artifact_verifier=RejectingArtifactVerifier(),
        runtime_probe=probe,
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.UNAVAILABLE
    )

    assert result.artifact_verified is False
    assert result.runtime_available is False
    assert probe.calls == 0


class WrongIdentityVerifier:
    def verify(
        self,
        model: ORVYNModelIdentity,
    ) -> ORVYNArtifactVerification:
        return ORVYNArtifactVerification(
            verified=True,
            model_id=model.model_id,
            model_version=model.version + 1,
            artifact_reference=model.artifact_reference,
            expected_hash=model.artifact_hash,
            actual_hash=model.artifact_hash,
            reason="Wrong version fixture.",
        )


def test_verifier_identity_mismatch_fails_closed():
    model = _model(
        artifact_reference="artifact://orvyn-0.1/v1",
        artifact_hash="c" * 64,
    )

    probe = CapturingProbe()

    result = ORVYNProviderAvailability(
        registry=_registry(),
        resolver=StaticResolver(
            model
        ),
        artifact_verifier=WrongIdentityVerifier(),
        runtime_probe=probe,
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.UNAVAILABLE
    )

    assert probe.calls == 0


class AcceptingVerifier:
    def verify(
        self,
        model: ORVYNModelIdentity,
    ) -> ORVYNArtifactVerification:
        return ORVYNArtifactVerification(
            verified=True,
            model_id=model.model_id,
            model_version=model.version,
            artifact_reference=model.artifact_reference,
            expected_hash=model.artifact_hash,
            actual_hash=model.artifact_hash,
            reason="Verified.",
        )


def test_runtime_probe_receives_exact_verified_model_identity():
    model = _model(
        artifact_reference="artifact://orvyn-0.1/v7",
        artifact_hash="d" * 64,
        version=7,
    )

    probe = CapturingProbe()

    result = ORVYNProviderAvailability(
        registry=_registry(),
        resolver=StaticResolver(
            model
        ),
        artifact_verifier=AcceptingVerifier(),
        runtime_probe=probe,
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.ACTIVE
    )

    assert result.artifact_verified is True
    assert result.runtime_available is True

    assert probe.calls == 1
    assert probe.model is model
    assert probe.model.version == 7
    assert probe.model.artifact_hash == "d" * 64
