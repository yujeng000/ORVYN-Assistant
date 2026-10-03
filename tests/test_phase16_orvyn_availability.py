"""PHASE 16 ORVYN provider availability tests."""

from dataclasses import dataclass

import pytest

from interfaces.orchestration import ProviderStatus
from interfaces.provider import (
    AIRequest,
    AIResponse,
)
from interfaces.registry import ProviderRegistry
from providers.orvyn import (
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
    ORVYNModelIdentity,
    ORVYNProviderAvailability,
    register_orvyn_provider,
)
from tests.phase16_orvyn_support import (
    AcceptingArtifactVerifier,
)

ARTIFACT_HASH = "b" * 64


def _model(
    version: int = 1,
) -> ORVYNModelIdentity:
    return ORVYNModelIdentity(
        model_id=ORVYN_MODEL_ID,
        version=version,
        artifact_reference=(
            f"artifact://orvyn-0.1/v{version}"
        ),
        artifact_hash=ARTIFACT_HASH,
        base_model_reference="foundation:temporary-base",
    )


@dataclass
class Resolver:
    model: ORVYNModelIdentity | None

    def resolve(
        self,
        model_id: str = ORVYN_MODEL_ID,
    ) -> ORVYNModelIdentity | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        return self.model


@dataclass
class Probe:
    ready: bool
    calls: int = 0

    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        self.calls += 1
        return self.ready


class ExplodingProbe:
    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        raise RuntimeError(
            "runtime probe unavailable"
        )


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
            model="orvyn-test",
            content="test",
        )


def _registry() -> ProviderRegistry:
    registry = ProviderRegistry()

    register_orvyn_provider(
        registry,
        RegistryProvider,
    )

    return registry


def test_orvyn_registration_starts_unavailable():
    registry = _registry()

    identity = registry.get(
        ORVYN_PROVIDER_ID
    )

    assert identity is not None
    assert (
        identity.status
        is ProviderStatus.UNAVAILABLE
    )

    with pytest.raises(RuntimeError):
        registry.create(
            ORVYN_PROVIDER_ID
        )


def test_missing_production_model_remains_unavailable():
    registry = _registry()
    probe = Probe(ready=True)

    result = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(model=None),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=probe,
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.UNAVAILABLE
    )
    assert result.model_version is None
    assert result.runtime_available is False
    assert probe.calls == 0


def test_production_model_without_runtime_remains_unavailable():
    registry = _registry()

    result = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model()
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=Probe(
            ready=False
        ),
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.UNAVAILABLE
    )
    assert result.model_version == 1
    assert result.runtime_available is False


def test_runtime_probe_failure_fails_closed():
    registry = _registry()

    result = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model()
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=ExplodingProbe(),
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.UNAVAILABLE
    )
    assert result.runtime_available is False


def test_production_model_and_runtime_activate_provider():
    registry = _registry()

    result = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model(version=2)
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=Probe(
            ready=True
        ),
    ).refresh()

    assert (
        result.provider_status
        is ProviderStatus.ACTIVE
    )
    assert result.model_version == 2
    assert result.runtime_available is True

    identity = registry.get(
        ORVYN_PROVIDER_ID
    )

    assert identity is not None
    assert (
        identity.status
        is ProviderStatus.ACTIVE
    )

    provider = registry.create(
        ORVYN_PROVIDER_ID
    )

    assert (
        provider.name
        == ORVYN_PROVIDER_ID
    )


@pytest.mark.parametrize(
    "administrative_status",
    (
        ProviderStatus.DISABLED,
        ProviderStatus.REVOKED,
    ),
)
def test_refresh_never_overrides_administrative_block(
    administrative_status: ProviderStatus,
):
    registry = _registry()

    registry.set_status(
        ORVYN_PROVIDER_ID,
        administrative_status,
    )

    probe = Probe(
        ready=True
    )

    result = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model()
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=probe,
    ).refresh()

    assert (
        result.provider_status
        is administrative_status
    )

    assert probe.calls == 0

    identity = registry.get(
        ORVYN_PROVIDER_ID
    )

    assert identity is not None
    assert (
        identity.status
        is administrative_status
    )


def test_active_provider_returns_to_unavailable_when_model_disappears():
    registry = _registry()

    ready_probe = Probe(
        ready=True
    )

    service = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model()
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=ready_probe,
    )

    assert (
        service.refresh().provider_status
        is ProviderStatus.ACTIVE
    )

    unavailable = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=None
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=ready_probe,
    ).refresh()

    assert (
        unavailable.provider_status
        is ProviderStatus.UNAVAILABLE
    )


def test_active_provider_returns_to_unavailable_when_runtime_fails():
    registry = _registry()

    active = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model()
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=Probe(
            ready=True
        ),
    )

    assert (
        active.refresh().provider_status
        is ProviderStatus.ACTIVE
    )

    unavailable = ORVYNProviderAvailability(
        registry=registry,
        resolver=Resolver(
            model=_model()
        ),
        artifact_verifier=AcceptingArtifactVerifier(),
        runtime_probe=Probe(
            ready=False
        ),
    ).refresh()

    assert (
        unavailable.provider_status
        is ProviderStatus.UNAVAILABLE
    )
