"""Fail-closed ORVYN-0.1 provider availability synchronization."""

from dataclasses import dataclass
from typing import Protocol

from interfaces.orchestration import ProviderStatus
from interfaces.registry import ProviderRegistry
from providers.orvyn.contracts import (
    ORVYN_PROVIDER_ID,
    ORVYNModelIdentity,
    ORVYNModelResolver,
)
from providers.orvyn.execution_binding import (
    InMemoryORVYNExecutionBindingStore,
    ORVYNExecutionBinding,
    ORVYNExecutionBindingStore,
)
from providers.orvyn.integrity import (
    ORVYNArtifactVerifier,
    verification_matches_model,
)


class ORVYNRuntimeProbe(Protocol):
    """Readiness assertion for one exact model identity."""

    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        ...


@dataclass(frozen=True, slots=True)
class ORVYNAvailabilityResult:
    provider_status: ProviderStatus
    model_version: int | None
    artifact_verified: bool
    runtime_available: bool
    reason: str


class ORVYNProviderAvailability:
    """Synchronize routing availability without lifecycle authority."""

    def __init__(
        self,
        *,
        registry: ProviderRegistry,
        resolver: ORVYNModelResolver,
        artifact_verifier: ORVYNArtifactVerifier,
        runtime_probe: ORVYNRuntimeProbe,
        binding_store: (
            ORVYNExecutionBindingStore | None
        ) = None,
    ) -> None:
        self._registry = registry
        self._resolver = resolver
        self._artifact_verifier = (
            artifact_verifier
        )
        self._runtime_probe = runtime_probe
        self._binding_store = (
            binding_store
            if binding_store is not None
            else InMemoryORVYNExecutionBindingStore()
        )

    def refresh(self) -> ORVYNAvailabilityResult:
        identity = self._registry.get(
            ORVYN_PROVIDER_ID
        )

        if identity is None:
            self._binding_store.clear()

            raise RuntimeError(
                "ORVYN provider is not registered."
            )

        if identity.status is ProviderStatus.REVOKED:
            return self._blocked(
                ProviderStatus.REVOKED,
                "Provider is administratively revoked.",
            )

        if identity.status is ProviderStatus.DISABLED:
            return self._blocked(
                ProviderStatus.DISABLED,
                "Provider is administratively disabled.",
            )

        model = self._resolver.resolve()

        if model is None:
            return self._unavailable(
                model_version=None,
                artifact_verified=False,
                reason=(
                    "No production ORVYN-0.1 model is bound."
                ),
            )

        try:
            verification = (
                self._artifact_verifier.verify(
                    model
                )
            )
        except Exception:
            return self._unavailable(
                model_version=model.version,
                artifact_verified=False,
                reason=(
                    "ORVYN artifact verification failed."
                ),
            )

        if not verification_matches_model(
            verification,
            model,
        ):
            return self._unavailable(
                model_version=model.version,
                artifact_verified=False,
                reason=(
                    "ORVYN artifact integrity validation failed."
                ),
            )

        try:
            runtime_available = (
                self._runtime_probe.available(
                    model
                )
            )
        except Exception:
            runtime_available = False

        if not runtime_available:
            return self._unavailable(
                model_version=model.version,
                artifact_verified=True,
                reason=(
                    "ORVYN runtime is unavailable for "
                    "the verified production model."
                ),
            )

        actual_hash = verification.actual_hash

        if actual_hash is None:
            return self._unavailable(
                model_version=model.version,
                artifact_verified=False,
                reason=(
                    "ORVYN artifact verification produced no digest."
                ),
            )

        self._binding_store.publish(
            ORVYNExecutionBinding(
                model=model,
                artifact_hash=actual_hash,
            )
        )

        try:
            self._registry.set_status(
                ORVYN_PROVIDER_ID,
                ProviderStatus.ACTIVE,
            )
        except Exception:
            self._binding_store.clear()
            raise

        return ORVYNAvailabilityResult(
            provider_status=ProviderStatus.ACTIVE,
            model_version=model.version,
            artifact_verified=True,
            runtime_available=True,
            reason=(
                "Production ORVYN-0.1 artifact and runtime "
                "are available."
            ),
        )

    def _unavailable(
        self,
        *,
        model_version: int | None,
        artifact_verified: bool,
        reason: str,
    ) -> ORVYNAvailabilityResult:
        self._binding_store.clear()

        self._registry.set_status(
            ORVYN_PROVIDER_ID,
            ProviderStatus.UNAVAILABLE,
        )

        return ORVYNAvailabilityResult(
            provider_status=ProviderStatus.UNAVAILABLE,
            model_version=model_version,
            artifact_verified=artifact_verified,
            runtime_available=False,
            reason=reason,
        )

    def _blocked(
        self,
        status: ProviderStatus,
        reason: str,
    ) -> ORVYNAvailabilityResult:
        self._binding_store.clear()

        return ORVYNAvailabilityResult(
            provider_status=status,
            model_version=None,
            artifact_verified=False,
            runtime_available=False,
            reason=reason,
        )
