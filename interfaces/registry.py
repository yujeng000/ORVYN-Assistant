"""Provider registry independent from concrete provider implementations."""

from collections.abc import Callable
from dataclasses import dataclass, replace

from interfaces.orchestration import (
    AIRole,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.provider import AIProvider


ProviderFactory = Callable[[], AIProvider]


@dataclass(frozen=True, slots=True)
class ProviderRegistration:
    """Factory plus non-secret routing metadata."""

    identity: ProviderIdentity
    factory: ProviderFactory


class ProviderRegistry:
    """Register provider factories with PHASE 13 routing metadata."""

    def __init__(self) -> None:
        self._registrations: dict[str, ProviderRegistration] = {}

    def register(
        self,
        name: str,
        factory: ProviderFactory,
        *,
        identity: ProviderIdentity | None = None,
    ) -> None:
        normalized = name.strip().lower()

        if not normalized:
            raise ValueError("Provider name must not be empty.")

        if normalized in self._registrations:
            raise ValueError(
                f"Provider {normalized!r} is already registered."
            )

        resolved_identity = identity or ProviderIdentity(
            provider_id=normalized,
            provider_type="generic",
            display_name=normalized,
            roles=frozenset({AIRole.GENERAL}),
            capabilities=frozenset(),
        )

        if resolved_identity.provider_id.lower() != normalized:
            raise ValueError(
                "Provider identity must match registered provider name."
            )

        self._registrations[normalized] = ProviderRegistration(
            identity=resolved_identity,
            factory=factory,
        )

    def unregister(self, name: str) -> bool:
        normalized = name.strip().lower()

        return self._registrations.pop(normalized, None) is not None

    def get(self, name: str) -> ProviderIdentity | None:
        normalized = name.strip().lower()
        registration = self._registrations.get(normalized)

        if registration is None:
            return None

        return registration.identity

    def list(self) -> tuple[ProviderIdentity, ...]:
        return tuple(
            self._registrations[name].identity
            for name in sorted(self._registrations)
        )

    def create(self, name: str) -> AIProvider:
        normalized = name.strip().lower()

        try:
            registration = self._registrations[normalized]
        except KeyError as exc:
            raise KeyError(
                f"Unknown provider: {normalized!r}."
            ) from exc

        if registration.identity.status is not ProviderStatus.ACTIVE:
            raise RuntimeError(
                f"Provider {normalized!r} is not active."
            )

        provider = registration.factory()

        if provider.name.strip().lower() != normalized:
            raise RuntimeError(
                "Provider factory returned mismatched provider identity."
            )

        return provider

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._registrations))

    def find_by_role(
        self,
        role: AIRole,
        *,
        active_only: bool = True,
    ) -> tuple[ProviderIdentity, ...]:
        return tuple(
            identity
            for identity in self.list()
            if role in identity.roles
            and (
                not active_only
                or identity.status is ProviderStatus.ACTIVE
            )
        )

    def find_by_capability(
        self,
        capability: str,
        *,
        active_only: bool = True,
    ) -> tuple[ProviderIdentity, ...]:
        normalized = capability.strip()

        if not normalized:
            raise ValueError(
                "Provider capability must not be empty."
            )

        return tuple(
            identity
            for identity in self.list()
            if normalized in identity.capabilities
            and (
                not active_only
                or identity.status is ProviderStatus.ACTIVE
            )
        )

    def set_status(
        self,
        name: str,
        status: ProviderStatus,
    ) -> None:
        normalized = name.strip().lower()

        try:
            registration = self._registrations[normalized]
        except KeyError as exc:
            raise KeyError(
                f"Unknown provider: {normalized!r}."
            ) from exc

        self._registrations[normalized] = ProviderRegistration(
            identity=replace(
                registration.identity,
                status=status,
            ),
            factory=registration.factory,
        )
