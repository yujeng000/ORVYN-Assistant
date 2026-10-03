"""Fail-closed PHASE 13 AI task routing."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from interfaces.orchestration import (
    OrchestrationTask,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.registry import ProviderRegistry
from interfaces.security import AuthorizationResult


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RoutingFailureCode(StrEnum):
    POLICY_DENIED = "policy_denied"
    TASK_EXPIRED = "task_expired"
    INVALID_CONSTRAINT = "invalid_constraint"
    PROVIDER_NOT_FOUND = "provider_not_found"
    NO_ELIGIBLE_PROVIDER = "no_eligible_provider"


class TaskRoutingError(RuntimeError):
    """Structured fail-closed routing failure."""

    def __init__(
        self,
        code: RoutingFailureCode,
        message: str,
    ) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class RoutingDecision:
    task_id: str
    provider: ProviderIdentity
    reason: str


class TaskRouter:
    """Select one eligible provider without granting authority."""

    def __init__(
        self,
        registry: ProviderRegistry,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._registry = registry
        self._clock = clock

    def route(
        self,
        task: OrchestrationTask,
        authorization: AuthorizationResult,
    ) -> RoutingDecision:
        if not authorization.allowed:
            raise TaskRoutingError(
                RoutingFailureCode.POLICY_DENIED,
                "Task routing denied by security authorization.",
            )

        now = self._clock()

        if now >= task.expires_at:
            raise TaskRoutingError(
                RoutingFailureCode.TASK_EXPIRED,
                "Task expired before provider routing.",
            )

        (
            required_provider,
            preferred_provider,
            excluded_providers,
        ) = self._parse_constraints(
            task.constraints
        )

        candidates = tuple(
            provider
            for provider in self._registry.list()
            if self._is_eligible(
                provider=provider,
                task=task,
                required_provider=required_provider,
                excluded_providers=excluded_providers,
            )
        )

        if required_provider is not None:
            registered = self._registry.get(
                required_provider
            )

            if registered is None:
                raise TaskRoutingError(
                    RoutingFailureCode.PROVIDER_NOT_FOUND,
                    "Required provider is not registered.",
                )

        if not candidates:
            raise TaskRoutingError(
                RoutingFailureCode.NO_ELIGIBLE_PROVIDER,
                "No active provider satisfies task routing requirements.",
            )

        if required_provider is not None:
            selected = candidates[0]
            reason = "Selected explicitly required provider."

        elif preferred_provider is not None:
            preferred = next(
                (
                    provider
                    for provider in candidates
                    if provider.provider_id
                    == preferred_provider
                ),
                None,
            )

            if preferred is not None:
                selected = preferred
                reason = (
                    "Selected explicitly preferred eligible provider."
                )
            else:
                selected = candidates[0]
                reason = (
                    "Preferred provider was unavailable or ineligible; "
                    "selected first deterministic eligible provider."
                )

        else:
            selected = candidates[0]
            reason = (
                "Selected first deterministic eligible provider."
            )

        return RoutingDecision(
            task_id=task.task_id,
            provider=selected,
            reason=reason,
        )

    @staticmethod
    def _is_eligible(
        *,
        provider: ProviderIdentity,
        task: OrchestrationTask,
        required_provider: str | None,
        excluded_providers: frozenset[str],
    ) -> bool:
        if provider.status is not ProviderStatus.ACTIVE:
            return False

        if task.role not in provider.roles:
            return False

        if not task.requested_capabilities.issubset(
            provider.capabilities
        ):
            return False

        if (
            required_provider is not None
            and provider.provider_id != required_provider
        ):
            return False

        return (
            provider.provider_id
            not in excluded_providers
        )

    @staticmethod
    def _parse_constraints(
        constraints: tuple[str, ...],
    ) -> tuple[
        str | None,
        str | None,
        frozenset[str],
    ]:
        required_provider: str | None = None
        preferred_provider: str | None = None
        excluded: set[str] = set()

        for constraint in constraints:
            if constraint.startswith(
                "provider:"
            ):
                provider_id = constraint.removeprefix(
                    "provider:"
                ).strip()

                if not provider_id:
                    raise TaskRoutingError(
                        RoutingFailureCode.INVALID_CONSTRAINT,
                        "Required provider constraint is empty.",
                    )

                if required_provider is not None:
                    raise TaskRoutingError(
                        RoutingFailureCode.INVALID_CONSTRAINT,
                        "Multiple provider pin constraints are forbidden.",
                    )

                required_provider = provider_id
                continue

            if constraint.startswith(
                "prefer_provider:"
            ):
                provider_id = constraint.removeprefix(
                    "prefer_provider:"
                ).strip()

                if not provider_id:
                    raise TaskRoutingError(
                        RoutingFailureCode.INVALID_CONSTRAINT,
                        "Preferred provider constraint is empty.",
                    )

                if preferred_provider is not None:
                    raise TaskRoutingError(
                        RoutingFailureCode.INVALID_CONSTRAINT,
                        "Multiple provider preferences are forbidden.",
                    )

                preferred_provider = provider_id
                continue

            if constraint.startswith(
                "exclude_provider:"
            ):
                provider_id = constraint.removeprefix(
                    "exclude_provider:"
                ).strip()

                if not provider_id:
                    raise TaskRoutingError(
                        RoutingFailureCode.INVALID_CONSTRAINT,
                        "Excluded provider constraint is empty.",
                    )

                excluded.add(provider_id)
                continue

            raise TaskRoutingError(
                RoutingFailureCode.INVALID_CONSTRAINT,
                "Unsupported task routing constraint.",
            )

        if (
            required_provider is not None
            and preferred_provider is not None
        ):
            raise TaskRoutingError(
                RoutingFailureCode.INVALID_CONSTRAINT,
                "Provider pin and provider preference cannot be combined.",
            )

        if (
            required_provider is not None
            and required_provider in excluded
        ):
            raise TaskRoutingError(
                RoutingFailureCode.INVALID_CONSTRAINT,
                "Provider cannot be both required and excluded.",
            )

        if (
            preferred_provider is not None
            and preferred_provider in excluded
        ):
            raise TaskRoutingError(
                RoutingFailureCode.INVALID_CONSTRAINT,
                "Provider cannot be both preferred and excluded.",
            )

        return (
            required_provider,
            preferred_provider,
            frozenset(excluded),
        )
