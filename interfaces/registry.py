"""Provider registry independent from concrete provider implementations."""

from collections.abc import Callable

from interfaces.provider import AIProvider

ProviderFactory = Callable[[], AIProvider]


class ProviderRegistry:
    """Register and instantiate provider adapters by stable name."""

    def __init__(self) -> None:
        self._factories: dict[str, ProviderFactory] = {}

    def register(self, name: str, factory: ProviderFactory) -> None:
        normalized = name.strip().lower()

        if not normalized:
            raise ValueError("Provider name must not be empty.")

        if normalized in self._factories:
            raise ValueError(f"Provider {normalized!r} is already registered.")

        self._factories[normalized] = factory

    def create(self, name: str) -> AIProvider:
        normalized = name.strip().lower()

        try:
            factory = self._factories[normalized]
        except KeyError as exc:
            raise KeyError(f"Unknown provider: {normalized!r}.") from exc

        return factory()

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._factories))
