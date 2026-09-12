"""Provider-layer errors that do not expose vendor secrets."""


class AIProviderError(Exception):
    """Base exception for provider-layer failures."""


class ProviderConfigurationError(AIProviderError):
    """Raised when provider configuration is missing or invalid."""


class ProviderTransportError(AIProviderError):
    """Raised when communication with a provider fails."""


class ProviderResponseError(AIProviderError):
    """Raised when a provider returns an unusable response."""
