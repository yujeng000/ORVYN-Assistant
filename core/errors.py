"""Base exception hierarchy for ORVYN-Assistant."""


class OrvynError(Exception):
    """Base exception for all ORVYN-specific errors."""


class ConfigurationError(OrvynError):
    """Raised when ORVYN configuration is invalid."""


class InitializationError(OrvynError):
    """Raised when a foundation component cannot initialize."""
