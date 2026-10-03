"""Groq provider adapter.

Groq is an external removable provider and is not part of the
provider-neutral ORVYN core.
"""

from providers.groq.config import GroqConfig
from providers.groq.provider import GroqProvider
from providers.groq.registration import (
    GROQ_PROVIDER_ID,
    groq_provider_identity,
    register_groq_provider,
)

__all__ = [
    "GROQ_PROVIDER_ID",
    "GroqConfig",
    "GroqProvider",
    "groq_provider_identity",
    "register_groq_provider",
]
