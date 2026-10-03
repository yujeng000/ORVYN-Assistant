"""Explicit runtime bootstrap for the Groq external provider."""

from pathlib import Path

from config.provider_env import load_provider_env
from interfaces.registry import ProviderRegistration
from providers.groq.config import GroqConfig
from providers.groq.registration import groq_provider_registration


def load_groq_provider_registration(
    *,
    project_root: Path | None = None,
) -> ProviderRegistration:
    """Load Groq local env explicitly and return a registry registration.

    This function does not perform network access and does not register
    anything globally. The caller injects the returned registration into
    the existing provider composition boundary.
    """

    load_provider_env(
        "groq",
        project_root=project_root,
    )
    config = GroqConfig.from_env()
    return groq_provider_registration(
        config=config,
    )
