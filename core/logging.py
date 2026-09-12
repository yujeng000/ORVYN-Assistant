"""Logging configuration for ORVYN-Assistant foundation."""

import logging

from config.settings import Settings


def configure_logging(settings: Settings) -> None:
    """Configure process-level logging with a minimal deterministic format."""

    logging.basicConfig(
        level=getattr(logging, settings.log_level),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        force=True,
    )
