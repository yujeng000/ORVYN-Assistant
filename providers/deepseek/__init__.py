"""DeepSeek provider adapter.

This package is removable and is not part of the provider-neutral core.
"""

from providers.deepseek.config import DeepSeekConfig
from providers.deepseek.provider import DeepSeekProvider

__all__ = ["DeepSeekConfig", "DeepSeekProvider"]
