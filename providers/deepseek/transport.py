"""Minimal injectable HTTP transport for the DeepSeek adapter."""

import json
from collections.abc import Mapping
from typing import Any, Protocol, cast
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from interfaces.errors import ProviderResponseError, ProviderTransportError


class JsonTransport(Protocol):
    """Small transport boundary that can be replaced by tests."""

    def post_json(
        self,
        *,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, object],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        """POST JSON and return a decoded JSON object."""
        ...


class StdlibJsonTransport:
    """HTTP JSON transport implemented only with Python standard library."""

    def post_json(
        self,
        *,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, object],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = Request(
            url=url,
            data=body,
            headers=dict(headers),
            method="POST",
        )

        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                raw = response.read()
        except HTTPError as exc:
            raise ProviderTransportError(
                f"Provider HTTP request failed with status {exc.code}."
            ) from exc
        except URLError as exc:
            raise ProviderTransportError("Provider HTTP request failed.") from exc

        try:
            decoded: Any = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderResponseError(
                "Provider returned an invalid JSON response."
            ) from exc

        if not isinstance(decoded, dict):
            raise ProviderResponseError(
                "Provider returned an unexpected JSON response type."
            )

        return cast(dict[str, Any], decoded)
