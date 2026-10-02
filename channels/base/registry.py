"""Transport-neutral registry for removable remote channel adapters."""

from dataclasses import dataclass

from channels.base.contracts import (
    ChannelKind,
    RemoteChatChannel,
)


@dataclass(frozen=True, slots=True)
class ChannelEndpoint:
    channel_id: str
    adapter: RemoteChatChannel

    def __post_init__(self) -> None:
        if (
            not self.channel_id
            or self.channel_id != self.channel_id.strip()
        ):
            raise ValueError(
                "channel_id must be a normalized non-empty string."
            )


class ChannelEndpointRegistry:
    def __init__(self) -> None:
        self._endpoints: dict[
            ChannelKind,
            ChannelEndpoint,
        ] = {}

    def register(
        self,
        *,
        kind: ChannelKind,
        endpoint: ChannelEndpoint,
    ) -> None:
        if kind in self._endpoints:
            raise ValueError(
                "channel endpoint already registered."
            )

        if endpoint.adapter.channel_kind is not kind:
            raise ValueError(
                "channel adapter kind mismatch."
            )

        self._endpoints[kind] = endpoint

    def get(
        self,
        kind: ChannelKind,
    ) -> ChannelEndpoint | None:
        return self._endpoints.get(kind)

    def unregister(
        self,
        kind: ChannelKind,
    ) -> bool:
        return self._endpoints.pop(
            kind,
            None,
        ) is not None
