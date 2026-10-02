"""Remote controller identity registry and authorization."""

from dataclasses import replace
from datetime import datetime

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
)


class ControllerRegistry:
    """Explicit sender-to-controller binding."""

    def __init__(self) -> None:
        self._controllers: dict[
            str,
            AuthorizedController,
        ] = {}
        self._sender_index: dict[
            tuple[ChannelKind, str],
            str,
        ] = {}

    def register(
        self,
        controller: AuthorizedController,
    ) -> None:
        if controller.controller_id in self._controllers:
            raise ValueError(
                "controller_id already registered."
            )

        sender_key = (
            controller.channel,
            controller.external_sender_id,
        )

        if sender_key in self._sender_index:
            raise ValueError(
                "external sender is already bound."
            )

        self._controllers[
            controller.controller_id
        ] = controller

        self._sender_index[
            sender_key
        ] = controller.controller_id

    def get(
        self,
        controller_id: str,
    ) -> AuthorizedController | None:
        return self._controllers.get(controller_id)

    def get_by_sender(
        self,
        *,
        channel: ChannelKind,
        external_sender_id: str,
    ) -> AuthorizedController | None:
        controller_id = self._sender_index.get(
            (
                channel,
                external_sender_id,
            )
        )

        if controller_id is None:
            return None

        return self._controllers.get(controller_id)

    def authorize_sender(
        self,
        *,
        channel: ChannelKind,
        external_sender_id: str,
        now: datetime,
    ) -> AuthorizedController | None:
        controller = self.get_by_sender(
            channel=channel,
            external_sender_id=external_sender_id,
        )

        if controller is None:
            return None

        if controller.status is not ControllerStatus.AUTHORIZED:
            return None

        if (
            controller.expires_at is not None
            and controller.expires_at <= now
        ):
            return None

        return controller

    def set_status(
        self,
        controller_id: str,
        status: ControllerStatus,
    ) -> None:
        controller = self._require(controller_id)

        self._controllers[controller_id] = replace(
            controller,
            status=status,
        )

    def _require(
        self,
        controller_id: str,
    ) -> AuthorizedController:
        controller = self.get(controller_id)

        if controller is None:
            raise KeyError(
                "unknown controller."
            )

        return controller
