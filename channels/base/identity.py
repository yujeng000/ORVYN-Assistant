"""Remote controller identity registry and authorization."""

import threading
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from functools import wraps
from typing import Any

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
)


def _locked[F: Callable[..., Any]](method: F) -> F:
    """Serialize registry access (APK server is multi-threaded)."""

    @wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper  # type: ignore[return-value]

class ControllerRegistry:
    """Explicit sender-to-controller binding."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._controllers: dict[
            str,
            AuthorizedController,
        ] = {}
        self._sender_index: dict[
            tuple[ChannelKind, str],
            str,
        ] = {}
        self._max_controllers = 4096

    def _evict_revoked_for_new(self) -> bool:
        """Hard cap: evict revoked controllers before refusing."""

        while len(self._controllers) >= self._max_controllers:
            victim = next(
                (
                    controller_id
                    for controller_id, controller
                    in self._controllers.items()
                    if controller.status
                    is not ControllerStatus.AUTHORIZED
                ),
                None,
            )
            if victim is None:
                return False
            self.remove(victim)
        return True

    @_locked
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

        if not self._evict_revoked_for_new():
            raise ValueError("controller registry is full.")
        self._controllers[
            controller.controller_id
        ] = controller

        self._sender_index[
            sender_key
        ] = controller.controller_id

    @_locked
    def get(
        self,
        controller_id: str,
    ) -> AuthorizedController | None:
        return self._controllers.get(controller_id)

    @_locked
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

    @_locked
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

    @_locked
    def upsert(
        self,
        controller: AuthorizedController,
    ) -> None:
        """Insert or replace a controller from a persistent store.

        Used to synchronize this in-memory view from the APK device
        store, which remains the source of truth.  Sender bindings of
        a replaced record are removed before the new binding is set.
        """

        existing = self._controllers.get(controller.controller_id)

        if existing is not None:
            old_key = (
                existing.channel,
                existing.external_sender_id,
            )
            if self._sender_index.get(old_key) == controller.controller_id:
                self._sender_index.pop(old_key, None)

        sender_key = (
            controller.channel,
            controller.external_sender_id,
        )
        bound = self._sender_index.get(sender_key)

        if bound is not None and bound != controller.controller_id:
            raise ValueError(
                "external sender is already bound."
            )

        if existing is None and not self._evict_revoked_for_new():
            raise ValueError("controller registry is full.")
        self._controllers[controller.controller_id] = controller
        self._sender_index[sender_key] = controller.controller_id

    @_locked
    def remove(
        self,
        controller_id: str,
    ) -> bool:
        existing = self._controllers.pop(controller_id, None)

        if existing is None:
            return False

        sender_key = (
            existing.channel,
            existing.external_sender_id,
        )
        if self._sender_index.get(sender_key) == controller_id:
            self._sender_index.pop(sender_key, None)

        return True

    @_locked
    def controllers(
        self,
    ) -> tuple[AuthorizedController, ...]:
        return tuple(self._controllers.values())

    @_locked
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
