"""Run ALCYONE through the authorized Telegram channel."""

import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from channels.base.contracts import OutgoingMessage
from channels.telegram.runtime import (
    TelegramRuntime,
    build_telegram_runtime,
)
from channels.telegram.transport import TelegramTransportError


def _send(
    *,
    runtime: TelegramRuntime,
    recipient_id: str,
    text: str,
) -> None:
    chunks = [
        text[index:index + 4000]
        for index in range(0, len(text), 4000)
    ]

    for chunk in chunks:
        runtime.channel.send_message(
            OutgoingMessage(
                message_id=uuid4().hex,
                channel_id=recipient_id,
                recipient_id=recipient_id,
                text=chunk,
                timestamp=datetime.now(UTC),
                metadata=(),
            )
        )


def main() -> int:
    project_root = Path(__file__).resolve().parents[1]

    runtime = build_telegram_runtime(
        project_root
    )

    # Consume queued messages from before this runtime started.
    runtime.poller.poll()

    print("ALCYONE TELEGRAM: READY")
    print("Provider       : Groq / openai/gpt-oss-120b")
    print("Security       : Phase 14 ChannelGateway")
    print("Telegram access: OWNER ONLY")
    print("Mode           : CHAT ONLY")
    print("Ctrl+C untuk berhenti.")
    print()

    try:
        while True:
            try:
                messages = runtime.poller.poll()
            except TelegramTransportError:
                print(
                    "TELEGRAM TRANSPORT: temporary failure"
                )
                time.sleep(2)
                continue

            for incoming in messages:
                try:
                    result = runtime.gateway.handle(
                        incoming,
                        session_id=runtime.session_id,
                    )
                except Exception as exc:
                    print(
                        "GATEWAY ERROR:",
                        type(exc).__name__,
                    )
                    continue

                if (
                    incoming.sender_id
                    != runtime.allowed_sender_id
                ):
                    print(
                        "DENIED: unauthorized Telegram sender"
                    )
                    continue

                outbound = result.text or (
                    "Permintaan tidak dapat diproses "
                    "oleh ALCYONE."
                )

                try:
                    _send(
                        runtime=runtime,
                        recipient_id=incoming.channel_id,
                        text=outbound,
                    )
                except TelegramTransportError:
                    print(
                        "SEND ERROR: Telegram transport failure"
                    )
                    continue

                print(
                    "OK:",
                    incoming.message_id,
                    result.master_status,
                )

    except KeyboardInterrupt:
        print("\nALCYONE TELEGRAM: STOPPED")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
