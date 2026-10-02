"""PHASE 14 functional remote-channel flows."""

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

from channels.base.audit import InMemoryChannelAuditSink
from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
)
from channels.base.gateway import (
    ChannelGateway,
    ChannelGatewayStatus,
)
from channels.base.identity import ControllerRegistry
from channels.base.rate_limit import (
    FixedWindowChannelRateLimiter,
)
from channels.base.replay import MessageReplayGuard
from channels.base.safety import ChannelOutputFilter
from channels.base.sessions import RemoteSessionManager
from channels.whatsapp.adapter import WhatsAppChannel
from channels.whatsapp.webhook import WhatsAppWebhookHandler
from home_server.controlled_actions import (
    ControlledPcActionRouter,
)
from interfaces.agent import (
    AgentAuthenticationMetadata,
    AgentResponse,
    AgentResponseStatus,
)
from interfaces.orchestration import OrchestrationLimits
from interfaces.security import PermissionLevel
from master_ai.audit import InMemoryMasterAIAuditSink
from master_ai.execution import MasterAIStepExecutor
from master_ai.planner import DefaultTaskPlanner
from master_ai.service import MasterAIService
from orchestration.task_control import TaskTreeController

NOW = datetime(2026, 10, 2, 21, 30, tzinfo=UTC)


class NeverAIOrchestrator:
    def execute(self, *args, **kwargs):
        raise AssertionError(
            "Direct PC command must not be sent to AI provider."
        )


class RecordingAgentManager:
    def __init__(self):
        self.request = None
        self.caller = None

    def execute(
        self,
        request,
        *,
        caller_identity,
    ):
        self.request = request
        self.caller = caller_identity

        return AgentResponse(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=AgentResponseStatus.SUCCESS,
            timestamp=NOW,
            result={
                "opened": True,
            },
        )


class AgentAuthResolver:
    def resolve(
        self,
        agent_id,
    ):
        return AgentAuthenticationMetadata(
            scheme="runtime-resolver",
            credential_id=f"credential:{agent_id}",
            assertion_id="assertion-1",
        )


class OutboundTransport:
    def send(self, message, *, purpose):
        raise AssertionError(
            "Functional inbound test does not send transport output."
        )


class Ids:
    def __init__(self):
        self.value = 0

    def __call__(self):
        self.value += 1
        return f"id-{self.value}"


def _signed_message():
    payload = {
        "object": "whatsapp_business_account",
        "entry": [
            {
                "id": "waba-test",
                "changes": [
                    {
                        "value": {
                            "metadata": {
                                "phone_number_id": "wa-channel-1",
                            },
                            "messages": [
                                {
                                    "from": "sender-1",
                                    "id": "wamid-functional-1",
                                    "timestamp": str(
                                        int(NOW.timestamp())
                                    ),
                                    "type": "text",
                                    "text": {
                                        "body": (
                                            "buka YouTube di PC-01"
                                        ),
                                    },
                                }
                            ],
                        }
                    }
                ],
            }
        ],
    }

    body = json.dumps(
        payload,
        separators=(",", ":"),
    ).encode()

    signing_material = "functional-signing-material"

    signature = "sha256=" + hmac.new(
        signing_material.encode(),
        body,
        hashlib.sha256,
    ).hexdigest()

    return body, signature, signing_material


def test_whatsapp_to_master_ai_to_controlled_pc_action():
    agent_manager = RecordingAgentManager()

    pc_router = ControlledPcActionRouter(
        controller_id="controller-1",
        manager=agent_manager,  # type: ignore[arg-type]
        clock=lambda: NOW,
    )

    step_executor = MasterAIStepExecutor(
        orchestrator=NeverAIOrchestrator(),
        pc_router=pc_router,
        agent_authentication=AgentAuthResolver(),
        clock=lambda: NOW,
    )

    ids = Ids()

    master_ai = MasterAIService(
        planner=DefaultTaskPlanner(
            clock=lambda: NOW,
            id_factory=ids,
        ),
        orchestrator=NeverAIOrchestrator(),
        task_tree=TaskTreeController(
            OrchestrationLimits(
                max_concurrent_tasks=4,
                max_task_depth=2,
                max_child_tasks=4,
                task_timeout_seconds=60,
            ),
            clock=lambda: NOW,
        ),
        audit=InMemoryMasterAIAuditSink(),
        step_executor=step_executor,
        clock=lambda: NOW,
    )

    controllers = ControllerRegistry()

    controller = AuthorizedController(
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
        external_sender_id="sender-1",
        status=ControllerStatus.AUTHORIZED,
        created_at=NOW - timedelta(minutes=1),
        permission_level=PermissionLevel.BASIC,
    )

    controllers.register(controller)

    sessions = RemoteSessionManager(
        controllers=controllers,
        lifetime=timedelta(minutes=5),
        clock=lambda: NOW,
        id_factory=lambda: "session-1",
    )

    session = sessions.open(controller)
    assert session is not None

    gateway = ChannelGateway(
        channel=ChannelKind.WHATSAPP,
        controllers=controllers,
        sessions=sessions,
        replay=MessageReplayGuard(
            max_age=timedelta(minutes=5),
            clock=lambda: NOW,
        ),
        rate_limiter=FixedWindowChannelRateLimiter(
            limit=5,
            window=timedelta(minutes=1),
            clock=lambda: NOW,
        ),
        master_ai=master_ai,
        audit=InMemoryChannelAuditSink(),
        output_filter=ChannelOutputFilter(),
        max_message_chars=1000,
        request_ttl=timedelta(seconds=30),
        clock=lambda: NOW,
        id_factory=lambda: "remote-request-1",
    )

    body, signature, signing_material = _signed_message()

    webhook = WhatsAppWebhookHandler(
        signature_key=signing_material,
        verification_value="verify-runtime-value",
    )

    validated = webhook.receive_event(
        body=body,
        signature=signature,
    )

    channel = WhatsAppChannel(
        outbound=OutboundTransport(),
    )

    incoming = channel.receive_message(
        validated
    )

    result = gateway.handle(
        incoming,
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.ACCEPTED

    assert agent_manager.request is not None
    assert agent_manager.request.agent_id == "PC-01"
    assert (
        agent_manager.request.action
        == "browser.open_url"
    )
    assert (
        agent_manager.request.parameters["url"]
        == "https://www.youtube.com"
    )

    assert (
        agent_manager.caller.principal_id
        == "controller-1"
    )


def test_fixed_window_rate_limit_is_per_key():
    limiter = FixedWindowChannelRateLimiter(
        limit=2,
        window=timedelta(minutes=1),
        clock=lambda: NOW,
    )

    assert limiter.allow(
        "whatsapp:channel-1:sender-1"
    )
    assert limiter.allow(
        "whatsapp:channel-1:sender-1"
    )

    assert not limiter.allow(
        "whatsapp:channel-1:sender-1"
    )

    assert limiter.allow(
        "whatsapp:channel-1:sender-2"
    )
