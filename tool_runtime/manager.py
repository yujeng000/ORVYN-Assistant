"""Fail-closed Tool Manager for controlled execution."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from agents.capabilities import CapabilityRegistry
from interfaces.security import SecurityRequest
from security.authorizer import SecurityAuthorizer
from tool_runtime.audit import (
    ToolAuditEvent,
    ToolAuditEventType,
    ToolAuditSink,
)
from tool_runtime.capabilities import CallerCapabilityStore
from tool_runtime.contracts import (
    ToolAvailability,
    ToolErrorCode,
    ToolExecutionMetadata,
    ToolRequest,
    ToolResult,
    ToolResultStatus,
)
from tool_runtime.execution import (
    ExecutionBoundaryError,
    ToolExecutionBoundary,
    ToolInputValidationError,
)
from tool_runtime.registry import ToolRegistry
from tool_runtime.validation import (
    validate_input,
    validate_output,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ToolManager:
    def __init__(
        self,
        *,
        registry: ToolRegistry,
        capability_definitions: CapabilityRegistry,
        caller_capabilities: CallerCapabilityStore,
        authorizer: SecurityAuthorizer,
        execution_boundary: ToolExecutionBoundary,
        audit: ToolAuditSink,
        max_payload_chars: int,
        protocol_version: str = "1.0",
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if max_payload_chars <= 0:
            raise ValueError("max_payload_chars must be positive.")

        self._registry = registry
        self._capability_definitions = capability_definitions
        self._caller_capabilities = caller_capabilities
        self._authorizer = authorizer
        self._execution_boundary = execution_boundary
        self._audit = audit
        self._max_payload_chars = max_payload_chars
        self._protocol_version = protocol_version
        self._clock = clock

    def execute(self, request: object) -> ToolResult:
        if not isinstance(request, ToolRequest):
            return self._failure(
                request_id="<invalid>",
                caller_id="<invalid>",
                tool_id="<invalid>",
                status=ToolResultStatus.INVALID_REQUEST,
                code=ToolErrorCode.INVALID_REQUEST,
                event_type=ToolAuditEventType.TOOL_VALIDATION_FAILED,
                reason="Malformed tool request.",
            )

        self._record(
            request,
            ToolAuditEventType.TOOL_REQUESTED,
            "Tool request received.",
        )

        if request.protocol_version != self._protocol_version:
            return self._request_failure(
                request,
                ToolResultStatus.INVALID_REQUEST,
                ToolErrorCode.INVALID_REQUEST,
                ToolAuditEventType.TOOL_VALIDATION_FAILED,
                "Unsupported protocol version.",
            )

        tool = self._registry.get(request.tool_id)

        if tool is None:
            return self._request_failure(
                request,
                ToolResultStatus.NOT_FOUND,
                ToolErrorCode.UNKNOWN_TOOL,
                ToolAuditEventType.TOOL_NOT_FOUND,
                "Tool is not registered.",
            )

        if tool.availability is not ToolAvailability.ENABLED:
            return self._request_failure(
                request,
                ToolResultStatus.DISABLED,
                ToolErrorCode.TOOL_DISABLED,
                ToolAuditEventType.TOOL_PERMISSION_DENIED,
                "Tool is disabled.",
            )

        caller = self._caller_capabilities.get(
            request.caller.principal_id
        )

        if caller is None:
            return self._request_failure(
                request,
                ToolResultStatus.DENIED,
                ToolErrorCode.UNKNOWN_CALLER,
                ToolAuditEventType.TOOL_PERMISSION_DENIED,
                "Caller is not registered.",
            )

        capability = self._capability_definitions.get(
            tool.capability
        )

        if capability is None:
            return self._request_failure(
                request,
                ToolResultStatus.DENIED,
                ToolErrorCode.UNKNOWN_CAPABILITY,
                ToolAuditEventType.TOOL_PERMISSION_DENIED,
                "Tool capability is not defined.",
            )

        if (
            capability.risk_level is not tool.risk_level
            or capability.required_permission
            is not tool.required_permission
            or capability.approval_required
            is not tool.approval_required
        ):
            return self._request_failure(
                request,
                ToolResultStatus.DENIED,
                ToolErrorCode.UNKNOWN_CAPABILITY,
                ToolAuditEventType.TOOL_PERMISSION_DENIED,
                "Tool capability metadata mismatch.",
            )

        if tool.capability not in caller.granted_capabilities:
            return self._request_failure(
                request,
                ToolResultStatus.DENIED,
                ToolErrorCode.CAPABILITY_DENIED,
                ToolAuditEventType.TOOL_PERMISSION_DENIED,
                "Required capability is not granted.",
            )

        validation_error = validate_input(
            tool,
            request.inputs,
            max_chars=self._max_payload_chars,
        )

        if validation_error is not None:
            return self._request_failure(
                request,
                ToolResultStatus.INVALID_REQUEST,
                ToolErrorCode.INVALID_REQUEST,
                ToolAuditEventType.TOOL_VALIDATION_FAILED,
                validation_error,
            )

        try:
            authorization = self._authorizer.authorize(
                SecurityRequest(
                    request_id=request.request_id,
                    identity=request.caller,
                    action_name=tool.tool_id,
                    approval_id=request.approval_id,
                )
            )
        except Exception:
            return self._request_failure(
                request,
                ToolResultStatus.DENIED,
                ToolErrorCode.AUTHORIZATION_DENIED,
                ToolAuditEventType.TOOL_POLICY_DENIED,
                "Authorization failed closed.",
            )

        if not authorization.allowed:
            return self._request_failure(
                request,
                ToolResultStatus.DENIED,
                ToolErrorCode.AUTHORIZATION_DENIED,
                ToolAuditEventType.TOOL_PERMISSION_DENIED,
                "Tool authorization denied.",
            )

        self._record(
            request,
            ToolAuditEventType.TOOL_EXECUTION_STARTED,
            "Controlled tool execution started.",
        )

        try:
            output = self._execution_boundary.execute(
                tool,
                request.inputs,
            )
        except ToolInputValidationError:
            return self._request_failure(
                request,
                ToolResultStatus.INVALID_REQUEST,
                ToolErrorCode.INVALID_REQUEST,
                ToolAuditEventType.TOOL_VALIDATION_FAILED,
                "Tool input validation failed.",
            )
        except ExecutionBoundaryError:
            return self._request_failure(
                request,
                ToolResultStatus.BOUNDARY_ERROR,
                ToolErrorCode.BOUNDARY_FAILED,
                ToolAuditEventType.TOOL_EXECUTION_FAILED,
                "Execution boundary failed safely.",
            )
        except Exception:
            return self._request_failure(
                request,
                ToolResultStatus.ERROR,
                ToolErrorCode.EXECUTION_FAILED,
                ToolAuditEventType.TOOL_EXECUTION_FAILED,
                "Tool execution failed safely.",
            )

        output_error = validate_output(
            tool,
            output,
            max_chars=self._max_payload_chars,
        )

        if output_error is not None:
            return self._request_failure(
                request,
                ToolResultStatus.ERROR,
                ToolErrorCode.INVALID_OUTPUT,
                ToolAuditEventType.TOOL_EXECUTION_FAILED,
                "Tool produced invalid structured output.",
            )

        self._record(
            request,
            ToolAuditEventType.TOOL_EXECUTION_SUCCEEDED,
            "Controlled tool execution completed.",
        )

        return ToolResult(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            tool_id=request.tool_id,
            status=ToolResultStatus.SUCCESS,
            timestamp=self._clock(),
            output=output,
            execution=ToolExecutionMetadata(
                execution_mode=tool.execution_mode,
                boundary=self._execution_boundary.name,
            ),
        )

    def _request_failure(
        self,
        request: ToolRequest,
        status: ToolResultStatus,
        code: ToolErrorCode,
        event_type: ToolAuditEventType,
        reason: str,
    ) -> ToolResult:
        return self._failure(
            request_id=request.request_id,
            caller_id=request.caller.principal_id,
            tool_id=request.tool_id,
            status=status,
            code=code,
            event_type=event_type,
            reason=reason,
            protocol_version=request.protocol_version,
        )

    def _failure(
        self,
        *,
        request_id: str,
        caller_id: str,
        tool_id: str,
        status: ToolResultStatus,
        code: ToolErrorCode,
        event_type: ToolAuditEventType,
        reason: str,
        protocol_version: str = "1.0",
    ) -> ToolResult:
        event = ToolAuditEvent(
            timestamp=self._clock(),
            event_type=event_type,
            request_id=request_id,
            caller_id=caller_id,
            tool_id=tool_id,
            reason=reason,
        )

        with suppress(Exception):
            self._audit.record(event)

        return ToolResult(
            protocol_version=protocol_version,
            request_id=request_id,
            tool_id=tool_id,
            status=status,
            timestamp=self._clock(),
            error_code=code,
            error_message=reason,
        )

    def _record(
        self,
        request: ToolRequest,
        event_type: ToolAuditEventType,
        reason: str,
    ) -> None:
        with suppress(Exception):
            self._audit.record(
                ToolAuditEvent(
                    timestamp=self._clock(),
                    event_type=event_type,
                    request_id=request.request_id,
                    caller_id=request.caller.principal_id,
                    tool_id=request.tool_id,
                    reason=reason,
                )
            )
