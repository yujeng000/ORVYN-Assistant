"""Adapters that construct ToolRequest without executing tools."""

from datetime import datetime

from controller_api.contracts import ApiRequest
from interfaces.security import RequestIdentity
from tool_runtime.contracts import (
    ToolRequest,
    ToolValue,
)


class ProviderToolRequestBuilder:
    def build(
        self,
        *,
        protocol_version: str,
        request_id: str,
        caller: RequestIdentity,
        tool_id: str,
        timestamp: datetime,
        inputs: tuple[ToolValue, ...],
        approval_id: str | None = None,
    ) -> ToolRequest:
        return ToolRequest(
            protocol_version=protocol_version,
            request_id=request_id,
            caller=caller,
            tool_id=tool_id,
            timestamp=timestamp,
            inputs=inputs,
            approval_id=approval_id,
        )


class ApiToolRequestBuilder:
    def build(
        self,
        *,
        api_request: ApiRequest,
        caller: RequestIdentity,
    ) -> ToolRequest:
        return ToolRequest(
            protocol_version=api_request.protocol_version,
            request_id=api_request.request_id,
            caller=caller,
            tool_id=api_request.action,
            timestamp=api_request.timestamp,
            inputs=tuple(
                ToolValue(
                    name=parameter.name,
                    value=parameter.value,
                )
                for parameter in api_request.payload.parameters
            ),
        )
