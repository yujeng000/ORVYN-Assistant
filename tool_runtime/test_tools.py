"""Harmless deterministic tools for PHASE 7 validation."""

from tool_runtime.contracts import ToolValue


def _value(
    values: tuple[ToolValue, ...],
    name: str,
) -> object:
    for item in values:
        if item.name == name:
            return item.value

    raise ValueError("required validated input missing.")


class EchoTool:
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        message = _value(inputs, "message")

        if not isinstance(message, str):
            raise ValueError("invalid validated echo input.")

        return (ToolValue(name="message", value=message),)


class StatusTool:
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        return (
            ToolValue(
                name="status",
                value="orvyn-test-ok",
            ),
        )


class MathAddTool:
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        left = _value(inputs, "left")
        right = _value(inputs, "right")

        if not isinstance(left, int) or isinstance(left, bool):
            raise ValueError("invalid validated left operand.")

        if not isinstance(right, int) or isinstance(right, bool):
            raise ValueError("invalid validated right operand.")

        return (
            ToolValue(
                name="result",
                value=left + right,
            ),
        )


class FailingTool:
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        raise RuntimeError("intentional PHASE 7 test failure")


class InvalidOutputTool:
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        return (
            ToolValue(
                name="unexpected",
                value="invalid",
            ),
        )
