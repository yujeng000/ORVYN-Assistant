"""Deterministic bounded task planning for PHASE 14."""

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from interfaces.master_ai import (
    MasterAIMode,
    MasterAIParameter,
    MasterAIRequest,
    PlannedTask,
    PlanStepKind,
    TaskPlan,
)
from interfaces.orchestration import AIRole


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return uuid4().hex


class TaskPlanner(Protocol):
    def plan(
        self,
        request: MasterAIRequest,
    ) -> TaskPlan:
        ...


class DefaultTaskPlanner:
    """Security-conservative planner.

    It plans AI reasoning only. Tool/Agent/Privilege steps are added
    through explicit integration planners in later PHASE 14 gates.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_id,
    ) -> None:
        self._clock = clock
        self._id_factory = id_factory

    def plan(
        self,
        request: MasterAIRequest,
    ) -> TaskPlan:
        now = self._clock()

        if now >= request.expires_at:
            raise TimeoutError(
                "Master AI request expired before planning."
            )

        direct_action = self._direct_action(
            request.text
        )

        if direct_action is not None:
            return TaskPlan(
                plan_id=self._id_factory(),
                request_id=request.request_id,
                mode=request.mode,
                tasks=(direct_action,),
                created_at=now,
                expires_at=request.expires_at,
            )

        root_id = self._id_factory()

        root = PlannedTask(
            task_id=root_id,
            role=AIRole.GENERAL,
            objective=request.text,
            kind=PlanStepKind.AI_TASK,
        )

        tasks: list[PlannedTask] = [root]

        if request.mode is MasterAIMode.MULTI_AI:
            specialist = self._specialist_role(
                request.text
            )

            if specialist is not None:
                tasks.append(
                    PlannedTask(
                        task_id=self._id_factory(),
                        role=specialist,
                        objective=request.text,
                        kind=PlanStepKind.AI_TASK,
                        parent_task_id=root_id,
                    )
                )

        return TaskPlan(
            plan_id=self._id_factory(),
            request_id=request.request_id,
            mode=request.mode,
            tasks=tuple(tasks),
            created_at=now,
            expires_at=request.expires_at,
        )

    def _direct_action(
        self,
        text: str,
    ) -> PlannedTask | None:
        normalized = text.casefold()

        agent_match = re.search(
            r"\bpc-[0-9]+\b",
            text,
            flags=re.IGNORECASE,
        )

        agent_id = (
            agent_match.group(0).upper()
            if agent_match is not None
            else None
        )

        if (
            "buka youtube" in normalized
            and agent_id is not None
        ):
            url = "https://www.youtube.com"

            return PlannedTask(
                task_id=self._id_factory(),
                role=AIRole.GENERAL,
                objective=text,
                kind=PlanStepKind.PC_AGENT,
                requested_capabilities=frozenset(
                    {"browser.open_url"}
                ),
                tool_id="browser.open_url",
                target_agent_id=agent_id,
                target=url,
                parameters=(
                    MasterAIParameter(
                        name="url",
                        value=url,
                    ),
                ),
            )

        if (
            (
                "status sistem" in normalized
                or "system info" in normalized
            )
            and agent_id is None
        ):
            return PlannedTask(
                task_id=self._id_factory(),
                role=AIRole.GENERAL,
                objective=text,
                kind=PlanStepKind.TOOL,
                requested_capabilities=frozenset(
                    {"system.info"}
                ),
                tool_id="system.info",
            )

        if (
            (
                "admin" in normalized
                or "privileged" in normalized
            )
            and "action" in normalized
        ):
            return PlannedTask(
                task_id=self._id_factory(),
                role=AIRole.GENERAL,
                objective=text,
                kind=PlanStepKind.PRIVILEGE,
                requested_capabilities=frozenset(
                    {"tool.sensitive.execute"}
                ),
                tool_id="tool.sensitive.execute",
                target_agent_id=agent_id,
                target=agent_id or "local",
            )

        return None

    @staticmethod
    def _specialist_role(
        text: str,
    ) -> AIRole | None:
        normalized = text.casefold()

        rules = (
            (
                (
                    "code",
                    "coding",
                    "program",
                    "debug",
                    "bug",
                    "python",
                    "flutter",
                ),
                AIRole.CODING,
            ),
            (
                (
                    "research",
                    "riset",
                    "cari informasi",
                ),
                AIRole.RESEARCH,
            ),
            (
                (
                    "review",
                    "audit",
                    "periksa",
                ),
                AIRole.REVIEWER,
            ),
            (
                (
                    "logic",
                    "logika",
                    "reason",
                ),
                AIRole.LOGIC,
            ),
        )

        for keywords, role in rules:
            if any(
                keyword in normalized
                for keyword in keywords
            ):
                return role

        return None
