"""Provider-preference decoration for Master AI plans.

The wrapped planner remains responsible for planning.
This adapter adds routing metadata only and grants no authority.
"""

from dataclasses import replace
from typing import Protocol

from interfaces.master_ai import (
    MasterAIRequest,
    PlannedTask,
    PlanStepKind,
    TaskPlan,
)


class TaskPlannerBoundary(Protocol):
    def plan(
        self,
        request: MasterAIRequest,
    ) -> TaskPlan:
        ...


class PreferredProviderPlanner:
    """Add one soft provider preference to otherwise unpinned AI tasks."""

    def __init__(
        self,
        planner: TaskPlannerBoundary,
        *,
        provider_id: str,
    ) -> None:
        normalized = provider_id.strip().lower()

        if not normalized:
            raise ValueError(
                "preferred provider_id must not be empty."
            )

        if normalized != provider_id:
            raise ValueError(
                "preferred provider_id must be normalized lowercase."
            )

        if ":" in normalized:
            raise ValueError(
                "preferred provider_id must not contain ':'."
            )

        self._planner = planner
        self._provider_id = normalized

    def plan(
        self,
        request: MasterAIRequest,
    ) -> TaskPlan:
        plan = self._planner.plan(
            request
        )

        tasks = tuple(
            self._decorate(task)
            for task in plan.tasks
        )

        if tasks == plan.tasks:
            return plan

        return replace(
            plan,
            tasks=tasks,
        )

    def _decorate(
        self,
        task: PlannedTask,
    ) -> PlannedTask:
        if task.kind is not PlanStepKind.AI_TASK:
            return task

        constraints = task.routing_constraints

        if self._has_explicit_provider_directive(
            constraints
        ):
            return task

        if self._preferred_provider_is_excluded(
            constraints
        ):
            return task

        return replace(
            task,
            routing_constraints=(
                *constraints,
                f"prefer_provider:{self._provider_id}",
            ),
        )

    @staticmethod
    def _has_explicit_provider_directive(
        constraints: tuple[str, ...],
    ) -> bool:
        return any(
            constraint.startswith(
                (
                    "provider:",
                    "prefer_provider:",
                )
            )
            for constraint in constraints
        )

    def _preferred_provider_is_excluded(
        self,
        constraints: tuple[str, ...],
    ) -> bool:
        for constraint in constraints:
            if not constraint.startswith(
                "exclude_provider:"
            ):
                continue

            provider_id = constraint.removeprefix(
                "exclude_provider:"
            ).strip().lower()

            if provider_id == self._provider_id:
                return True

        return False
