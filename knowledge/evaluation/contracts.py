"""Typed contracts for PHASE 15 knowledge evaluation."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class EvaluationDecision(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    NEEDS_REVIEW = "needs_review"


@dataclass(frozen=True, slots=True)
class EvaluationCheck:
    check_id: str
    passed: bool
    reason: str

    def __post_init__(self) -> None:
        if not self.check_id or self.check_id != self.check_id.strip():
            raise ValueError("check_id must be normalized.")

        if not self.reason or self.reason != self.reason.strip():
            raise ValueError("evaluation check reason must be normalized.")


@dataclass(frozen=True, slots=True)
class KnowledgeEvaluation:
    evaluation_id: str
    knowledge_id: str
    knowledge_version: int
    evaluator_id: str
    evaluation_version: str
    decision: EvaluationDecision
    score: float
    reasons: tuple[str, ...]
    policy_checks: tuple[EvaluationCheck, ...]
    provenance_checks: tuple[EvaluationCheck, ...]
    security_checks: tuple[EvaluationCheck, ...]
    timestamp: datetime

    def __post_init__(self) -> None:
        for name, value in (
            ("evaluation_id", self.evaluation_id),
            ("knowledge_id", self.knowledge_id),
            ("evaluator_id", self.evaluator_id),
            ("evaluation_version", self.evaluation_version),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.knowledge_version <= 0:
            raise ValueError("knowledge_version must be positive.")

        if not 0.0 <= self.score <= 1.0:
            raise ValueError("evaluation score must be between 0 and 1.")

        if self.timestamp.tzinfo is None:
            raise ValueError("evaluation timestamp must be timezone-aware.")

        for reason in self.reasons:
            if not reason or reason != reason.strip():
                raise ValueError("evaluation reason must be normalized.")
