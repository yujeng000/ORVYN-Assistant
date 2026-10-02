"""Model candidate, evaluation, promotion, and rollback contracts."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from knowledge.training.contracts import ModelCandidate


class ModelRegistryState(StrEnum):
    CANDIDATE = "candidate"
    EVALUATING = "evaluating"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"
    PRODUCTION = "production"


class ModelEvaluationDecision(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    NEEDS_REVIEW = "needs_review"


@dataclass(frozen=True, slots=True)
class ModelEvaluation:
    evaluation_id: str
    candidate_id: str
    decision: ModelEvaluationDecision
    reasons: tuple[str, ...]
    timestamp: datetime

    def __post_init__(self) -> None:
        for name, value in (
            ("evaluation_id", self.evaluation_id),
            ("candidate_id", self.candidate_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "model evaluation timestamp must be timezone-aware."
            )

        if not self.reasons:
            raise ValueError(
                "model evaluation requires at least one reason."
            )


@dataclass(frozen=True, slots=True)
class ModelRecord:
    candidate: ModelCandidate
    state: ModelRegistryState
    updated_at: datetime
    evaluation_reference: str | None = None
    evaluation_decision: ModelEvaluationDecision | None = None
    approval_reference: str | None = None

    def __post_init__(self) -> None:
        if self.updated_at.tzinfo is None:
            raise ValueError("model record time must be timezone-aware.")

        if self.state in {
            ModelRegistryState.APPROVED,
            ModelRegistryState.PRODUCTION,
        } and (
            self.evaluation_decision
            is not ModelEvaluationDecision.PASS
            or self.evaluation_reference is None
            or self.approval_reference is None
        ):
            raise ValueError(
                "approved/production model requires PASS evaluation "
                "and explicit approval."
            )


@dataclass(frozen=True, slots=True)
class ModelPromotionRecord:
    promotion_id: str
    model_id: str
    promoted_version: int
    previous_production_version: int | None
    promoted_at: datetime
    approval_reference: str
    rolled_back_at: datetime | None = None
    rollback_approval_reference: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("promotion_id", self.promotion_id),
            ("model_id", self.model_id),
            ("approval_reference", self.approval_reference),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.promoted_version <= 0:
            raise ValueError("promoted_version must be positive.")

        if self.promoted_at.tzinfo is None:
            raise ValueError("promoted_at must be timezone-aware.")
