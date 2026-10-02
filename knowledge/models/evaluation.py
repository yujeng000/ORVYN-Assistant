"""Deterministic model-candidate integrity evaluation."""

from datetime import datetime

from knowledge.models.contracts import (
    ModelEvaluation,
    ModelEvaluationDecision,
)
from knowledge.training.contracts import (
    ModelCandidate,
    TrainingJobStatus,
    TrainingResult,
)


class ModelIntegrityEvaluator:
    """Integrity checks cannot establish model quality; review remains required."""

    def evaluate(
        self,
        *,
        evaluation_id: str,
        candidate: ModelCandidate,
        training_result: TrainingResult,
        now: datetime,
    ) -> ModelEvaluation:
        failures: list[str] = []

        if training_result.status is not TrainingJobStatus.COMPLETED:
            failures.append("Training result is not completed.")

        if training_result.job_id != candidate.training_job_id:
            failures.append("Training job identity mismatch.")

        if training_result.artifact_hash != candidate.artifact_hash:
            failures.append("Model artifact hash mismatch.")

        if (
            training_result.artifact_reference
            != candidate.artifact_reference
        ):
            failures.append("Model artifact reference mismatch.")

        if failures:
            decision = ModelEvaluationDecision.FAIL
            reasons = tuple(failures)
        else:
            decision = ModelEvaluationDecision.NEEDS_REVIEW
            reasons = (
                "Artifact integrity passed; model quality is not verified.",
            )

        return ModelEvaluation(
            evaluation_id=evaluation_id,
            candidate_id=candidate.candidate_id,
            decision=decision,
            reasons=reasons,
            timestamp=now,
        )
