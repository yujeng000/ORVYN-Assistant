"""Versioned model registry with reversible production promotion."""

from dataclasses import replace
from datetime import datetime

from knowledge.models.contracts import (
    ModelEvaluation,
    ModelEvaluationDecision,
    ModelPromotionRecord,
    ModelRecord,
    ModelRegistryState,
)
from knowledge.training.contracts import ModelCandidate


class ModelRegistryError(RuntimeError):
    pass


class InMemoryModelRegistry:
    def __init__(self) -> None:
        self._records: dict[
            tuple[str, int],
            ModelRecord,
        ] = {}
        self._promotions: dict[
            str,
            ModelPromotionRecord,
        ] = {}

    def register(
        self,
        candidate: ModelCandidate,
    ) -> ModelRecord:
        key = (
            candidate.model_id,
            candidate.version,
        )

        if key in self._records:
            raise ModelRegistryError(
                "model candidate version already exists."
            )

        record = ModelRecord(
            candidate=candidate,
            state=ModelRegistryState.CANDIDATE,
            updated_at=candidate.created_at,
        )

        self._records[key] = record
        return record

    def get(
        self,
        model_id: str,
        version: int,
    ) -> ModelRecord | None:
        return self._records.get(
            (model_id, version)
        )

    def production(
        self,
        model_id: str,
    ) -> ModelRecord | None:
        matches = [
            record
            for (
                stored_model_id,
                _,
            ), record in self._records.items()
            if (
                stored_model_id == model_id
                and record.state is ModelRegistryState.PRODUCTION
            )
        ]

        if not matches:
            return None

        if len(matches) != 1:
            raise ModelRegistryError(
                "multiple production versions detected."
            )

        return matches[0]

    def record_evaluation(
        self,
        *,
        model_id: str,
        version: int,
        evaluation: ModelEvaluation,
        now: datetime,
    ) -> ModelRecord:
        current = self._require(
            model_id,
            version,
        )

        if current.state not in {
            ModelRegistryState.CANDIDATE,
            ModelRegistryState.EVALUATING,
        }:
            raise ModelRegistryError(
                "model candidate cannot be evaluated in current state."
            )

        if (
            evaluation.candidate_id
            != current.candidate.candidate_id
        ):
            raise ModelRegistryError(
                "model evaluation candidate mismatch."
            )

        state = (
            ModelRegistryState.REJECTED
            if evaluation.decision
            is ModelEvaluationDecision.FAIL
            else ModelRegistryState.EVALUATING
        )

        updated = replace(
            current,
            state=state,
            updated_at=now,
            evaluation_reference=evaluation.evaluation_id,
            evaluation_decision=evaluation.decision,
        )

        self._records[
            (model_id, version)
        ] = updated

        return updated

    def approve(
        self,
        *,
        model_id: str,
        version: int,
        approval_reference: str,
        now: datetime,
    ) -> ModelRecord:
        current = self._require(
            model_id,
            version,
        )

        if (
            current.state is not ModelRegistryState.EVALUATING
            or current.evaluation_decision
            is not ModelEvaluationDecision.PASS
            or current.evaluation_reference is None
        ):
            raise ModelRegistryError(
                "only PASS-evaluated candidates can be approved."
            )

        updated = replace(
            current,
            state=ModelRegistryState.APPROVED,
            updated_at=now,
            approval_reference=approval_reference,
        )

        self._records[
            (model_id, version)
        ] = updated

        return updated

    def promote(
        self,
        *,
        promotion_id: str,
        model_id: str,
        version: int,
        approval_reference: str,
        now: datetime,
    ) -> ModelPromotionRecord:
        if promotion_id in self._promotions:
            raise ModelRegistryError(
                "promotion_id already exists."
            )

        target = self._require(
            model_id,
            version,
        )

        if target.state is not ModelRegistryState.APPROVED:
            raise ModelRegistryError(
                "only approved models can enter production."
            )

        previous = self.production(
            model_id
        )

        if previous is not None:
            previous_key = (
                previous.candidate.model_id,
                previous.candidate.version,
            )

            self._records[
                previous_key
            ] = replace(
                previous,
                state=ModelRegistryState.APPROVED,
                updated_at=now,
            )

        target_key = (
            target.candidate.model_id,
            target.candidate.version,
        )

        self._records[
            target_key
        ] = replace(
            target,
            state=ModelRegistryState.PRODUCTION,
            updated_at=now,
        )

        promotion = ModelPromotionRecord(
            promotion_id=promotion_id,
            model_id=model_id,
            promoted_version=version,
            previous_production_version=(
                None
                if previous is None
                else previous.candidate.version
            ),
            promoted_at=now,
            approval_reference=approval_reference,
        )

        self._promotions[promotion_id] = promotion
        return promotion

    def rollback(
        self,
        *,
        promotion_id: str,
        approval_reference: str,
        now: datetime,
    ) -> ModelPromotionRecord:
        try:
            promotion = self._promotions[
                promotion_id
            ]
        except KeyError as exc:
            raise ModelRegistryError(
                "unknown model promotion."
            ) from exc

        if promotion.rolled_back_at is not None:
            raise ModelRegistryError(
                "model promotion is already rolled back."
            )

        promoted = self._require(
            promotion.model_id,
            promotion.promoted_version,
        )

        if promoted.state is not ModelRegistryState.PRODUCTION:
            raise ModelRegistryError(
                "promoted model is no longer production."
            )

        promoted_key = (
            promoted.candidate.model_id,
            promoted.candidate.version,
        )

        self._records[
            promoted_key
        ] = replace(
            promoted,
            state=ModelRegistryState.APPROVED,
            updated_at=now,
        )

        previous_version = (
            promotion.previous_production_version
        )

        if previous_version is not None:
            previous = self._require(
                promotion.model_id,
                previous_version,
            )

            if previous.state is not ModelRegistryState.APPROVED:
                raise ModelRegistryError(
                    "previous model version is not rollback-eligible."
                )

            previous_key = (
                previous.candidate.model_id,
                previous.candidate.version,
            )

            self._records[
                previous_key
            ] = replace(
                previous,
                state=ModelRegistryState.PRODUCTION,
                updated_at=now,
            )

        updated_promotion = replace(
            promotion,
            rolled_back_at=now,
            rollback_approval_reference=approval_reference,
        )

        self._promotions[
            promotion_id
        ] = updated_promotion

        return updated_promotion

    def revoke(
        self,
        *,
        model_id: str,
        version: int,
        now: datetime,
    ) -> ModelRecord:
        current = self._require(
            model_id,
            version,
        )

        if current.state is ModelRegistryState.PRODUCTION:
            raise ModelRegistryError(
                "production model must be rolled back/replaced before revoke."
            )

        if current.state in {
            ModelRegistryState.REJECTED,
            ModelRegistryState.REVOKED,
        }:
            raise ModelRegistryError(
                "model cannot be revoked in current state."
            )

        updated = replace(
            current,
            state=ModelRegistryState.REVOKED,
            updated_at=now,
        )

        self._records[
            (model_id, version)
        ] = updated

        return updated

    def _require(
        self,
        model_id: str,
        version: int,
    ) -> ModelRecord:
        try:
            return self._records[
                (model_id, version)
            ]
        except KeyError as exc:
            raise ModelRegistryError(
                "unknown model candidate version."
            ) from exc
