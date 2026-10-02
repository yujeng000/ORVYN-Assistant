"""Metadata-audited facades around PHASE 15 lifecycle services."""

from datetime import datetime

from interfaces.security import RequestIdentity
from knowledge.audit.events import (
    KnowledgeAuditEvent,
    KnowledgeAuditEventType,
    KnowledgeAuditSink,
)
from knowledge.contracts.knowledge import KnowledgeItem
from knowledge.datasets.builder import (
    DatasetBuildResult,
    KnowledgeDatasetBuilder,
)
from knowledge.datasets.contracts import DatasetVersion
from knowledge.evaluation.contracts import KnowledgeEvaluation
from knowledge.models.contracts import (
    ModelEvaluation,
    ModelPromotionRecord,
    ModelRecord,
)
from knowledge.models.evaluation import ModelIntegrityEvaluator
from knowledge.models.service import ModelLifecycleService
from knowledge.policy.approval import (
    KnowledgeApprovalResult,
    KnowledgeApprovalService,
    KnowledgeApprovalStatus,
)
from knowledge.storage.service import (
    KnowledgeManagementResult,
    KnowledgeManagementService,
    KnowledgeManagementStatus,
)
from knowledge.training.contracts import (
    ModelCandidate,
    TrainingBackend,
    TrainingConfig,
    TrainingJob,
    TrainingResult,
)
from knowledge.training.service import TrainingFoundationService


class AuditedKnowledgeApprovalService:
    def __init__(
        self,
        *,
        service: KnowledgeApprovalService,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._service = service
        self._audit = audit

    def approve(
        self,
        item: KnowledgeItem,
        *,
        evaluation: KnowledgeEvaluation,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        now: datetime,
    ) -> KnowledgeApprovalResult:
        result = self._service.approve(
            item,
            evaluation=evaluation,
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            now=now,
        )

        event_type = (
            KnowledgeAuditEventType.APPROVAL
            if result.status is KnowledgeApprovalStatus.APPROVED
            else KnowledgeAuditEventType.REJECT
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=event_type,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=result.status.value,
                knowledge_id=item.knowledge_id,
                knowledge_version=item.version,
                reason_code=result.status.value,
            )
        )

        return result


class AuditedKnowledgeManagementService:
    def __init__(
        self,
        *,
        service: KnowledgeManagementService,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._service = service
        self._audit = audit

    def revoke(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        knowledge_id: str,
        version: int,
        revocation_reference: str,
        now: datetime,
    ) -> KnowledgeManagementResult:
        result = self._service.revoke(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            knowledge_id=knowledge_id,
            version=version,
            revocation_reference=revocation_reference,
            now=now,
        )

        self._record(
            event_type=KnowledgeAuditEventType.REVOKE,
            timestamp=now,
            request_id=request_id,
            identity=identity,
            status=result.status,
            knowledge_id=knowledge_id,
            version=version,
        )

        return result

    def invalidate(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        knowledge_id: str,
        version: int,
        now: datetime,
    ) -> KnowledgeManagementResult:
        result = self._service.invalidate(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            knowledge_id=knowledge_id,
            version=version,
        )

        self._record(
            event_type=KnowledgeAuditEventType.INVALIDATE,
            timestamp=now,
            request_id=request_id,
            identity=identity,
            status=result.status,
            knowledge_id=knowledge_id,
            version=version,
        )

        return result

    def delete(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        knowledge_id: str,
        version: int,
        now: datetime,
    ) -> KnowledgeManagementResult:
        result = self._service.delete(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            knowledge_id=knowledge_id,
            version=version,
        )

        self._record(
            event_type=KnowledgeAuditEventType.DELETE,
            timestamp=now,
            request_id=request_id,
            identity=identity,
            status=result.status,
            knowledge_id=knowledge_id,
            version=version,
        )

        return result

    def _record(
        self,
        *,
        event_type: KnowledgeAuditEventType,
        timestamp: datetime,
        request_id: str,
        identity: RequestIdentity,
        status: KnowledgeManagementStatus,
        knowledge_id: str,
        version: int,
    ) -> None:
        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=timestamp,
                event_type=event_type,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=status.value,
                knowledge_id=knowledge_id,
                knowledge_version=version,
                reason_code=status.value,
            )
        )


class AuditedDatasetBuilder:
    def __init__(
        self,
        *,
        builder: KnowledgeDatasetBuilder,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._builder = builder
        self._audit = audit

    def build(
        self,
        *,
        dataset_id: str,
        request_id: str,
        identity: RequestIdentity,
        now: datetime,
    ) -> DatasetBuildResult:
        result = self._builder.build(
            dataset_id=dataset_id,
            request_id=request_id,
            identity=identity,
            now=now,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=KnowledgeAuditEventType.DATASET_BUILD,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=result.status.value,
                dataset_id=dataset_id,
                dataset_version=(
                    None
                    if result.dataset is None
                    else result.dataset.version
                ),
                reason_code=result.status.value,
            )
        )

        return result


class AuditedTrainingFoundationService:
    def __init__(
        self,
        *,
        service: TrainingFoundationService,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._service = service
        self._audit = audit

    def prepare_job(
        self,
        *,
        job_id: str,
        request_id: str,
        identity: RequestIdentity,
        dataset: DatasetVersion,
        config: TrainingConfig,
        now: datetime,
    ) -> TrainingJob | None:
        return self._service.prepare_job(
            job_id=job_id,
            request_id=request_id,
            identity=identity,
            dataset=dataset,
            config=config,
            now=now,
        )

    def run_backend(
        self,
        *,
        job: TrainingJob,
        backend: TrainingBackend,
    ) -> TrainingResult:
        return self._service.run_backend(
            job=job,
            backend=backend,
        )

    def create_candidate(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        candidate_id: str,
        model_id: str,
        version: int,
        job: TrainingJob,
        result: TrainingResult,
    ) -> ModelCandidate:
        candidate = self._service.create_candidate(
            candidate_id=candidate_id,
            model_id=model_id,
            version=version,
            job=job,
            result=result,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=result.completed_at,
                event_type=KnowledgeAuditEventType.TRAINING_CANDIDATE,
                request_id=request_id,
                principal_id=identity.principal_id,
                status="candidate",
                dataset_id=candidate.dataset_id,
                dataset_version=candidate.dataset_version,
                model_id=candidate.model_id,
                model_version=candidate.version,
                reason_code="training_candidate_created",
            )
        )

        return candidate


class AuditedModelEvaluator:
    def __init__(
        self,
        *,
        evaluator: ModelIntegrityEvaluator,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._evaluator = evaluator
        self._audit = audit

    def evaluate(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        evaluation_id: str,
        candidate: ModelCandidate,
        training_result: TrainingResult,
        now: datetime,
    ) -> ModelEvaluation:
        evaluation = self._evaluator.evaluate(
            evaluation_id=evaluation_id,
            candidate=candidate,
            training_result=training_result,
            now=now,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=KnowledgeAuditEventType.MODEL_EVALUATION,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=evaluation.decision.value,
                model_id=candidate.model_id,
                model_version=candidate.version,
                reason_code=evaluation.decision.value,
            )
        )

        return evaluation


class AuditedModelLifecycleService:
    def __init__(
        self,
        *,
        service: ModelLifecycleService,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._service = service
        self._audit = audit

    def approve(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        model_id: str,
        version: int,
        evaluation: ModelEvaluation,
        now: datetime,
    ) -> ModelRecord | None:
        result = self._service.approve(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            model_id=model_id,
            version=version,
            evaluation=evaluation,
            now=now,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=KnowledgeAuditEventType.APPROVAL,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=(
                    "approved"
                    if result is not None
                    else "denied"
                ),
                model_id=model_id,
                model_version=version,
                reason_code=(
                    "approved"
                    if result is not None
                    else "denied"
                ),
            )
        )

        return result

    def promote(
        self,
        *,
        promotion_id: str,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        model_id: str,
        version: int,
        now: datetime,
    ) -> ModelPromotionRecord | None:
        result = self._service.promote(
            promotion_id=promotion_id,
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            model_id=model_id,
            version=version,
            now=now,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=KnowledgeAuditEventType.MODEL_PROMOTION,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=(
                    "promoted"
                    if result is not None
                    else "denied"
                ),
                model_id=model_id,
                model_version=version,
                reason_code=(
                    "promoted"
                    if result is not None
                    else "denied"
                ),
            )
        )

        return result

    def rollback(
        self,
        *,
        promotion_id: str,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        now: datetime,
    ) -> ModelPromotionRecord | None:
        result = self._service.rollback(
            promotion_id=promotion_id,
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            now=now,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=KnowledgeAuditEventType.MODEL_ROLLBACK,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=(
                    "rolled_back"
                    if result is not None
                    else "denied"
                ),
                model_id=(
                    None
                    if result is None
                    else result.model_id
                ),
                model_version=(
                    None
                    if result is None
                    else result.promoted_version
                ),
                reason_code=(
                    "rolled_back"
                    if result is not None
                    else "denied"
                ),
            )
        )

        return result

    def revoke(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        model_id: str,
        version: int,
        now: datetime,
    ) -> ModelRecord | None:
        result = self._service.revoke(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            model_id=model_id,
            version=version,
            now=now,
        )

        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=now,
                event_type=KnowledgeAuditEventType.REVOKE,
                request_id=request_id,
                principal_id=identity.principal_id,
                status=(
                    "revoked"
                    if result is not None
                    else "denied"
                ),
                model_id=model_id,
                model_version=version,
                reason_code=(
                    "revoked"
                    if result is not None
                    else "denied"
                ),
            )
        )

        return result
