"""PHASE 15 training boundary, model registry, promotion, and rollback."""

from dataclasses import replace
from datetime import timedelta

from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from knowledge.datasets.contracts import (
    DatasetEntry,
    DatasetStatus,
    DatasetVersion,
)
from knowledge.datasets.integrity import dataset_content_hash
from knowledge.models.contracts import (
    ModelEvaluation,
    ModelEvaluationDecision,
    ModelRegistryState,
)
from knowledge.models.evaluation import ModelIntegrityEvaluator
from knowledge.models.registry import InMemoryModelRegistry
from knowledge.models.service import ModelLifecycleService
from knowledge.training.contracts import TrainingConfig
from knowledge.training.mock import MockTrainingBackend
from knowledge.training.service import TrainingFoundationService
from tests.test_phase15_evaluation_approval import NOW
from tests.test_phase15_knowledge_store import _approved


class AllowAuthorizer:
    def authorize(self, request):
        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="test allow",
        )


class DenyAuthorizer:
    def authorize(self, request):
        return AuthorizationResult(
            decision=AuthorizationDecision.DENY,
            reason="test deny",
        )


USER = RequestIdentity(
    principal_id="model-admin",
    identity_type=IdentityType.USER,
    permission_level=PermissionLevel.SENSITIVE,
)

AI = RequestIdentity(
    principal_id="provider-model",
    identity_type=IdentityType.AI_PROVIDER,
    permission_level=PermissionLevel.ADMIN,
)


def _validated_dataset():
    approved = _approved()

    entry = DatasetEntry(
        knowledge_id=approved.knowledge_id,
        knowledge_version=approved.version,
        source_id=approved.source_id,
        source_reference=approved.source_reference,
        content_hash=approved.content_hash,
        content=approved.content,
        evaluation_reference=approved.evaluation_reference or "eval",
        approval_reference=approved.approval_reference or "approval",
    )

    entries = (entry,)

    return DatasetVersion(
        dataset_id="dataset-training",
        version=1,
        status=DatasetStatus.VALIDATED,
        entries=entries,
        dataset_hash=dataset_content_hash(entries),
        builder_id="dataset.builder",
        created_at=NOW,
    )


def _candidate(
    *,
    version=1,
    candidate_id="candidate-v1",
):
    service = TrainingFoundationService(
        authorizer=AllowAuthorizer(),
    )

    job = service.prepare_job(
        job_id=f"training-job-{version}",
        request_id=f"training-request-{version}",
        identity=USER,
        dataset=_validated_dataset(),
        config=TrainingConfig(
            config_id=f"config-{version}",
            base_model_reference="base:model",
            method="mock-foundation",
        ),
        now=NOW + timedelta(minutes=version),
    )

    assert job is not None

    result = service.run_backend(
        job=job,
        backend=MockTrainingBackend(),
    )

    candidate = service.create_candidate(
        candidate_id=candidate_id,
        model_id="orvyn-model",
        version=version,
        job=job,
        result=result,
    )

    return candidate, result


def _pass_evaluation(
    candidate_id,
    evaluation_id,
):
    return ModelEvaluation(
        evaluation_id=evaluation_id,
        candidate_id=candidate_id,
        decision=ModelEvaluationDecision.PASS,
        reasons=("Controlled external model evaluation passed.",),
        timestamp=NOW + timedelta(minutes=20),
    )


def _approved_record(
    registry,
    service,
    *,
    version,
    candidate_id,
):
    candidate, _ = _candidate(
        version=version,
        candidate_id=candidate_id,
    )

    registry.register(candidate)

    evaluation = _pass_evaluation(
        candidate.candidate_id,
        f"model-eval-{version}",
    )

    registry.record_evaluation(
        model_id=candidate.model_id,
        version=version,
        evaluation=evaluation,
        now=NOW + timedelta(minutes=21 + version),
    )

    approved = service.approve(
        request_id=f"model-approve-{version}",
        identity=USER,
        approval_id=f"approval-model-{version}",
        model_id=candidate.model_id,
        version=version,
        evaluation=evaluation,
        now=NOW + timedelta(minutes=30 + version),
    )

    assert approved is not None
    assert approved.state is ModelRegistryState.APPROVED

    return approved


def test_unvalidated_dataset_cannot_create_training_job():
    dataset = replace(
        _validated_dataset(),
        status=DatasetStatus.DRAFT,
    )

    job = TrainingFoundationService(
        authorizer=AllowAuthorizer(),
    ).prepare_job(
        job_id="training-unvalidated",
        request_id="training-unvalidated",
        identity=USER,
        dataset=dataset,
        config=TrainingConfig(
            config_id="config-unvalidated",
            base_model_reference="base:model",
            method="mock-foundation",
        ),
        now=NOW,
    )

    assert job is None


def test_training_prepare_is_security_gated():
    job = TrainingFoundationService(
        authorizer=DenyAuthorizer(),
    ).prepare_job(
        job_id="training-denied",
        request_id="training-denied",
        identity=USER,
        dataset=_validated_dataset(),
        config=TrainingConfig(
            config_id="config-denied",
            base_model_reference="base:model",
            method="mock-foundation",
        ),
        now=NOW,
    )

    assert job is None


def test_mock_training_result_only_creates_candidate():
    candidate, _ = _candidate()

    registry = InMemoryModelRegistry()
    record = registry.register(candidate)

    assert record.state is ModelRegistryState.CANDIDATE
    assert registry.production(candidate.model_id) is None


def test_integrity_evaluation_does_not_claim_model_quality_pass():
    candidate, result = _candidate()

    evaluation = ModelIntegrityEvaluator().evaluate(
        evaluation_id="integrity-eval",
        candidate=candidate,
        training_result=result,
        now=NOW + timedelta(minutes=5),
    )

    assert (
        evaluation.decision
        is ModelEvaluationDecision.NEEDS_REVIEW
    )


def test_candidate_cannot_be_promoted_directly():
    candidate, _ = _candidate()
    registry = InMemoryModelRegistry()
    registry.register(candidate)

    promoted = ModelLifecycleService(
        registry=registry,
        authorizer=AllowAuthorizer(),
    ).promote(
        promotion_id="promotion-direct",
        request_id="promotion-direct",
        identity=USER,
        approval_id="approval-promotion",
        model_id=candidate.model_id,
        version=1,
        now=NOW + timedelta(minutes=10),
    )

    assert promoted is None
    assert registry.production(candidate.model_id) is None


def test_ai_provider_cannot_approve_its_own_model():
    candidate, _ = _candidate()
    registry = InMemoryModelRegistry()
    registry.register(candidate)

    evaluation = _pass_evaluation(
        candidate.candidate_id,
        "eval-ai",
    )

    registry.record_evaluation(
        model_id=candidate.model_id,
        version=1,
        evaluation=evaluation,
        now=NOW + timedelta(minutes=10),
    )

    approved = ModelLifecycleService(
        registry=registry,
        authorizer=AllowAuthorizer(),
    ).approve(
        request_id="approve-ai",
        identity=AI,
        approval_id="approval-ai",
        model_id=candidate.model_id,
        version=1,
        evaluation=evaluation,
        now=NOW + timedelta(minutes=11),
    )

    assert approved is None


def test_explicit_approval_then_explicit_promotion():
    registry = InMemoryModelRegistry()

    lifecycle = ModelLifecycleService(
        registry=registry,
        authorizer=AllowAuthorizer(),
    )

    approved = _approved_record(
        registry,
        lifecycle,
        version=1,
        candidate_id="candidate-v1",
    )

    promotion = lifecycle.promote(
        promotion_id="promotion-v1",
        request_id="promote-v1",
        identity=USER,
        approval_id="approval-promote-v1",
        model_id=approved.candidate.model_id,
        version=1,
        now=NOW + timedelta(minutes=40),
    )

    assert promotion is not None

    production = registry.production(
        approved.candidate.model_id
    )

    assert production is not None
    assert production.state is ModelRegistryState.PRODUCTION


def test_promotion_requires_explicit_approval_id():
    registry = InMemoryModelRegistry()

    lifecycle = ModelLifecycleService(
        registry=registry,
        authorizer=AllowAuthorizer(),
    )

    approved = _approved_record(
        registry,
        lifecycle,
        version=1,
        candidate_id="candidate-v1",
    )

    promotion = lifecycle.promote(
        promotion_id="promotion-no-approval",
        request_id="promotion-no-approval",
        identity=USER,
        approval_id=None,
        model_id=approved.candidate.model_id,
        version=1,
        now=NOW + timedelta(minutes=40),
    )

    assert promotion is None
    assert registry.production(approved.candidate.model_id) is None


def test_new_production_version_can_rollback_to_previous():
    registry = InMemoryModelRegistry()

    lifecycle = ModelLifecycleService(
        registry=registry,
        authorizer=AllowAuthorizer(),
    )

    first = _approved_record(
        registry,
        lifecycle,
        version=1,
        candidate_id="candidate-v1",
    )

    first_promotion = lifecycle.promote(
        promotion_id="promotion-v1",
        request_id="promote-v1",
        identity=USER,
        approval_id="approval-promote-v1",
        model_id=first.candidate.model_id,
        version=1,
        now=NOW + timedelta(minutes=40),
    )

    assert first_promotion is not None

    second = _approved_record(
        registry,
        lifecycle,
        version=2,
        candidate_id="candidate-v2",
    )

    second_promotion = lifecycle.promote(
        promotion_id="promotion-v2",
        request_id="promote-v2",
        identity=USER,
        approval_id="approval-promote-v2",
        model_id=second.candidate.model_id,
        version=2,
        now=NOW + timedelta(minutes=50),
    )

    assert second_promotion is not None
    assert (
        registry.production(second.candidate.model_id).candidate.version
        == 2
    )

    rollback = lifecycle.rollback(
        promotion_id="promotion-v2",
        request_id="rollback-v2",
        identity=USER,
        approval_id="approval-rollback-v2",
        now=NOW + timedelta(minutes=60),
    )

    assert rollback is not None
    assert rollback.previous_production_version == 1
    assert rollback.rollback_approval_reference == "approval-rollback-v2"

    production = registry.production(
        second.candidate.model_id
    )

    assert production is not None
    assert production.candidate.version == 1


def test_training_never_auto_promotes_model():
    candidate, _ = _candidate()

    registry = InMemoryModelRegistry()
    registry.register(candidate)

    assert registry.production(candidate.model_id) is None
