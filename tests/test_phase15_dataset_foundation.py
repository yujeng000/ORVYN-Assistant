"""PHASE 15 versioned and reproducible dataset foundation tests."""

from dataclasses import replace
from datetime import timedelta

from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from knowledge.contracts.knowledge import KnowledgeStatus
from knowledge.datasets.builder import (
    DatasetBuildStatus,
    KnowledgeDatasetBuilder,
)
from knowledge.datasets.contracts import DatasetStatus
from knowledge.datasets.integrity import dataset_content_hash
from knowledge.datasets.store import InMemoryDatasetStore
from knowledge.datasets.validation import DatasetValidator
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


class MutableKnowledgeSource:
    def __init__(self, items):
        self.items = items

    def retrieve_approved(self):
        return self.items


IDENTITY = RequestIdentity(
    principal_id="dataset-user",
    identity_type=IdentityType.USER,
    permission_level=PermissionLevel.BASIC,
)


def test_dataset_build_is_security_gated():
    source = MutableKnowledgeSource(
        (_approved(),)
    )

    result = KnowledgeDatasetBuilder(
        source=source,
        store=InMemoryDatasetStore(),
        authorizer=DenyAuthorizer(),
    ).build(
        dataset_id="dataset-1",
        request_id="dataset-denied",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert result.status is DatasetBuildStatus.DENIED
    assert result.dataset is None


def test_dataset_is_built_only_from_approved_knowledge():
    not_approved = replace(
        _approved(),
        status=KnowledgeStatus.EVALUATED,
        approval_reference=None,
    )

    result = KnowledgeDatasetBuilder(
        source=MutableKnowledgeSource(
            (not_approved,)
        ),
        store=InMemoryDatasetStore(),
        authorizer=AllowAuthorizer(),
    ).build(
        dataset_id="dataset-invalid",
        request_id="dataset-invalid",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert (
        result.status
        is DatasetBuildStatus.INVALID_SOURCE
    )
    assert result.dataset is None


def test_dataset_version_one_is_reproducible():
    approved = _approved()
    store = InMemoryDatasetStore()

    result = KnowledgeDatasetBuilder(
        source=MutableKnowledgeSource(
            (approved,)
        ),
        store=store,
        authorizer=AllowAuthorizer(),
    ).build(
        dataset_id="dataset-main",
        request_id="dataset-build-1",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert result.status is DatasetBuildStatus.SUCCESS
    assert result.dataset is not None
    assert result.dataset.version == 1
    assert result.dataset.status is DatasetStatus.DRAFT

    assert (
        dataset_content_hash(
            result.dataset.entries
        )
        == result.dataset.dataset_hash
    )


def test_identical_dataset_does_not_create_new_version():
    approved = _approved()
    source = MutableKnowledgeSource(
        (approved,)
    )
    store = InMemoryDatasetStore()

    builder = KnowledgeDatasetBuilder(
        source=source,
        store=store,
        authorizer=AllowAuthorizer(),
    )

    first = builder.build(
        dataset_id="dataset-main",
        request_id="dataset-build-1",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    second = builder.build(
        dataset_id="dataset-main",
        request_id="dataset-build-2",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=2),
    )

    assert first.status is DatasetBuildStatus.SUCCESS
    assert second.status is DatasetBuildStatus.UNCHANGED
    assert second.dataset is not None
    assert second.dataset.version == 1
    assert len(
        store.list_versions(
            "dataset-main"
        )
    ) == 1


def test_changed_approved_set_creates_next_version():
    first_approved = _approved()

    second_approved = replace(
        _approved(),
        knowledge_id="knowledge-second",
    )

    source = MutableKnowledgeSource(
        (first_approved,)
    )
    store = InMemoryDatasetStore()

    builder = KnowledgeDatasetBuilder(
        source=source,
        store=store,
        authorizer=AllowAuthorizer(),
    )

    first = builder.build(
        dataset_id="dataset-versioned",
        request_id="dataset-v1",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    source.items = (
        first_approved,
        second_approved,
    )

    second = builder.build(
        dataset_id="dataset-versioned",
        request_id="dataset-v2",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=2),
    )

    assert first.dataset is not None
    assert second.dataset is not None

    assert second.dataset.version == 2
    assert second.dataset.supersedes_version == 1
    assert (
        second.dataset.dataset_hash
        != first.dataset.dataset_hash
    )


def test_dataset_validation_marks_validated():
    result = KnowledgeDatasetBuilder(
        source=MutableKnowledgeSource(
            (_approved(),)
        ),
        store=InMemoryDatasetStore(),
        authorizer=AllowAuthorizer(),
    ).build(
        dataset_id="dataset-validation",
        request_id="dataset-validation",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert result.dataset is not None

    validation = DatasetValidator().validate(
        result.dataset
    )

    assert validation.valid is True
    assert (
        validation.dataset.status
        is DatasetStatus.VALIDATED
    )


def test_dataset_validation_detects_tampered_content():
    result = KnowledgeDatasetBuilder(
        source=MutableKnowledgeSource(
            (_approved(),)
        ),
        store=InMemoryDatasetStore(),
        authorizer=AllowAuthorizer(),
    ).build(
        dataset_id="dataset-tampered",
        request_id="dataset-tampered",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert result.dataset is not None

    entry = result.dataset.entries[0]

    tampered = replace(
        result.dataset,
        entries=(
            replace(
                entry,
                content="tampered dataset content",
            ),
        ),
    )

    validation = DatasetValidator().validate(
        tampered
    )

    assert validation.valid is False
    assert (
        validation.dataset.status
        is DatasetStatus.REJECTED
    )


def test_dataset_resource_limits_fail_closed():
    result = KnowledgeDatasetBuilder(
        source=MutableKnowledgeSource(
            (_approved(),)
        ),
        store=InMemoryDatasetStore(),
        authorizer=AllowAuthorizer(),
        max_chars=1,
    ).build(
        dataset_id="dataset-limited",
        request_id="dataset-limited",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert (
        result.status
        is DatasetBuildStatus.RESOURCE_LIMIT
    )


def test_dataset_contains_provenance_and_approval_references():
    approved = _approved()

    result = KnowledgeDatasetBuilder(
        source=MutableKnowledgeSource(
            (approved,)
        ),
        store=InMemoryDatasetStore(),
        authorizer=AllowAuthorizer(),
    ).build(
        dataset_id="dataset-provenance",
        request_id="dataset-provenance",
        identity=IDENTITY,
        now=NOW + timedelta(minutes=1),
    )

    assert result.dataset is not None

    entry = result.dataset.entries[0]

    assert entry.knowledge_id == approved.knowledge_id
    assert entry.knowledge_version == approved.version
    assert entry.source_id == approved.source_id
    assert (
        entry.source_reference
        == approved.source_reference
    )
    assert (
        entry.evaluation_reference
        == approved.evaluation_reference
    )
    assert (
        entry.approval_reference
        == approved.approval_reference
    )
