"""PHASE 5 Memory & Context System tests."""

import inspect
from datetime import UTC, datetime, timedelta

from interfaces.security import (
    ApprovalRecord,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from memory.audit import InMemoryMemoryAuditSink
from memory.context import ContextBuilder
from memory.contracts import (
    PROJECT_CONTEXT,
    MemoryCategory,
    MemoryDraft,
    MemoryFilter,
    MemoryPayload,
    MemorySensitivity,
    TemporaryContext,
)
from memory.policy import (
    MEMORY_CREATE_PERSISTENT,
    MEMORY_DELETE,
    MEMORY_INVALIDATE,
    MEMORY_UPDATE,
    default_memory_policy_rules,
)
from memory.retrieval import DefaultMemoryRetriever
from memory.safety import BasicMemorySecretDetector
from memory.service import MemoryOperationStatus, MemoryService
from memory.store import InMemoryMemoryStore
from policy.engine import RulePolicyEngine
from providers.deepseek import provider as deepseek_provider_module
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker

NOW = datetime(2026, 9, 12, 14, 0, tzinfo=UTC)


def _identity(
    principal_id: str = "owner",
    permission: PermissionLevel = PermissionLevel.SENSITIVE,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id=principal_id,
        identity_type=IdentityType.USER,
        permission_level=permission,
    )


def _build():
    store = InMemoryMemoryStore()
    approvals = InMemoryApprovalStore()
    phase3_audit = InMemoryAuditSink()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(default_memory_policy_rules()),
        StrictPermissionChecker(
            approvals,
            clock=lambda: NOW,
        ),
        phase3_audit,
        clock=lambda: NOW,
    )

    audit = InMemoryMemoryAuditSink()

    service = MemoryService(
        store=store,
        retriever=DefaultMemoryRetriever(
            store,
            clock=lambda: NOW,
        ),
        authorizer=authorizer,
        secret_detector=BasicMemorySecretDetector(),
        audit=audit,
        clock=lambda: NOW,
        id_factory=lambda: "memory-001",
    )

    return service, store, approvals, audit, authorizer


def _approve(
    approvals: InMemoryApprovalStore,
    *,
    request_id: str,
    action: str,
    approval_id: str,
    permission: PermissionLevel = PermissionLevel.ADMIN,
) -> None:
    approvals.add(
        ApprovalRecord(
            approval_id=approval_id,
            request_id=request_id,
            action_name=action,
            approved_by="human-approver",
            approver_type=IdentityType.USER,
            granted_permission=permission,
            expires_at=NOW + timedelta(minutes=5),
        )
    )


def _draft(
    content: str = "ORVYN project memory architecture",
) -> MemoryDraft:
    return MemoryDraft(
        category=PROJECT_CONTEXT,
        payload=MemoryPayload(content=content),
        source="test",
    )


def _create(service, approvals):
    _approve(
        approvals,
        request_id="create-1",
        action=MEMORY_CREATE_PERSISTENT,
        approval_id="approval-create",
    )

    result = service.create_persistent(
        request_id="create-1",
        identity=_identity(),
        draft=_draft(),
        approval_id="approval-create",
    )

    assert result.status is MemoryOperationStatus.SUCCESS
    assert result.record is not None
    return result.record


def test_create_memory() -> None:
    service, store, approvals, *_ = _build()

    record = _create(service, approvals)

    assert store.get(record.memory_id) == record


def test_retrieve_memory() -> None:
    service, _, approvals, *_ = _build()
    record = _create(service, approvals)

    result = service.exact_retrieve(
        request_id="read-1",
        identity=_identity(),
        memory_id=record.memory_id,
    )

    assert result.status is MemoryOperationStatus.SUCCESS
    assert result.record == record


def test_update_memory() -> None:
    service, _, approvals, *_ = _build()
    record = _create(service, approvals)

    _approve(
        approvals,
        request_id="update-1",
        action=MEMORY_UPDATE,
        approval_id="approval-update",
    )

    result = service.update(
        request_id="update-1",
        identity=_identity(),
        memory_id=record.memory_id,
        draft=_draft("updated ORVYN memory"),
        approval_id="approval-update",
    )

    assert result.status is MemoryOperationStatus.SUCCESS
    assert result.record is not None
    assert result.record.payload.content == "updated ORVYN memory"


def test_delete_memory() -> None:
    service, store, approvals, *_ = _build()
    record = _create(service, approvals)

    _approve(
        approvals,
        request_id="delete-1",
        action=MEMORY_DELETE,
        approval_id="approval-delete",
    )

    result = service.delete(
        request_id="delete-1",
        identity=_identity(permission=PermissionLevel.ADMIN),
        memory_id=record.memory_id,
        approval_id="approval-delete",
    )

    assert result.status is MemoryOperationStatus.SUCCESS
    assert store.get(record.memory_id) is None


def test_invalidate_memory() -> None:
    service, _, approvals, *_ = _build()
    record = _create(service, approvals)

    _approve(
        approvals,
        request_id="invalidate-1",
        action=MEMORY_INVALIDATE,
        approval_id="approval-invalidate",
    )

    result = service.invalidate(
        request_id="invalidate-1",
        identity=_identity(),
        memory_id=record.memory_id,
        approval_id="approval-invalidate",
    )

    assert result.status is MemoryOperationStatus.SUCCESS

    read = service.exact_retrieve(
        request_id="read-invalidated",
        identity=_identity(),
        memory_id=record.memory_id,
    )

    assert read.status is MemoryOperationStatus.NOT_FOUND


def test_unauthorized_access_is_denied() -> None:
    service, _, approvals, *_ = _build()
    record = _create(service, approvals)

    result = service.exact_retrieve(
        request_id="foreign-read",
        identity=_identity(principal_id="other-user"),
        memory_id=record.memory_id,
    )

    assert result.status is MemoryOperationStatus.DENIED


def test_persistent_memory_requires_policy_approval() -> None:
    service, store, _, *_ = _build()

    result = service.create_persistent(
        request_id="no-approval",
        identity=_identity(),
        draft=_draft(),
    )

    assert result.status is MemoryOperationStatus.DENIED
    assert store.list_all() == ()


def test_temporary_context_is_not_persisted() -> None:
    service, store, _, _, authorizer = _build()

    builder = ContextBuilder(
        memory_service=service,
        authorizer=authorizer,
        max_chars=100,
    )

    context = builder.build(
        request_id="context-temp",
        identity=_identity(),
        query="temporary",
        temporary_context=(
            TemporaryContext(
                content="temporary request-only data",
                source="request",
            ),
        ),
    )

    assert "temporary request-only data" in context.text
    assert store.list_all() == ()


def test_context_size_limit() -> None:
    service, _, approvals, _, authorizer = _build()
    _create(service, approvals)

    builder = ContextBuilder(
        memory_service=service,
        authorizer=authorizer,
        max_chars=10,
    )

    context = builder.build(
        request_id="context-limit",
        identity=_identity(),
        query="ORVYN",
        temporary_context=(
            TemporaryContext(
                content="123456789012345",
                source="request",
            ),
        ),
    )

    assert len(context.text) <= 10
    assert context.truncated is True


def test_irrelevant_memory_not_in_context() -> None:
    service, _, approvals, _, authorizer = _build()
    record = _create(service, approvals)

    builder = ContextBuilder(
        memory_service=service,
        authorizer=authorizer,
        max_chars=500,
    )

    context = builder.build(
        request_id="context-irrelevant",
        identity=_identity(),
        query="weather jakarta",
    )

    assert record.memory_id not in context.memory_ids
    assert "ORVYN project memory architecture" not in context.text


def test_secret_api_key_is_not_stored() -> None:
    service, store, approvals, *_ = _build()

    _approve(
        approvals,
        request_id="secret-create",
        action=MEMORY_CREATE_PERSISTENT,
        approval_id="secret-approval",
    )

    result = service.create_persistent(
        request_id="secret-create",
        identity=_identity(),
        draft=_draft("api_key=super-secret-value"),
        approval_id="secret-approval",
    )

    assert result.status is MemoryOperationStatus.DENIED
    assert store.list_all() == ()


def test_sensitive_memory_is_denied_by_default() -> None:
    service, store, _, *_ = _build()

    result = service.create_persistent(
        request_id="sensitive-create",
        identity=_identity(permission=PermissionLevel.ADMIN),
        draft=MemoryDraft(
            category=PROJECT_CONTEXT,
            payload=MemoryPayload(content="sensitive data"),
            source="test",
            sensitivity=MemorySensitivity.SENSITIVE,
        ),
    )

    assert result.status is MemoryOperationStatus.DENIED
    assert store.list_all() == ()


def test_audit_does_not_contain_memory_content() -> None:
    service, _, approvals, audit, _ = _build()

    secret_marker = "PRIVATE-CONTEXT-MARKER"
    record = _create(
        service,
        approvals,
    )

    service.exact_retrieve(
        request_id="audit-read",
        identity=_identity(),
        memory_id=record.memory_id,
    )

    assert secret_marker not in repr(audit.events)
    assert record.payload.content not in repr(audit.events)


def test_provider_layer_does_not_import_memory_store() -> None:
    source = inspect.getsource(deepseek_provider_module)

    assert "from memory" not in source
    assert "import memory" not in source
    assert "MemoryStore" not in source


def test_filtered_retrieval() -> None:
    service, _, approvals, *_ = _build()
    record = _create(service, approvals)

    result = service.filtered_retrieve(
        request_id="filtered-read",
        identity=_identity(),
        query_filter=MemoryFilter(category=PROJECT_CONTEXT),
    )

    assert result.status is MemoryOperationStatus.SUCCESS
    assert result.records == (record,)


def test_custom_category_is_supported() -> None:
    category = MemoryCategory("future/custom/category")
    assert category.value == "future/custom/category"


def test_expired_memory_is_not_retrieved() -> None:
    service, _, approvals, *_ = _build()

    _approve(
        approvals,
        request_id="expired-create",
        action=MEMORY_CREATE_PERSISTENT,
        approval_id="expired-approval",
    )

    from memory.contracts import RetentionMetadata

    result = service.create_persistent(
        request_id="expired-create",
        identity=_identity(),
        draft=MemoryDraft(
            category=PROJECT_CONTEXT,
            payload=MemoryPayload(content="expired context"),
            source="test",
            retention=RetentionMetadata(
                expires_at=NOW - timedelta(seconds=1)
            ),
        ),
        approval_id="expired-approval",
    )

    assert result.record is not None

    read = service.exact_retrieve(
        request_id="expired-read",
        identity=_identity(),
        memory_id=result.record.memory_id,
    )

    assert read.status is MemoryOperationStatus.NOT_FOUND


class FailingStore(InMemoryMemoryStore):
    def create(self, record):
        raise RuntimeError("intentional storage failure")


def test_storage_failure_fails_safely() -> None:
    store = FailingStore()
    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(default_memory_policy_rules()),
        StrictPermissionChecker(
            approvals,
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    service = MemoryService(
        store=store,
        retriever=DefaultMemoryRetriever(store, clock=lambda: NOW),
        authorizer=authorizer,
        secret_detector=BasicMemorySecretDetector(),
        audit=InMemoryMemoryAuditSink(),
        clock=lambda: NOW,
        id_factory=lambda: "memory-fail",
    )

    _approve(
        approvals,
        request_id="storage-fail",
        action=MEMORY_CREATE_PERSISTENT,
        approval_id="storage-fail-approval",
    )

    result = service.create_persistent(
        request_id="storage-fail",
        identity=_identity(),
        draft=_draft(),
        approval_id="storage-fail-approval",
    )

    assert result.status is MemoryOperationStatus.ERROR


class CorruptRetriever:
    def exact(self, memory_id):
        return "corrupted"

    def filtered(self, query_filter):
        return ()

    def relevant(self, query, *, query_filter, max_results):
        return ()


def test_corrupted_memory_is_rejected() -> None:
    store = InMemoryMemoryStore()
    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(default_memory_policy_rules()),
        StrictPermissionChecker(
            approvals,
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    service = MemoryService(
        store=store,
        retriever=CorruptRetriever(),
        authorizer=authorizer,
        secret_detector=BasicMemorySecretDetector(),
        audit=InMemoryMemoryAuditSink(),
        clock=lambda: NOW,
    )

    result = service.exact_retrieve(
        request_id="corrupt-read",
        identity=_identity(),
        memory_id="memory-001",
    )

    assert result.status in {
        MemoryOperationStatus.NOT_FOUND,
        MemoryOperationStatus.ERROR,
    }
