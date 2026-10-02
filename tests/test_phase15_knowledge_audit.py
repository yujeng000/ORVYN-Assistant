"""PHASE 15 metadata-only knowledge audit coverage."""

from dataclasses import fields

from knowledge.audit.events import (
    InMemoryKnowledgeAuditSink,
    KnowledgeAuditEvent,
    KnowledgeAuditEventType,
)
from tests.test_phase15_evaluation_approval import NOW


def test_required_knowledge_audit_event_types_exist():
    required = {
        "collection",
        "filter",
        "quarantine",
        "normalize",
        "evaluate",
        "approval",
        "reject",
        "retrieve",
        "revoke",
        "dataset_build",
        "training_candidate",
        "model_evaluation",
        "model_promotion",
        "model_rollback",
    }

    assert required.issubset(
        {
            event.value
            for event in KnowledgeAuditEventType
        }
    )


def test_knowledge_audit_contract_contains_no_raw_content_field():
    field_names = {
        item.name
        for item in fields(
            KnowledgeAuditEvent
        )
    }

    forbidden = {
        "content",
        "prompt",
        "secret",
        "credential",
        "token",
        "password",
        "api_key",
    }

    assert field_names.isdisjoint(forbidden)


def test_in_memory_knowledge_audit_records_metadata_only():
    sink = InMemoryKnowledgeAuditSink()

    sink.record(
        KnowledgeAuditEvent(
            timestamp=NOW,
            event_type=KnowledgeAuditEventType.RETRIEVE,
            request_id="audit-request",
            principal_id="audit-user",
            status="success",
            knowledge_id="knowledge-1",
            knowledge_version=1,
            reason_code="complete",
        )
    )

    assert len(sink.events) == 1
    assert sink.events[0].knowledge_id == "knowledge-1"
