"""Canonical deterministic hashing for knowledge datasets."""

import hashlib
import json

from knowledge.datasets.contracts import DatasetEntry


def dataset_content_hash(
    entries: tuple[DatasetEntry, ...],
) -> str:
    canonical = [
        {
            "approval_reference": entry.approval_reference,
            "content": entry.content,
            "content_hash": entry.content_hash,
            "evaluation_reference": entry.evaluation_reference,
            "knowledge_id": entry.knowledge_id,
            "knowledge_version": entry.knowledge_version,
            "source_id": entry.source_id,
            "source_reference": entry.source_reference,
        }
        for entry in sorted(
            entries,
            key=lambda item: (
                item.knowledge_id,
                item.knowledge_version,
            ),
        )
    ]

    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()
