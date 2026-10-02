"""Deterministic canonical text normalization."""

import unicodedata
from dataclasses import replace
from datetime import datetime

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeStatus,
    ProcessingStage,
    ProcessingStageRecord,
)
from knowledge.contracts.lifecycle import (
    KnowledgeLifecycle,
    KnowledgeVersionBuilder,
)
from knowledge.storage.integrity import content_sha256


class KnowledgeNormalizer:
    """Normalize representation without granting trust or authority."""

    def __init__(self) -> None:
        self._lifecycle = KnowledgeLifecycle()
        self._version_builder = (
            KnowledgeVersionBuilder()
        )

    def normalize(
        self,
        item: KnowledgeItem,
        *,
        now: datetime,
        quarantine_released: bool = False,
    ) -> KnowledgeItem:
        if item.status not in {
            KnowledgeStatus.FILTERED,
            KnowledgeStatus.QUARANTINED,
        }:
            raise ValueError(
                "normalizer requires FILTERED or QUARANTINED knowledge."
            )

        if (
            item.status
            is KnowledgeStatus.QUARANTINED
            and not quarantine_released
        ):
            raise PermissionError(
                "quarantined knowledge requires explicit release."
            )

        normalized_content = self._canonicalize(
            item.content
        )

        if not normalized_content:
            raise ValueError(
                "normalization produced empty content."
            )

        normalized_hash = content_sha256(
            normalized_content
        )

        if normalized_hash == item.content_hash:
            return self._lifecycle.transition(
                item,
                target=KnowledgeStatus.NORMALIZED,
                actor_id="knowledge.normalizer",
                now=now,
                outcome="canonical_content_unchanged",
            )

        provenance = replace(
            item.provenance,
            content_hash=normalized_hash,
            stages=(
                *item.provenance.stages,
                ProcessingStageRecord(
                    stage=ProcessingStage.COLLECTED,
                    timestamp=now,
                    actor_id="knowledge.normalizer",
                    outcome=(
                        "normalized_representation_new_version"
                    ),
                ),
            ),
        )

        new_version = self._version_builder.next_version(
            item,
            content=normalized_content,
            content_hash=normalized_hash,
            provenance=provenance,
            trust=item.trust,
            now=now,
        )

        filtered = self._lifecycle.transition(
            new_version,
            target=KnowledgeStatus.FILTERED,
            actor_id="knowledge.normalizer",
            now=now,
            outcome="normalized_version_filter_inherited",
        )

        return self._lifecycle.transition(
            filtered,
            target=KnowledgeStatus.NORMALIZED,
            actor_id="knowledge.normalizer",
            now=now,
            outcome="canonical_representation_created",
        )

    @staticmethod
    def _canonicalize(
        content: str,
    ) -> str:
        canonical = unicodedata.normalize(
            "NFC",
            content,
        )
        canonical = canonical.replace(
            "\r\n",
            "\n",
        ).replace(
            "\r",
            "\n",
        )

        lines = (
            line.rstrip()
            for line in canonical.split("\n")
        )

        return "\n".join(lines).strip()
