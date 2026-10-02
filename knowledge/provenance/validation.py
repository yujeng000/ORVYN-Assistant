"""Deterministic provenance validation."""

from dataclasses import dataclass
from enum import StrEnum

from knowledge.contracts.knowledge import (
    KnowledgeProvenance,
    ProcessingStage,
)


class ProvenanceFailureCode(StrEnum):
    MISSING = "missing"
    NO_STAGES = "no_stages"
    COLLECTION_STAGE_MISSING = "collection_stage_missing"
    SOURCE_MISMATCH = "source_mismatch"
    HASH_MISMATCH = "hash_mismatch"


@dataclass(frozen=True, slots=True)
class ProvenanceValidationResult:
    valid: bool
    failures: tuple[ProvenanceFailureCode, ...]


class ProvenanceValidator:
    def validate(
        self,
        provenance: KnowledgeProvenance | None,
        *,
        expected_source_id: str | None = None,
        expected_content_hash: str | None = None,
    ) -> ProvenanceValidationResult:
        if provenance is None:
            return ProvenanceValidationResult(
                valid=False,
                failures=(
                    ProvenanceFailureCode.MISSING,
                ),
            )

        failures: list[
            ProvenanceFailureCode
        ] = []

        if not provenance.stages:
            failures.append(
                ProvenanceFailureCode.NO_STAGES
            )
        elif (
            provenance.stages[0].stage
            is not ProcessingStage.COLLECTED
        ):
            failures.append(
                ProvenanceFailureCode.COLLECTION_STAGE_MISSING
            )

        if (
            expected_source_id is not None
            and provenance.source_id
            != expected_source_id
        ):
            failures.append(
                ProvenanceFailureCode.SOURCE_MISMATCH
            )

        if (
            expected_content_hash is not None
            and provenance.content_hash
            != expected_content_hash
        ):
            failures.append(
                ProvenanceFailureCode.HASH_MISMATCH
            )

        return ProvenanceValidationResult(
            valid=not failures,
            failures=tuple(failures),
        )
