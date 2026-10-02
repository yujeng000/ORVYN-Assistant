"""Deterministic validation for dataset versions."""

from dataclasses import dataclass, replace

from knowledge.datasets.contracts import (
    DatasetStatus,
    DatasetVersion,
)
from knowledge.datasets.integrity import dataset_content_hash
from knowledge.storage.integrity import content_sha256


@dataclass(frozen=True, slots=True)
class DatasetValidationResult:
    valid: bool
    dataset: DatasetVersion
    reasons: tuple[str, ...]


class DatasetValidator:
    def validate(
        self,
        dataset: DatasetVersion,
    ) -> DatasetValidationResult:
        reasons: list[str] = []

        identities = tuple(
            (
                entry.knowledge_id,
                entry.knowledge_version,
            )
            for entry in dataset.entries
        )

        if len(identities) != len(set(identities)):
            reasons.append(
                "Duplicate knowledge identity detected."
            )

        for entry in dataset.entries:
            if content_sha256(
                entry.content
            ) != entry.content_hash:
                reasons.append(
                    f"Content integrity failed for {entry.knowledge_id}."
                )

        if dataset_content_hash(
            dataset.entries
        ) != dataset.dataset_hash:
            reasons.append(
                "Dataset hash validation failed."
            )

        if reasons:
            return DatasetValidationResult(
                valid=False,
                dataset=replace(
                    dataset,
                    status=DatasetStatus.REJECTED,
                ),
                reasons=tuple(reasons),
            )

        return DatasetValidationResult(
            valid=True,
            dataset=replace(
                dataset,
                status=DatasetStatus.VALIDATED,
            ),
            reasons=(
                "Dataset integrity and reproducibility checks passed.",
            ),
        )
