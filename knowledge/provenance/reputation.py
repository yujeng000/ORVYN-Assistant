"""Versioned source-reputation metadata."""

from dataclasses import dataclass
from datetime import datetime

from knowledge.contracts.knowledge import (
    SourceTrustMetadata,
)


@dataclass(frozen=True, slots=True)
class SourceReputationRecord:
    source_id: str
    version: int
    trust: SourceTrustMetadata
    created_at: datetime
    supersedes_version: int | None = None

    def __post_init__(self) -> None:
        if (
            not self.source_id
            or self.source_id != self.source_id.strip()
        ):
            raise ValueError(
                "source reputation source_id must be normalized."
            )

        if self.version <= 0:
            raise ValueError(
                "source reputation version must be positive."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "source reputation timestamp must be timezone-aware."
            )

        if (
            self.supersedes_version is not None
            and (
                self.supersedes_version <= 0
                or self.supersedes_version >= self.version
            )
        ):
            raise ValueError(
                "source reputation supersedes_version is invalid."
            )


class InMemorySourceReputationRegistry:
    """Reputation metadata never proves factual correctness."""

    def __init__(self) -> None:
        self._records: dict[
            str,
            list[SourceReputationRecord],
        ] = {}

    def insert(
        self,
        record: SourceReputationRecord,
    ) -> None:
        records = self._records.setdefault(
            record.source_id,
            [],
        )

        if any(
            existing.version == record.version
            for existing in records
        ):
            raise ValueError(
                "source reputation version already exists."
            )

        if records:
            latest = max(
                records,
                key=lambda item: item.version,
            )

            if record.version <= latest.version:
                raise ValueError(
                    "source reputation versions must increase."
                )

            if (
                record.supersedes_version
                != latest.version
            ):
                raise ValueError(
                    "source reputation must supersede latest version."
                )

        elif record.version != 1:
            raise ValueError(
                "first source reputation version must be 1."
            )

        records.append(record)

    def latest(
        self,
        source_id: str,
    ) -> SourceReputationRecord | None:
        records = self._records.get(
            source_id,
            [],
        )

        if not records:
            return None

        return max(
            records,
            key=lambda item: item.version,
        )

    def get_version(
        self,
        source_id: str,
        version: int,
    ) -> SourceReputationRecord | None:
        return next(
            (
                record
                for record in self._records.get(
                    source_id,
                    [],
                )
                if record.version == version
            ),
            None,
        )
