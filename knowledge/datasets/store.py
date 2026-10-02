"""Immutable version registry for knowledge datasets."""

from dataclasses import replace
from typing import Protocol

from knowledge.datasets.contracts import DatasetVersion


class DatasetStore(Protocol):
    def insert(self, dataset: DatasetVersion) -> None:
        ...

    def update_status(self, dataset: DatasetVersion) -> None:
        ...

    def latest(self, dataset_id: str) -> DatasetVersion | None:
        ...

    def get_version(
        self,
        dataset_id: str,
        version: int,
    ) -> DatasetVersion | None:
        ...

    def list_versions(
        self,
        dataset_id: str,
    ) -> tuple[DatasetVersion, ...]:
        ...


class DatasetStoreError(RuntimeError):
    pass


class InMemoryDatasetStore:
    def __init__(self) -> None:
        self._records: dict[
            tuple[str, int],
            DatasetVersion,
        ] = {}

    def insert(
        self,
        dataset: DatasetVersion,
    ) -> None:
        key = (
            dataset.dataset_id,
            dataset.version,
        )

        if key in self._records:
            raise DatasetStoreError(
                "dataset version already exists."
            )

        latest = self.latest(
            dataset.dataset_id
        )

        if latest is None:
            if dataset.version != 1:
                raise DatasetStoreError(
                    "first dataset version must be 1."
                )

            if dataset.supersedes_version is not None:
                raise DatasetStoreError(
                    "first dataset version cannot supersede."
                )
        else:
            if dataset.version != latest.version + 1:
                raise DatasetStoreError(
                    "dataset versions must increase sequentially."
                )

            if dataset.supersedes_version != latest.version:
                raise DatasetStoreError(
                    "dataset must explicitly supersede latest version."
                )

            if dataset.dataset_hash == latest.dataset_hash:
                raise DatasetStoreError(
                    "identical dataset must not create a new version."
                )

        self._records[key] = dataset

    def update_status(
        self,
        dataset: DatasetVersion,
    ) -> None:
        key = (
            dataset.dataset_id,
            dataset.version,
        )

        try:
            current = self._records[key]
        except KeyError as exc:
            raise DatasetStoreError(
                "dataset version does not exist."
            ) from exc

        if current.dataset_hash != dataset.dataset_hash:
            raise DatasetStoreError(
                "dataset status update cannot change dataset hash."
            )

        if current.entries != dataset.entries:
            raise DatasetStoreError(
                "dataset status update cannot change entries."
            )

        if current.builder_id != dataset.builder_id:
            raise DatasetStoreError(
                "dataset status update cannot change builder identity."
            )

        self._records[key] = replace(
            current,
            status=dataset.status,
        )

    def latest(
        self,
        dataset_id: str,
    ) -> DatasetVersion | None:
        matches = [
            dataset
            for (
                stored_dataset_id,
                _,
            ), dataset in self._records.items()
            if stored_dataset_id == dataset_id
        ]

        if not matches:
            return None

        return max(
            matches,
            key=lambda item: item.version,
        )

    def get_version(
        self,
        dataset_id: str,
        version: int,
    ) -> DatasetVersion | None:
        return self._records.get(
            (dataset_id, version)
        )

    def list_versions(
        self,
        dataset_id: str,
    ) -> tuple[DatasetVersion, ...]:
        return tuple(
            sorted(
                (
                    dataset
                    for (
                        stored_dataset_id,
                        _,
                    ), dataset in self._records.items()
                    if stored_dataset_id == dataset_id
                ),
                key=lambda item: item.version,
            )
        )
