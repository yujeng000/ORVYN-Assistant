"""Future-training contracts. No production model authority exists here."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class TrainingJobStatus(StrEnum):
    PLANNED = "planned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class TrainingDataset:
    dataset_id: str
    dataset_version: int
    dataset_hash: str

    def __post_init__(self) -> None:
        if not self.dataset_id or self.dataset_id != self.dataset_id.strip():
            raise ValueError("dataset_id must be normalized.")

        if self.dataset_version <= 0:
            raise ValueError("dataset_version must be positive.")

        if not _SHA256_PATTERN.fullmatch(self.dataset_hash):
            raise ValueError("dataset_hash must be SHA-256.")


@dataclass(frozen=True, slots=True)
class TrainingConfig:
    config_id: str
    base_model_reference: str
    method: str
    parameters: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for name, value in (
            ("config_id", self.config_id),
            ("base_model_reference", self.base_model_reference),
            ("method", self.method),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        keys = tuple(key for key, _ in self.parameters)

        if len(keys) != len(set(keys)):
            raise ValueError("training parameter keys must be unique.")

        forbidden = (
            "api_key",
            "apikey",
            "password",
            "secret",
            "token",
            "credential",
            "private_key",
        )

        for key, value in self.parameters:
            if not key or key != key.strip():
                raise ValueError("training parameter key must be normalized.")

            if any(fragment in key.casefold() for fragment in forbidden):
                raise ValueError(
                    "secret-bearing training parameters are forbidden."
                )

            if value != value.strip():
                raise ValueError(
                    "training parameter value must be normalized."
                )


@dataclass(frozen=True, slots=True)
class TrainingJob:
    job_id: str
    dataset: TrainingDataset
    config: TrainingConfig
    status: TrainingJobStatus
    created_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        if not self.job_id or self.job_id != self.job_id.strip():
            raise ValueError("job_id must be normalized.")

        if self.created_at.tzinfo is None:
            raise ValueError("created_at must be timezone-aware.")

        if self.expires_at.tzinfo is None:
            raise ValueError("expires_at must be timezone-aware.")

        if self.expires_at <= self.created_at:
            raise ValueError("training job expiration must follow creation.")


@dataclass(frozen=True, slots=True)
class TrainingResult:
    job_id: str
    status: TrainingJobStatus
    completed_at: datetime
    artifact_reference: str | None
    artifact_hash: str | None
    metrics: tuple[tuple[str, float], ...] = ()
    error: str | None = None

    def __post_init__(self) -> None:
        if not self.job_id or self.job_id != self.job_id.strip():
            raise ValueError("job_id must be normalized.")

        if self.completed_at.tzinfo is None:
            raise ValueError("completed_at must be timezone-aware.")

        if (
            self.status is TrainingJobStatus.COMPLETED
            and (
                self.artifact_reference is None
                or not self.artifact_reference.strip()
                or self.artifact_hash is None
                or not _SHA256_PATTERN.fullmatch(self.artifact_hash)
            )
        ):
            raise ValueError(
                "completed training result requires artifact identity."
            )


@dataclass(frozen=True, slots=True)
class ModelCandidate:
    candidate_id: str
    model_id: str
    version: int
    base_model_reference: str
    artifact_reference: str
    artifact_hash: str
    dataset_id: str
    dataset_version: int
    training_job_id: str
    created_at: datetime

    def __post_init__(self) -> None:
        for name, value in (
            ("candidate_id", self.candidate_id),
            ("model_id", self.model_id),
            ("base_model_reference", self.base_model_reference),
            ("artifact_reference", self.artifact_reference),
            ("dataset_id", self.dataset_id),
            ("training_job_id", self.training_job_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.version <= 0:
            raise ValueError("model candidate version must be positive.")

        if self.dataset_version <= 0:
            raise ValueError("dataset_version must be positive.")

        if not _SHA256_PATTERN.fullmatch(self.artifact_hash):
            raise ValueError("artifact_hash must be SHA-256.")

        if self.created_at.tzinfo is None:
            raise ValueError("candidate created_at must be timezone-aware.")


class TrainingBackend(Protocol):
    """Future extension point. PHASE 15 provides only a mock backend."""

    @property
    def backend_id(self) -> str:
        ...

    def run(
        self,
        job: TrainingJob,
    ) -> TrainingResult:
        ...
