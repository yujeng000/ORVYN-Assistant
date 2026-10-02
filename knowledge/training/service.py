"""Authorized training-job planning and candidate creation boundary."""

from datetime import datetime, timedelta
from typing import Protocol

from interfaces.security import (
    AuthorizationResult,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.datasets.contracts import DatasetStatus, DatasetVersion
from knowledge.policy.actions import MODEL_TRAINING_PREPARE
from knowledge.training.contracts import (
    ModelCandidate,
    TrainingBackend,
    TrainingConfig,
    TrainingDataset,
    TrainingJob,
    TrainingJobStatus,
    TrainingResult,
)


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class TrainingFoundationService:
    """Creates bounded jobs and candidates; never promotes production models."""

    def __init__(
        self,
        *,
        authorizer: AuthorizationBoundary,
        job_ttl_seconds: float = 3600.0,
    ) -> None:
        if job_ttl_seconds <= 0:
            raise ValueError("job_ttl_seconds must be positive.")

        self._authorizer = authorizer
        self._job_ttl_seconds = job_ttl_seconds

    def prepare_job(
        self,
        *,
        job_id: str,
        request_id: str,
        identity: RequestIdentity,
        dataset: DatasetVersion,
        config: TrainingConfig,
        now: datetime,
    ) -> TrainingJob | None:
        if dataset.status is not DatasetStatus.VALIDATED:
            return None

        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=MODEL_TRAINING_PREPARE,
            )
        )

        if not authorization.allowed:
            return None

        return TrainingJob(
            job_id=job_id,
            dataset=TrainingDataset(
                dataset_id=dataset.dataset_id,
                dataset_version=dataset.version,
                dataset_hash=dataset.dataset_hash,
            ),
            config=config,
            status=TrainingJobStatus.PLANNED,
            created_at=now,
            expires_at=now
            + timedelta(seconds=self._job_ttl_seconds),
        )

    def run_backend(
        self,
        *,
        job: TrainingJob,
        backend: TrainingBackend,
    ) -> TrainingResult:
        if job.status is not TrainingJobStatus.PLANNED:
            raise ValueError("only PLANNED jobs may enter a backend.")

        return backend.run(job)

    @staticmethod
    def create_candidate(
        *,
        candidate_id: str,
        model_id: str,
        version: int,
        job: TrainingJob,
        result: TrainingResult,
    ) -> ModelCandidate:
        if result.job_id != job.job_id:
            raise ValueError("training result/job mismatch.")

        if result.status is not TrainingJobStatus.COMPLETED:
            raise ValueError(
                "only completed training results can create candidates."
            )

        if result.artifact_reference is None or result.artifact_hash is None:
            raise ValueError("training artifact identity is missing.")

        return ModelCandidate(
            candidate_id=candidate_id,
            model_id=model_id,
            version=version,
            base_model_reference=job.config.base_model_reference,
            artifact_reference=result.artifact_reference,
            artifact_hash=result.artifact_hash,
            dataset_id=job.dataset.dataset_id,
            dataset_version=job.dataset.dataset_version,
            training_job_id=job.job_id,
            created_at=result.completed_at,
        )
