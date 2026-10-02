"""Mock-only PHASE 15 training backend."""

import hashlib

from knowledge.training.contracts import (
    TrainingBackend,
    TrainingJob,
    TrainingJobStatus,
    TrainingResult,
)


class MockTrainingBackend(TrainingBackend):
    """Produces a deterministic fake artifact; performs no model training."""

    @property
    def backend_id(self) -> str:
        return "mock.training"

    def run(
        self,
        job: TrainingJob,
    ) -> TrainingResult:
        payload = (
            f"{job.job_id}|"
            f"{job.dataset.dataset_hash}|"
            f"{job.config.config_id}"
        ).encode()

        artifact_hash = hashlib.sha256(
            payload
        ).hexdigest()

        return TrainingResult(
            job_id=job.job_id,
            status=TrainingJobStatus.COMPLETED,
            completed_at=job.created_at,
            artifact_reference=(
                f"mock://artifact/{job.job_id}"
            ),
            artifact_hash=artifact_hash,
            metrics=(("mock_metric", 1.0),),
        )
