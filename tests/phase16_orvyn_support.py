"""Shared PHASE 16 test-only artifact verifier fixtures."""

from dataclasses import dataclass

from providers.orvyn import (
    ORVYNArtifactVerification,
    ORVYNModelIdentity,
)


@dataclass
class AcceptingArtifactVerifier:
    calls: int = 0

    def verify(
        self,
        model: ORVYNModelIdentity,
    ) -> ORVYNArtifactVerification:
        self.calls += 1

        return ORVYNArtifactVerification(
            verified=True,
            model_id=model.model_id,
            model_version=model.version,
            artifact_reference=model.artifact_reference,
            expected_hash=model.artifact_hash,
            actual_hash=model.artifact_hash,
            reason="Accepted by test-only verifier.",
        )


@dataclass
class RejectingArtifactVerifier:
    calls: int = 0

    def verify(
        self,
        model: ORVYNModelIdentity,
    ) -> ORVYNArtifactVerification:
        self.calls += 1

        return ORVYNArtifactVerification(
            verified=False,
            model_id=model.model_id,
            model_version=model.version,
            artifact_reference=model.artifact_reference,
            expected_hash=model.artifact_hash,
            actual_hash=None,
            reason="Rejected by test-only verifier.",
        )
