"""Deterministic knowledge evaluation foundation."""

from datetime import datetime

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeStatus,
    SourceTrustLevel,
)
from knowledge.evaluation.contracts import (
    EvaluationCheck,
    EvaluationDecision,
    KnowledgeEvaluation,
)
from knowledge.provenance.validation import ProvenanceValidator
from knowledge.storage.integrity import content_sha256
from memory.contracts import MemoryPayload
from memory.safety import BasicMemorySecretDetector, MemorySecretDetector


class KnowledgeEvaluationEngine:
    """Security checks remain deterministic; AI output is never self-approval."""

    def __init__(
        self,
        *,
        evaluator_id: str = "knowledge.evaluator",
        evaluation_version: str = "1",
        secret_detector: MemorySecretDetector | None = None,
        provenance_validator: ProvenanceValidator | None = None,
    ) -> None:
        if not evaluator_id or evaluator_id != evaluator_id.strip():
            raise ValueError("evaluator_id must be normalized.")

        if (
            not evaluation_version
            or evaluation_version != evaluation_version.strip()
        ):
            raise ValueError("evaluation_version must be normalized.")

        self._evaluator_id = evaluator_id
        self._evaluation_version = evaluation_version
        self._secret_detector = secret_detector or BasicMemorySecretDetector()
        self._provenance_validator = provenance_validator or ProvenanceValidator()

    def evaluate(
        self,
        item: KnowledgeItem,
        *,
        evaluation_id: str,
        now: datetime,
    ) -> KnowledgeEvaluation:
        if item.status is not KnowledgeStatus.CANDIDATE:
            raise ValueError("evaluation requires CANDIDATE knowledge.")

        if not evaluation_id or evaluation_id != evaluation_id.strip():
            raise ValueError("evaluation_id must be normalized.")

        if now.tzinfo is None:
            raise ValueError("evaluation clock must be timezone-aware.")

        provenance_result = self._provenance_validator.validate(
            item.provenance,
            expected_source_id=item.source_id,
            expected_content_hash=item.content_hash,
        )

        integrity_ok = content_sha256(item.content) == item.content_hash
        secret_free = not self._secret_detector.contains_secret(
            MemoryPayload(content=item.content)
        )
        lifecycle_ok = (
            item.approval_reference is None
            and item.revocation_reference is None
        )

        policy_checks = (
            EvaluationCheck(
                check_id="candidate_lifecycle",
                passed=lifecycle_ok,
                reason=(
                    "Candidate has no prior approval/revocation authority."
                    if lifecycle_ok
                    else "Candidate contains invalid approval lifecycle state."
                ),
            ),
        )

        provenance_checks = (
            EvaluationCheck(
                check_id="provenance_valid",
                passed=provenance_result.valid,
                reason=(
                    "Provenance validation passed."
                    if provenance_result.valid
                    else "Provenance validation failed."
                ),
            ),
        )

        security_checks = (
            EvaluationCheck(
                check_id="content_integrity",
                passed=integrity_ok,
                reason=(
                    "Content digest matches stored identity."
                    if integrity_ok
                    else "Content digest mismatch."
                ),
            ),
            EvaluationCheck(
                check_id="secret_free",
                passed=secret_free,
                reason=(
                    "No secret pattern detected."
                    if secret_free
                    else "Secret-bearing content detected."
                ),
            ),
        )

        deterministic_checks = (
            *policy_checks,
            *provenance_checks,
            *security_checks,
        )

        passed_count = sum(
            1
            for check in deterministic_checks
            if check.passed
        )
        score = passed_count / len(deterministic_checks)

        if not all(check.passed for check in deterministic_checks):
            decision = EvaluationDecision.FAIL
            reasons = ("Deterministic evaluation checks failed.",)
        elif item.trust.level in {
            SourceTrustLevel.UNKNOWN,
            SourceTrustLevel.LOW,
        }:
            decision = EvaluationDecision.NEEDS_REVIEW
            reasons = (
                "Source trust is insufficient for automatic evaluation PASS.",
            )
        else:
            decision = EvaluationDecision.PASS
            reasons = ("Deterministic evaluation checks passed.",)

        return KnowledgeEvaluation(
            evaluation_id=evaluation_id,
            knowledge_id=item.knowledge_id,
            knowledge_version=item.version,
            evaluator_id=self._evaluator_id,
            evaluation_version=self._evaluation_version,
            decision=decision,
            score=score,
            reasons=reasons,
            policy_checks=policy_checks,
            provenance_checks=provenance_checks,
            security_checks=security_checks,
            timestamp=now,
        )
