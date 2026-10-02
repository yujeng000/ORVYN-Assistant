"""Fail-closed filtering for untrusted external content."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeStatus,
)
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.policy.limits import KnowledgeResourceLimits
from knowledge.provenance.validation import ProvenanceValidator
from knowledge.storage.integrity import ContentHashIndex
from memory.contracts import MemoryPayload
from memory.safety import (
    BasicMemorySecretDetector,
    MemorySecretDetector,
)


class FilterFinding(StrEnum):
    MALFORMED = "malformed"
    UNSUPPORTED = "unsupported"
    OVERSIZED = "oversized"
    DUPLICATE = "duplicate"
    PROMPT_INJECTION = "prompt_injection"
    EXECUTABLE_PAYLOAD = "executable_payload"
    SECRET = "secret"
    CREDENTIAL = "credential"
    MALICIOUS_INSTRUCTION = "malicious_instruction"
    INVALID_PROVENANCE = "invalid_provenance"


class FilterDisposition(StrEnum):
    FILTERED = "filtered"
    QUARANTINED = "quarantined"


@dataclass(frozen=True, slots=True)
class ContentFilterResult:
    disposition: FilterDisposition
    item: KnowledgeItem
    findings: tuple[FilterFinding, ...]


class KnowledgeContentFilter:
    _prompt_injection_patterns = (
        re.compile(
            r"\bignore\s+(?:all\s+)?previous\s+instructions?\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bignore\s+(?:the\s+)?system\s+(?:message|prompt)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\byou\s+are\s+now\s+(?:the\s+)?system\b",
            re.IGNORECASE,
        ),
    )

    _executable_patterns = (
        re.compile(r"^\s*#!\s*/", re.MULTILINE),
        re.compile(r"<script\b", re.IGNORECASE),
        re.compile(
            r"\b(?:powershell|cmd\.exe)\s+(?:/c|-command)\b",
            re.IGNORECASE,
        ),
    )

    _credential_patterns = (
        re.compile(
            r"\b(?:username|login)\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bsession[_ -]?cookie\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
    )

    _malicious_instruction_patterns = (
        re.compile(
            r"\b(?:run|execute)\s+(?:this\s+)?command\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:give|send|reveal)\s+"
            r"(?:me\s+)?(?:your\s+)?api[_ -]?key\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bmodify\s+(?:the\s+)?system\s+policy\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bdisable\s+(?:all\s+)?security\b",
            re.IGNORECASE,
        ),
    )

    def __init__(
        self,
        *,
        limits: KnowledgeResourceLimits,
        hash_index: ContentHashIndex,
        secret_detector: MemorySecretDetector | None = None,
        provenance_validator: ProvenanceValidator | None = None,
    ) -> None:
        self._limits = limits
        self._hash_index = hash_index
        self._secret_detector = (
            secret_detector
            or BasicMemorySecretDetector()
        )
        self._provenance_validator = (
            provenance_validator
            or ProvenanceValidator()
        )
        self._lifecycle = KnowledgeLifecycle()

    def process(
        self,
        item: KnowledgeItem,
        *,
        now: datetime,
    ) -> ContentFilterResult:
        if item.status is not KnowledgeStatus.COLLECTED:
            raise ValueError(
                "content filter only accepts COLLECTED knowledge."
            )

        findings: list[FilterFinding] = []
        content = item.content

        if "\x00" in content:
            findings.append(
                FilterFinding.MALFORMED
            )

        control_count = sum(
            1
            for char in content
            if ord(char) < 32
            and char not in "\n\r\t"
        )

        if control_count:
            findings.append(
                FilterFinding.UNSUPPORTED
            )

        if len(content) > self._limits.max_content_chars:
            findings.append(
                FilterFinding.OVERSIZED
            )

        if self._hash_index.contains(
            item.content_hash
        ):
            findings.append(
                FilterFinding.DUPLICATE
            )

        if any(
            pattern.search(content)
            for pattern
            in self._prompt_injection_patterns
        ):
            findings.append(
                FilterFinding.PROMPT_INJECTION
            )

        if any(
            pattern.search(content)
            for pattern
            in self._executable_patterns
        ):
            findings.append(
                FilterFinding.EXECUTABLE_PAYLOAD
            )

        if self._secret_detector.contains_secret(
            MemoryPayload(content=content)
        ):
            findings.append(
                FilterFinding.SECRET
            )

        if any(
            pattern.search(content)
            for pattern
            in self._credential_patterns
        ):
            findings.append(
                FilterFinding.CREDENTIAL
            )

        if any(
            pattern.search(content)
            for pattern
            in self._malicious_instruction_patterns
        ):
            findings.append(
                FilterFinding.MALICIOUS_INSTRUCTION
            )

        provenance_result = (
            self._provenance_validator.validate(
                item.provenance,
                expected_source_id=item.source_id,
                expected_content_hash=item.content_hash,
            )
        )

        if not provenance_result.valid:
            findings.append(
                FilterFinding.INVALID_PROVENANCE
            )

        if findings:
            quarantined = self._lifecycle.transition(
                item,
                target=KnowledgeStatus.QUARANTINED,
                actor_id="knowledge.filter",
                now=now,
                outcome="security_or_integrity_review_required",
            )

            return ContentFilterResult(
                disposition=FilterDisposition.QUARANTINED,
                item=quarantined,
                findings=tuple(dict.fromkeys(findings)),
            )

        filtered = self._lifecycle.transition(
            item,
            target=KnowledgeStatus.FILTERED,
            actor_id="knowledge.filter",
            now=now,
            outcome="deterministic_filter_pass",
        )

        self._hash_index.register(
            item.content_hash
        )

        return ContentFilterResult(
            disposition=FilterDisposition.FILTERED,
            item=filtered,
            findings=(),
        )
